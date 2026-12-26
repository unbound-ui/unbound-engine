use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::process;
use std::time::Instant;

use unbound_engine::core::{
    Blake3Hasher, DesyncSearchStrategy, DesyncStatus, DirtySet, Entity, EvictionPolicy,
    FixedTimestepClock, HashLayer, KeyframeSnapshot, LayeredWorldHash, PerfPercentiles,
    PieParticipant, Quat, SimPerfRecorder, SnapshotTimeline, SubstepConfig, TimeMachineDriver,
    TimeMachineError, TimeMachineParticipant, TimelineConfig, Transform, Vec3, World, blake3_hash,
    capture_keyframe_from_participants, diff_snapshot_timelines, hash_to_hex,
    restore_keyframe_to_participants,
};
use unbound_engine::physics::{
    Collider, CollisionGroups, CollisionLayer, PhysicsConfig, RigidBody, TriggerPhase,
};
use unbound_engine::pie::{CoreRuntimePieParticipant, PhysicsPieParticipant};

const DEFAULT_SEED: u64 = 0x5052_2026_0001;
const DEFAULT_TICKS: u64 = 120;
const DEFAULT_BODIES: usize = 12;
const DEFAULT_TICK_HZ: u32 = 60;
const MAX_KEYFRAMES: usize = 32;
const MAX_TIMELINE_MEMORY_BYTES: usize = 32 * 1024 * 1024;
const ECS_BLOB_MAGIC: [u8; 4] = *b"UPRS";
const ECS_BLOB_VERSION: u32 = 1;
const ECS_BODY_STRIDE_BYTES: usize = 52;
const INPUT_PAYLOAD_BYTES: usize = 16;
const INPUT_LEDGER_BYTES: usize = 48;

#[derive(Debug, Clone)]
struct CliConfig {
    total_ticks: u64,
    body_count: usize,
    seed: u64,
    tick_hz: u32,
    contract_version: Option<u64>,
    scenario: Option<String>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            total_ticks: DEFAULT_TICKS,
            body_count: DEFAULT_BODIES,
            seed: DEFAULT_SEED,
            tick_hz: DEFAULT_TICK_HZ,
            contract_version: None,
            scenario: None,
        }
    }
}

fn fail_cli(message: &str) -> ! {
    eprintln!("physics_rewind_slice error: {message}");
    process::exit(2);
}

fn parse_required_arg<T: std::str::FromStr>(
    args: &mut std::iter::Skip<env::Args>,
    flag: &str,
) -> T {
    let raw = args
        .next()
        .unwrap_or_else(|| fail_cli(&format!("missing value for `{flag}`")));
    raw.parse::<T>()
        .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `{flag}`")))
}

fn parse_cli() -> CliConfig {
    let mut cfg = CliConfig::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--contract-version" => {
                cfg.contract_version = Some(parse_required_arg(&mut args, "--contract-version"));
            }
            "--scenario" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--scenario`"));
                if raw.trim().is_empty() {
                    fail_cli("`--scenario` must not be empty");
                }
                cfg.scenario = Some(raw);
            }
            "--seed" => {
                cfg.seed = parse_required_arg(&mut args, "--seed");
            }
            "--ticks" => {
                let parsed: u64 = parse_required_arg(&mut args, "--ticks");
                if parsed < 4 {
                    fail_cli("`--ticks` must be at least 4");
                }
                cfg.total_ticks = parsed;
            }
            "--bodies" => {
                let parsed: usize = parse_required_arg(&mut args, "--bodies");
                if parsed == 0 {
                    fail_cli("`--bodies` must be greater than 0");
                }
                cfg.body_count = parsed;
            }
            "--entities" => {
                let parsed: usize = parse_required_arg(&mut args, "--entities");
                if parsed == 0 {
                    fail_cli("`--entities` must be greater than 0");
                }
                cfg.body_count = parsed;
            }
            "--tick-hz" => {
                let parsed: u32 = parse_required_arg(&mut args, "--tick-hz");
                if parsed == 0 {
                    fail_cli("`--tick-hz` must be greater than 0");
                }
                cfg.tick_hz = parsed;
            }
            _ => {}
        }
    }
    if let Some(version) = cfg.contract_version
        && version != 1
    {
        fail_cli(&format!(
            "unsupported `--contract-version` {version} (expected 1)"
        ));
    }
    cfg
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct ImpulseCommand {
    target_index: u32,
    impulse: Vec3,
}

impl ImpulseCommand {
    const fn none() -> Self {
        Self {
            target_index: 0,
            impulse: Vec3::ZERO,
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INPUT_PAYLOAD_BYTES);
        out.extend_from_slice(&self.target_index.to_le_bytes());
        out.extend_from_slice(&self.impulse.x.to_bits().to_le_bytes());
        out.extend_from_slice(&self.impulse.y.to_bits().to_le_bytes());
        out.extend_from_slice(&self.impulse.z.to_bits().to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, TimeMachineError> {
        if bytes.len() != INPUT_PAYLOAD_BYTES {
            return Err(TimeMachineError::DriverError {
                tick: 0,
                detail: format!(
                    "expected {INPUT_PAYLOAD_BYTES} input payload bytes, got {}",
                    bytes.len()
                ),
            });
        }
        let target_index = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let x = f32::from_bits(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]));
        let y = f32::from_bits(u32::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11],
        ]));
        let z = f32::from_bits(u32::from_le_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15],
        ]));
        Ok(Self {
            target_index,
            impulse: Vec3::new(x, y, z),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct StackTelemetry {
    total_collisions: u64,
    trigger_enter: u64,
    trigger_stay: u64,
    trigger_exit: u64,
}

struct EcsStackParticipant {
    world: World,
    dynamic_bodies: Vec<Entity>,
    telemetry: StackTelemetry,
    pie_snapshot: Option<Vec<u8>>,
}

impl EcsStackParticipant {
    fn new(world: World, dynamic_bodies: Vec<Entity>) -> Self {
        Self {
            world,
            dynamic_bodies,
            telemetry: StackTelemetry::default(),
            pie_snapshot: None,
        }
    }

    fn all_positions_finite(&self) -> bool {
        self.dynamic_bodies.iter().all(|&entity| {
            self.world.get::<Transform>(entity).is_ok_and(|tf| {
                tf.translation.is_finite() && tf.rotation.is_finite() && tf.scale.is_finite()
            })
        })
    }
}

impl PieParticipant for EcsStackParticipant {
    fn participant_name(&self) -> &'static str {
        "ecs_stack"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.encode_snapshot_blob());
    }

    fn reset_pie_state(&mut self) {
        for &entity in &self.dynamic_bodies {
            if let Ok(mut tf) = self.world.get_mut::<Transform>(entity) {
                *tf = Transform::IDENTITY;
            }
            if let Ok(mut rb) = self.world.get_mut::<RigidBody>(entity) {
                rb.linear_velocity = Vec3::ZERO;
                rb.angular_velocity = Vec3::ZERO;
            }
        }
        self.telemetry = StackTelemetry::default();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.pie_snapshot.take() {
            let _ = self.decode_snapshot_blob(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.dynamic_bodies.len() as u64);
        for &entity in &self.dynamic_bodies {
            hasher.write_u64(entity.to_bits().get());
            if let Ok(tf) = self.world.get::<Transform>(entity) {
                hasher.write_vec3(tf.translation);
                hasher.write_f32(tf.rotation.x);
                hasher.write_f32(tf.rotation.y);
                hasher.write_f32(tf.rotation.z);
                hasher.write_f32(tf.rotation.w);
            }
            if let Ok(rb) = self.world.get::<RigidBody>(entity) {
                hasher.write_vec3(rb.linear_velocity);
                hasher.write_vec3(rb.angular_velocity);
            }
        }
        hasher.write_u64(self.telemetry.total_collisions);
        hasher.write_u64(self.telemetry.trigger_enter);
        hasher.write_u64(self.telemetry.trigger_stay);
        hasher.write_u64(self.telemetry.trigger_exit);
        hasher.finalize()
    }
}

impl TimeMachineParticipant for EcsStackParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let header_bytes = 4 + 4 + 8 + 32;
        let mut out =
            Vec::with_capacity(header_bytes + self.dynamic_bodies.len() * ECS_BODY_STRIDE_BYTES);
        out.extend_from_slice(&ECS_BLOB_MAGIC);
        out.extend_from_slice(&ECS_BLOB_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.dynamic_bodies.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.telemetry.total_collisions.to_le_bytes());
        out.extend_from_slice(&self.telemetry.trigger_enter.to_le_bytes());
        out.extend_from_slice(&self.telemetry.trigger_stay.to_le_bytes());
        out.extend_from_slice(&self.telemetry.trigger_exit.to_le_bytes());
        for &entity in &self.dynamic_bodies {
            let tf = self
                .world
                .get::<Transform>(entity)
                .map_or(Transform::IDENTITY, |comp| *comp);
            let (linvel, angvel) = self
                .world
                .get::<RigidBody>(entity)
                .map_or((Vec3::ZERO, Vec3::ZERO), |rb| {
                    (rb.linear_velocity, rb.angular_velocity)
                });
            for val in [
                tf.translation.x,
                tf.translation.y,
                tf.translation.z,
                tf.rotation.x,
                tf.rotation.y,
                tf.rotation.z,
                tf.rotation.w,
                linvel.x,
                linvel.y,
                linvel.z,
                angvel.x,
                angvel.y,
                angvel.z,
            ] {
                out.extend_from_slice(&val.to_bits().to_le_bytes());
            }
        }
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let header_bytes = 48;
        let expected_bytes = header_bytes + self.dynamic_bodies.len() * ECS_BODY_STRIDE_BYTES;
        if bytes.len() != expected_bytes {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("expected {expected_bytes} bytes, got {}", bytes.len()),
            });
        }
        if bytes[0..4] != ECS_BLOB_MAGIC {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: String::from("invalid ecs stack snapshot magic"),
            });
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != ECS_BLOB_VERSION {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("unsupported ecs stack snapshot version {version}"),
            });
        }
        let body_count = read_u64_le(bytes, 8);
        if body_count as usize != self.dynamic_bodies.len() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!(
                    "expected {} bodies in snapshot, got {body_count}",
                    self.dynamic_bodies.len()
                ),
            });
        }
        self.telemetry = StackTelemetry {
            total_collisions: read_u64_le(bytes, 16),
            trigger_enter: read_u64_le(bytes, 24),
            trigger_stay: read_u64_le(bytes, 32),
            trigger_exit: read_u64_le(bytes, 40),
        };
        let mut cursor = header_bytes;
        for &entity in &self.dynamic_bodies {
            let tx = read_f32_le(bytes, cursor);
            let ty = read_f32_le(bytes, cursor + 4);
            let tz = read_f32_le(bytes, cursor + 8);
            let rx = read_f32_le(bytes, cursor + 12);
            let ry = read_f32_le(bytes, cursor + 16);
            let rz = read_f32_le(bytes, cursor + 20);
            let rw = read_f32_le(bytes, cursor + 24);
            let lvx = read_f32_le(bytes, cursor + 28);
            let lvy = read_f32_le(bytes, cursor + 32);
            let lvz = read_f32_le(bytes, cursor + 36);
            let avx = read_f32_le(bytes, cursor + 40);
            let avy = read_f32_le(bytes, cursor + 44);
            let avz = read_f32_le(bytes, cursor + 48);
            cursor += ECS_BODY_STRIDE_BYTES;

            if let Ok(mut tf) = self.world.get_mut::<Transform>(entity) {
                tf.translation = Vec3::new(tx, ty, tz);
                tf.rotation = Quat::from_xyzw(rx, ry, rz, rw);
                tf.scale = Vec3::ONE;
            }
            if let Ok(mut rb) = self.world.get_mut::<RigidBody>(entity) {
                rb.linear_velocity = Vec3::new(lvx, lvy, lvz);
                rb.angular_velocity = Vec3::new(avx, avy, avz);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct InputLedgerParticipant {
    last_tick: u64,
    applied_impulse_count: u64,
    last_payload_hash: [u8; 32],
    pie_snapshot: Option<Vec<u8>>,
}

impl InputLedgerParticipant {
    fn record_step(&mut self, tick: u64, payload: Option<&[u8]>, applied_impulse: bool) {
        self.last_tick = tick;
        if applied_impulse {
            self.applied_impulse_count = self.applied_impulse_count.saturating_add(1);
        }
        self.last_payload_hash = payload.map_or([0; 32], blake3_hash);
    }
}

impl PieParticipant for InputLedgerParticipant {
    fn participant_name(&self) -> &'static str {
        "input_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.encode_snapshot_blob());
    }

    fn reset_pie_state(&mut self) {
        self.last_tick = 0;
        self.applied_impulse_count = 0;
        self.last_payload_hash = [0; 32];
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.pie_snapshot.take() {
            let _ = self.decode_snapshot_blob(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.last_tick);
        hasher.write_u64(self.applied_impulse_count);
        hasher.write_bytes(&self.last_payload_hash);
        hasher.finalize()
    }
}

impl TimeMachineParticipant for InputLedgerParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(INPUT_LEDGER_BYTES);
        out.extend_from_slice(&self.last_tick.to_le_bytes());
        out.extend_from_slice(&self.applied_impulse_count.to_le_bytes());
        out.extend_from_slice(&self.last_payload_hash);
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != INPUT_LEDGER_BYTES {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("expected {INPUT_LEDGER_BYTES} bytes, got {}", bytes.len()),
            });
        }
        self.last_tick = read_u64_le(bytes, 0);
        self.applied_impulse_count = read_u64_le(bytes, 8);
        self.last_payload_hash.copy_from_slice(&bytes[16..48]);
        Ok(())
    }
}

struct PhysicsRewindDriver {
    ecs: EcsStackParticipant,
    physics: PhysicsPieParticipant,
    input: InputLedgerParticipant,
    core_runtime: CoreRuntimePieParticipant,
    fixed_dt: f32,
}

impl PhysicsRewindDriver {
    fn new(seed: u64, body_count: usize, tick_hz: u32) -> Self {
        let fixed_dt = 1.0 / (tick_hz as f32);
        let substep_cfg = SubstepConfig::new(fixed_dt, 0.25, 4);
        let mut core_runtime = CoreRuntimePieParticipant::with_clock(
            seed,
            FixedTimestepClock::with_substep_config(substep_cfg),
        );
        let physics_cfg = PhysicsConfig {
            fixed_dt,
            ..PhysicsConfig::default()
        };
        let mut physics = PhysicsPieParticipant::new(physics_cfg);

        let mut world = World::new();
        let _floor = world.spawn((
            Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
            RigidBody::fixed(),
            Collider::cuboid(24.0, 0.5, 24.0)
                .with_friction(0.75)
                .with_restitution(0.15)
                .with_active_events(true)
                .with_collision_groups(CollisionGroups::environment()),
        ));

        let _sensor = world.spawn((
            Transform::from_translation(Vec3::new(0.0, 2.2, 0.0)),
            Collider::cuboid(8.0, 2.2, 8.0)
                .with_sensor(true)
                .with_active_events(true)
                .with_collision_groups(CollisionGroups::sensor(CollisionLayer::DYNAMIC_PROP)),
        ));

        let mut dynamic_bodies = Vec::with_capacity(body_count);
        for idx in 0..body_count {
            let col = idx % 4;
            let level = idx / 4;
            let base_x = match col {
                0 | 2 => -0.68_f32,
                _ => 0.68_f32,
            };
            let base_z = match col {
                0 | 1 => -0.68_f32,
                _ => 0.68_f32,
            };
            let jitter_x = (core_runtime.rng_mut().next_f32() * 2.0 - 1.0) * 0.06;
            let jitter_z = (core_runtime.rng_mut().next_f32() * 2.0 - 1.0) * 0.06;
            let pos = Vec3::new(
                base_x + jitter_x,
                0.75 + (level as f32) * 1.12,
                base_z + jitter_z,
            );

            let body = if idx % 2 == 0 {
                RigidBody::dynamic()
                    .with_linear_damping(0.04)
                    .with_can_sleep(false)
            } else {
                RigidBody::dynamic()
                    .with_linear_damping(0.04)
                    .with_can_sleep(false)
                    .with_ccd(true)
            };
            let collider = if idx % 2 == 0 {
                Collider::cuboid(0.45, 0.45, 0.45)
            } else {
                Collider::ball(0.45)
            }
            .with_friction(0.65)
            .with_restitution(0.22)
            .with_active_events(true)
            .with_collision_groups(CollisionGroups::dynamic_prop());

            let entity = world.spawn((Transform::from_translation(pos), body, collider));
            dynamic_bodies.push(entity);
        }

        let mut dirty = DirtySet::new();
        physics.world_mut().sync_from_ecs(&mut world, &mut dirty);
        dirty.clear_all();

        Self {
            ecs: EcsStackParticipant::new(world, dynamic_bodies),
            physics,
            input: InputLedgerParticipant::default(),
            core_runtime,
            fixed_dt,
        }
    }

    fn participants_mut(&mut self) -> [&mut dyn TimeMachineParticipant; 4] {
        [
            &mut self.ecs,
            &mut self.physics,
            &mut self.input,
            &mut self.core_runtime,
        ]
    }
}

impl TimeMachineDriver for PhysicsRewindDriver {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let mut participants = self.participants_mut();
        let _ = restore_keyframe_to_participants(snapshot, &mut participants)?;
        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let mut applied_impulse = false;
        if let Some(raw_bytes) = recorded_input
            && !raw_bytes.is_empty()
        {
            let cmd = ImpulseCommand::decode(raw_bytes)?;
            if cmd.impulse != Vec3::ZERO && !self.ecs.dynamic_bodies.is_empty() {
                let idx = (cmd.target_index as usize) % self.ecs.dynamic_bodies.len();
                let entity = self.ecs.dynamic_bodies[idx];
                self.physics
                    .world_mut()
                    .apply_impulse(entity, cmd.impulse)
                    .map_err(|err| TimeMachineError::DriverError {
                        tick,
                        detail: err.to_string(),
                    })?;
                applied_impulse = true;
            }
        }
        self.input
            .record_step(tick, recorded_input, applied_impulse);

        let _ = self.core_runtime.rng_mut().next_u64();
        self.core_runtime
            .clock_mut()
            .accumulator_state_mut()
            .advance_one_fixed_step();

        let events = self.physics.world_mut().step(self.fixed_dt);
        let mut dirty = DirtySet::new();
        self.physics
            .world()
            .sync_to_ecs(&mut self.ecs.world, &mut dirty);

        self.ecs.telemetry.total_collisions = self
            .ecs
            .telemetry
            .total_collisions
            .saturating_add(events.collisions.len() as u64);
        for trigger in &events.triggers {
            match trigger.phase {
                TriggerPhase::Enter => {
                    self.ecs.telemetry.trigger_enter =
                        self.ecs.telemetry.trigger_enter.saturating_add(1);
                }
                TriggerPhase::Stay => {
                    self.ecs.telemetry.trigger_stay =
                        self.ecs.telemetry.trigger_stay.saturating_add(1);
                }
                TriggerPhase::Exit => {
                    self.ecs.telemetry.trigger_exit =
                        self.ecs.telemetry.trigger_exit.saturating_add(1);
                }
            }
        }

        Ok(self.current_world_hash())
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        let mut layer_hashes = BTreeMap::new();
        layer_hashes.insert(HashLayer::Ecs, self.ecs.state_hash());
        layer_hashes.insert(HashLayer::Physics, self.physics.state_hash());
        layer_hashes.insert(HashLayer::Input, self.input.state_hash());
        layer_hashes.insert(HashLayer::RngClock, self.core_runtime.state_hash());
        LayeredWorldHash::from_layer_map(&layer_hashes)
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let mut participants = self.participants_mut();
        capture_keyframe_from_participants(tick, &mut participants)
    }
}

fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn read_f32_le(bytes: &[u8], offset: usize) -> f32 {
    f32::from_bits(u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]))
}

fn scripted_input_for_tick(tick: u64, body_count: usize) -> ImpulseCommand {
    if tick % 12 == 0 {
        let idx = ((tick / 12) as usize) % body_count.max(1);
        let sign = if (tick / 12).is_multiple_of(2) {
            1.0_f32
        } else {
            -1.0_f32
        };
        ImpulseCommand {
            target_index: idx as u32,
            impulse: Vec3::new(1.8 * sign, 2.4, -1.2 * sign),
        }
    } else {
        ImpulseCommand::none()
    }
}

fn divergent_input_for_tick(tick: u64, fork_inject_tick: u64, body_count: usize) -> ImpulseCommand {
    if tick == fork_inject_tick {
        ImpulseCommand {
            target_index: 0,
            impulse: Vec3::new(18.0, 9.5, -14.0),
        }
    } else {
        scripted_input_for_tick(tick, body_count)
    }
}

struct SliceSummary {
    seed: u64,
    total_ticks: u64,
    rewind_tick: u64,
    body_count: usize,
    keyframe_count: usize,
    seek_restored_keyframe_tick: u64,
    seek_replayed_ticks: u64,
    original_final_hash: LayeredWorldHash,
    replayed_final_hash: LayeredWorldHash,
    branch_final_hash: LayeredWorldHash,
    branch_first_divergent_tick: u64,
    telemetry: StackTelemetry,
    percentiles: PerfPercentiles,
    wall_elapsed_us: u64,
    assertion_failed: Option<String>,
}

fn execute_physics_rewind_slice(cfg: &CliConfig) -> SliceSummary {
    let wall_start = Instant::now();
    let total_ticks = cfg.total_ticks;
    let rewind_tick = total_ticks / 2;
    let fork_inject_tick = rewind_tick + 1;
    let keyframe_interval = if total_ticks >= 26 {
        13
    } else {
        (total_ticks / 3).max(1)
    };

    let timeline_cfg = TimelineConfig::new(
        keyframe_interval,
        MAX_KEYFRAMES,
        MAX_TIMELINE_MEMORY_BYTES,
        EvictionPolicy::RingOldest,
        true,
    );
    let mut timeline =
        SnapshotTimeline::new(1, timeline_cfg).expect("create physics rewind SnapshotTimeline");
    let mut driver = PhysicsRewindDriver::new(cfg.seed, cfg.body_count, cfg.tick_hz);

    let initial_kf = driver
        .capture_keyframe(0)
        .expect("capture tick-0 keyframe snapshot");
    timeline
        .record_keyframe(initial_kf)
        .expect("record tick-0 keyframe snapshot");

    let mut perf = SimPerfRecorder::with_capacity(total_ticks as usize);

    for tick in 1..=total_ticks {
        let tick_start = Instant::now();
        let payload = scripted_input_for_tick(tick, cfg.body_count).encode();
        timeline.record_input(tick, payload.clone());
        let world_hash = driver
            .step_tick(tick, Some(&payload))
            .expect("step physics tick in phase 1");
        perf.record_sample_us(u64::try_from(tick_start.elapsed().as_micros()).unwrap_or(u64::MAX));
        timeline
            .record_tick_hash(tick, world_hash)
            .expect("record tick hash in phase 1");
        if timeline.should_capture_keyframe(tick) {
            let kf = driver
                .capture_keyframe(tick)
                .expect("capture periodic keyframe snapshot");
            timeline
                .record_keyframe(kf)
                .expect("record periodic keyframe snapshot");
        }
    }

    let original_mid_hash = timeline
        .hash_at(rewind_tick)
        .expect("original run mid hash recorded");
    let original_final_hash = timeline
        .hash_at(total_ticks)
        .expect("original run final hash recorded");
    let original_telemetry = driver.ecs.telemetry;
    let positions_finite = driver.ecs.all_positions_finite();
    let keyframe_count = timeline.keyframe_count();

    let seek_outcome = timeline
        .seek_to_tick(rewind_tick, &mut driver)
        .expect("seek timeline to rewind tick");

    let mut replay_tick_mismatch: Option<u64> = None;
    for tick in (rewind_tick + 1)..=total_ticks {
        let input = timeline.input_tape().get(&tick).map(Vec::as_slice);
        let replayed_hash = driver
            .step_tick(tick, input)
            .expect("replay physics tick after rewind");
        if timeline.hash_at(tick) != Some(replayed_hash) && replay_tick_mismatch.is_none() {
            replay_tick_mismatch = Some(tick);
        }
    }
    let replayed_final_hash = driver.current_world_hash();

    let mut branch_a = timeline
        .branch_takeover(rewind_tick, 2, &mut driver)
        .expect("branch_takeover run A at rewind tick");
    for tick in (rewind_tick + 1)..=total_ticks {
        let payload = divergent_input_for_tick(tick, fork_inject_tick, cfg.body_count).encode();
        branch_a
            .branched_timeline
            .record_input(tick, payload.clone());
        let branch_hash = driver
            .step_tick(tick, Some(&payload))
            .expect("step branched run A");
        branch_a
            .branched_timeline
            .record_tick_hash(tick, branch_hash)
            .expect("record branched run A hash");
        if branch_a.branched_timeline.should_capture_keyframe(tick) {
            let kf = driver
                .capture_keyframe(tick)
                .expect("capture branched run A keyframe");
            branch_a
                .branched_timeline
                .record_keyframe(kf)
                .expect("record branched run A keyframe");
        }
    }
    let branch_a_final_hash = driver.current_world_hash();

    let diff = diff_snapshot_timelines(
        &timeline,
        &branch_a.branched_timeline,
        DesyncSearchStrategy::Binary,
    );

    let mut branch_b = timeline
        .branch_takeover(rewind_tick, 3, &mut driver)
        .expect("branch_takeover run B at rewind tick");
    for tick in (rewind_tick + 1)..=total_ticks {
        let payload = divergent_input_for_tick(tick, fork_inject_tick, cfg.body_count).encode();
        branch_b
            .branched_timeline
            .record_input(tick, payload.clone());
        let branch_hash = driver
            .step_tick(tick, Some(&payload))
            .expect("step branched run B");
        branch_b
            .branched_timeline
            .record_tick_hash(tick, branch_hash)
            .expect("record branched run B hash");
    }
    let branch_b_final_hash = driver.current_world_hash();

    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let mut assertion_failed = None;
    if !original_final_hash.verify_world_hash() {
        assertion_failed = Some(String::from("original final layered world hash invalid"));
    } else if !positions_finite {
        assertion_failed = Some(String::from(
            "dynamic rigid body transform became non-finite",
        ));
    } else if total_ticks >= 15 && original_telemetry.total_collisions == 0 {
        assertion_failed = Some(String::from("expected multi-body stacking collisions"));
    } else if total_ticks >= 15 && original_telemetry.trigger_enter == 0 {
        assertion_failed = Some(String::from("expected sensor trigger volume Enter events"));
    } else if seek_outcome.target_tick != rewind_tick
        || seek_outcome.verified_hash != original_mid_hash
    {
        assertion_failed = Some(String::from(
            "seek_to_tick restored hash mismatched original mid-tick hash",
        ));
    } else if let Some(tick) = replay_tick_mismatch {
        assertion_failed = Some(format!(
            "rewind replay hash diverged from original run at tick {tick}"
        ));
    } else if replayed_final_hash != original_final_hash {
        assertion_failed = Some(String::from(
            "rewind replay final 6-layer hash diverged from original run",
        ));
    } else if branch_a.parent_branch_id != 1 || branch_a.forked_from_tick != rewind_tick {
        assertion_failed = Some(String::from("branch_takeover lineage metadata mismatch"));
    } else if diff.status != DesyncStatus::Diverged
        || diff.first_divergent_tick != Some(fork_inject_tick)
    {
        assertion_failed = Some(format!(
            "expected deterministic divergence at tick {fork_inject_tick}, got status={} tick={:?}",
            diff.status.as_str(),
            diff.first_divergent_tick
        ));
    } else if branch_a_final_hash == original_final_hash {
        assertion_failed = Some(String::from(
            "divergent branch final hash unexpectedly matched original run",
        ));
    } else if branch_a_final_hash != branch_b_final_hash {
        assertion_failed = Some(String::from(
            "repeated branch_takeover with identical divergent input was non-deterministic",
        ));
    }

    SliceSummary {
        seed: cfg.seed,
        total_ticks,
        rewind_tick,
        body_count: cfg.body_count,
        keyframe_count,
        seek_restored_keyframe_tick: seek_outcome.restored_from_keyframe_tick,
        seek_replayed_ticks: seek_outcome.replayed_ticks,
        original_final_hash,
        replayed_final_hash,
        branch_final_hash: branch_a_final_hash,
        branch_first_divergent_tick: diff.first_divergent_tick.unwrap_or(0),
        telemetry: original_telemetry,
        percentiles: perf.percentiles(),
        wall_elapsed_us,
        assertion_failed,
    }
}

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_contract_v1_json(summary: &SliceSummary) -> String {
    let assertion_json = match summary.assertion_failed.as_deref() {
        Some(msg) => format!("\"{}\"", json_escape(msg)),
        None => String::from("null"),
    };
    let won = summary.assertion_failed.is_none();
    format!(
        "{{\"contract_version\":1,\"seed\":{},\"survived_ticks\":{},\"total_ticks\":{},\"won\":{},\"assertion_failed\":{},\"final_layered_hash\":{{\"ecs\":\"{}\",\"physics\":\"{}\",\"nav\":\"{}\",\"input\":\"{}\",\"rng_clock\":\"{}\",\"animation\":\"{}\"}},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"max_us\":{},\"wall_elapsed_us\":{}}}",
        summary.seed,
        summary.total_ticks,
        summary.total_ticks,
        won,
        assertion_json,
        hash_to_hex(&summary.replayed_final_hash.ecs_hash),
        hash_to_hex(&summary.replayed_final_hash.physics_hash),
        hash_to_hex(&summary.replayed_final_hash.nav_hash),
        hash_to_hex(&summary.replayed_final_hash.input_hash),
        hash_to_hex(&summary.replayed_final_hash.rng_clock_hash),
        hash_to_hex(&summary.replayed_final_hash.animation_hash),
        summary.percentiles.p50_us,
        summary.percentiles.p95_us,
        summary.percentiles.p99_us,
        summary.percentiles.max_us,
        summary.wall_elapsed_us,
    )
}

fn main() {
    let cfg = parse_cli();
    let _scenario = cfg.scenario.as_deref().unwrap_or("physics_rewind_slice");
    let summary = execute_physics_rewind_slice(&cfg);

    if cfg.contract_version.is_some() {
        println!("{}", format_contract_v1_json(&summary));
        if summary.assertion_failed.is_some() {
            process::exit(1);
        }
        return;
    }

    if let Some(reason) = summary.assertion_failed.as_deref() {
        panic!("physics_rewind_slice assertion failed: {reason}");
    }

    println!(
        "physics_rewind_slice OK | seed={} | ticks={} | rewind={} | bodies={} | keyframes={} | seek_kf={} (+{} ticks) | collisions={} | triggers(enter={},stay={},exit={}) | world_hash={}.. | replay_match=true | branch_diverge_tick={} | branch_hash={}.. | p95={}us",
        summary.seed,
        summary.total_ticks,
        summary.rewind_tick,
        summary.body_count,
        summary.keyframe_count,
        summary.seek_restored_keyframe_tick,
        summary.seek_replayed_ticks,
        summary.telemetry.total_collisions,
        summary.telemetry.trigger_enter,
        summary.telemetry.trigger_stay,
        summary.telemetry.trigger_exit,
        format_hash_prefix(&summary.original_final_hash.world_hash),
        summary.branch_first_divergent_tick,
        format_hash_prefix(&summary.branch_final_hash.world_hash),
        summary.percentiles.p95_us,
    );
}

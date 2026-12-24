//! `unbound-engine-core` 无头确定性 600 Tick 回归、宏集成与静态红线验收测试。

use std::fs;
use std::path::Path;

use unbound_engine_core::{
    CircleBody, DeterministicHasher, DeterministicRng, DirtyDomain, EngineApp, Entity, EntityFlags,
    FieldKind, FieldValue, GlobalTransform, InputState, InspectError, Inspectable, NumericRange,
    Plugin, PreviousTransform, Quat, SpatialHashGrid, Stage, Transform, Vec2, Vec3,
    par_map_deterministic, propagate_transforms, set_parent, solve_circle_separations,
};

#[derive(Debug, Clone, Copy)]
struct Velocity(Vec3);

#[derive(Debug, Clone, Copy)]
struct SimPulseEvent {
    tick: u64,
    active_entities: usize,
}

#[derive(Default)]
struct InputTape {
    frames: Vec<InputState>,
}

#[derive(Default)]
struct ExtractSummary {
    extracted_frames: u64,
    last_pulse_count: usize,
    last_pulse_tick: u64,
    last_active_entities: usize,
    last_hash: u64,
}

#[derive(Default)]
struct SpatialScratch {
    grid: Option<SpatialHashGrid>,
    scratch: Vec<u64>,
}

struct HeadlessSimPlugin {
    seed: u64,
    tape: Vec<InputState>,
}

impl Plugin for HeadlessSimPlugin {
    fn name(&self) -> &'static str {
        "headless_sim_plugin"
    }

    fn build(&self, app: &mut EngineApp) {
        app.insert_resource(DeterministicRng::new(self.seed))
            .insert_resource(InputTape {
                frames: self.tape.clone(),
            })
            .insert_resource(ExtractSummary::default())
            .insert_resource(SpatialScratch {
                grid: Some(SpatialHashGrid::new(2.0)),
                scratch: Vec::new(),
            })
            .register_event::<SimPulseEvent>()
            .add_system(Stage::Init, "spawn_initial_hierarchy", |ctx| {
                let mut rng = *ctx
                    .resources
                    .get::<DeterministicRng>()
                    .expect("rng resource");
                let root = ctx.world.spawn((
                    Transform::from_xyz(0.0, 0.0, 0.0),
                    PreviousTransform(Transform::IDENTITY),
                    Velocity(Vec3::ZERO),
                    EntityFlags::DEFAULT_ALIVE,
                ));
                ctx.dirty.mark(DirtyDomain::Transform, root);

                for idx in 0..24_u32 {
                    let pos = Vec3::new(rng.range_f32(-6.0, 6.0), 0.0, rng.range_f32(-6.0, 6.0));
                    let dir = rng.unit_circle_dir();
                    let child = ctx.world.spawn((
                        Transform::from_translation(pos),
                        PreviousTransform(Transform::from_translation(pos)),
                        Velocity(Vec3::new(dir.x * 1.5, 0.0, dir.y * 1.5)),
                        EntityFlags::DEFAULT_ALIVE,
                    ));
                    if idx % 4 == 0 {
                        set_parent(ctx.world, child, root, Some(ctx.dirty))
                            .expect("valid child attachment");
                    } else {
                        ctx.dirty.mark(DirtyDomain::Transform, child);
                    }
                }
                *ctx.resources
                    .get_mut::<DeterministicRng>()
                    .expect("rng resource") = rng;
                let _ = propagate_transforms(ctx.world, Some(ctx.dirty));
            })
            .add_system_with_order(
                Stage::FixedUpdate,
                -10,
                "step_kinematics_and_crowd",
                |ctx| {
                    let dt = ctx.time.fixed_dt;
                    let tick = ctx.time.tick;
                    let input = ctx
                        .resources
                        .get::<InputTape>()
                        .and_then(|tape| tape.frames.get((tick as usize).saturating_sub(1)))
                        .copied()
                        .unwrap_or_default();

                    let mut rng = *ctx
                        .resources
                        .get::<DeterministicRng>()
                        .expect("rng resource");

                    let entities = ctx.world.query_entities_sorted::<(&Transform, &Velocity)>();
                    let mut bodies = Vec::with_capacity(entities.len());

                    for &entity in &entities {
                        let current = *ctx.world.get::<Transform>(entity).expect("transform");
                        let _ = ctx.world.insert_one(entity, PreviousTransform(current));

                        let mut vel = ctx.world.get::<Velocity>(entity).expect("velocity").0;
                        let jitter = rng.unit_circle_dir() * 0.05;
                        vel.x += input.move_axis.x * 0.25 + jitter.x;
                        vel.z += input.move_axis.y * 0.25 + jitter.y;
                        vel *= 0.96;

                        let next_pos = current.translation + vel * dt;
                        let next_rot = Quat::from_rotation_y((tick as f32) * 0.01);
                        let next_tf = Transform::from_translation(next_pos).with_rotation(next_rot);

                        if let Ok(mut tf_ref) = ctx.world.get_mut::<Transform>(entity) {
                            *tf_ref = next_tf;
                        }
                        if let Ok(mut vel_ref) = ctx.world.get_mut::<Velocity>(entity) {
                            vel_ref.0 = vel;
                        }
                        if let Ok(mut flags) = ctx.world.get_mut::<EntityFlags>(entity) {
                            flags.set(EntityFlags::PAUSED, input.pause_pressed);
                        }
                        ctx.dirty.mark(DirtyDomain::Transform, entity);

                        bodies.push(CircleBody {
                            id: entity.to_bits().get(),
                            position: Vec2::new(next_pos.x, next_pos.z),
                            radius: 0.45,
                        });
                    }

                    // 执行局部并行保序映射 + 空间哈希确定性分离。
                    let radii_checks = par_map_deterministic(&bodies, |_, b| b.radius * 2.0);
                    debug_assert_eq!(radii_checks.len(), bodies.len());

                    if let Some(spatial) = ctx.resources.get_mut::<SpatialScratch>()
                        && let Some(grid) = spatial.grid.as_mut()
                    {
                        solve_circle_separations(&mut bodies, grid, &mut spatial.scratch, 0.5, 0.5);
                    }

                    for body in bodies {
                        if let Some(entity) = Entity::from_bits(body.id)
                            && let Ok(mut tf) = ctx.world.get_mut::<Transform>(entity)
                        {
                            tf.translation.x = body.position.x;
                            tf.translation.z = body.position.y;
                        }
                    }

                    *ctx.resources
                        .get_mut::<DeterministicRng>()
                        .expect("rng resource") = rng;

                    let _ = propagate_transforms(ctx.world, Some(ctx.dirty));
                    ctx.events.send(SimPulseEvent {
                        tick,
                        active_entities: entities.len(),
                    });
                },
            )
            .add_system(Stage::Update, "consume_events", |ctx| {
                let pulses = ctx.events.read::<SimPulseEvent>();
                let count = pulses.len();
                let mut last_tick = 0_u64;
                let mut last_active = 0_usize;
                for pulse in pulses {
                    last_tick = pulse.tick;
                    last_active = pulse.active_entities;
                }
                if let Some(summary) = ctx.resources.get_mut::<ExtractSummary>() {
                    summary.last_pulse_count = count;
                    summary.last_pulse_tick = last_tick;
                    summary.last_active_entities = last_active;
                }
            })
            .add_system(Stage::RenderExtract, "compute_world_hash", |ctx| {
                let mut hasher = DeterministicHasher::new();
                hasher.write_u64(ctx.time.tick);
                let entities = ctx.world.entities_sorted();
                hasher.write_u64(entities.len() as u64);
                for entity in entities {
                    hasher.write_u64(entity.to_bits().get());
                    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
                        hasher.write_transform(&global.to_transform());
                    }
                    if let Ok(flags) = ctx.world.get::<EntityFlags>(entity) {
                        hasher.write_u64(flags.bits());
                    }
                }
                let hash = hasher.finish();
                if let Some(summary) = ctx.resources.get_mut::<ExtractSummary>() {
                    summary.extracted_frames = summary.extracted_frames.saturating_add(1);
                    summary.last_hash = hash;
                }
            });
    }
}

fn build_input_tape(ticks: usize) -> Vec<InputState> {
    (0..ticks)
        .map(|i| {
            let phase = (i as f32) * 0.1;
            InputState {
                move_axis: Vec2::new(phase.cos(), phase.sin()).normalize_or_zero(),
                aim_dir: Some(Vec2::new(1.0, 0.0)),
                pause_pressed: i % 120 == 0,
                confirm_pressed: i % 45 == 0,
                select_card_hotkey: if i % 90 == 0 {
                    Some((i % 3) as u8)
                } else {
                    None
                },
            }
        })
        .collect()
}

fn run_600_ticks(seed: u64, tape: &[InputState]) -> (Vec<u64>, u64) {
    let mut app = EngineApp::new();
    app.add_plugin(HeadlessSimPlugin {
        seed,
        tape: tape.to_vec(),
    });

    let mut checkpoints = Vec::with_capacity(6);
    for _ in 0..6 {
        app.step_fixed_ticks(100);
        let summary = app.resources().get::<ExtractSummary>().expect("summary");
        checkpoints.push(summary.last_hash);
    }
    let summary = app.resources().get::<ExtractSummary>().expect("summary");
    assert_eq!(app.tick(), 600);
    assert_eq!(summary.extracted_frames, 600);
    assert!(summary.last_pulse_count >= 1);
    assert!(summary.last_pulse_tick > 0);
    assert_eq!(summary.last_active_entities, 25);
    (checkpoints, summary.last_hash)
}

#[test]
fn headless_600_tick_simulation_is_bit_for_bit_deterministic() {
    let tape = build_input_tape(600);
    let (checkpoints_a, hash_a) = run_600_ticks(0xA1B2_C3D4_E5F6_0708, &tape);
    let (checkpoints_b, hash_b) = run_600_ticks(0xA1B2_C3D4_E5F6_0708, &tape);
    assert_eq!(checkpoints_a, checkpoints_b);
    assert_eq!(hash_a, hash_b);

    let (_, hash_diff_seed) = run_600_ticks(0x1111_2222_3333_4444, &tape);
    assert_ne!(hash_a, hash_diff_seed);
}

#[derive(Debug, Inspectable)]
struct TurretConfig {
    #[inspect(min = -45.0, max = 45.0, step = 1.5)]
    pitch_deg: f32,
    #[inspect(min = 1, max = 10, step = 1)]
    burst_count: u32,
    #[inspect(readonly)]
    tag: String,
    aim_origin: Vec3,
    enabled: bool,
    #[inspect(skip)]
    secret_nonce: u64,
}

#[test]
fn derive_inspectable_integration_works_across_crate_boundary() {
    assert_eq!(TurretConfig::type_name(), "TurretConfig");
    let metas = TurretConfig::fields();
    assert_eq!(metas.len(), 5);
    assert_eq!(metas[0].name, "pitch_deg");
    assert_eq!(metas[0].kind, FieldKind::F32);
    assert_eq!(
        metas[0].range,
        Some(NumericRange {
            min: Some(-45.0),
            max: Some(45.0),
            step: Some(1.5),
        })
    );
    assert!(metas[2].read_only);

    let mut cfg = TurretConfig {
        pitch_deg: 0.0,
        burst_count: 3,
        tag: "mk2".to_string(),
        aim_origin: Vec3::new(0.0, 2.0, 0.0),
        enabled: true,
        secret_nonce: 99,
    };

    cfg.set_field("pitch_deg", FieldValue::F32(-30.0))
        .expect("valid negative pitch");
    assert_eq!(cfg.get_field("pitch_deg"), Ok(FieldValue::F32(-30.0)));
    assert!(matches!(
        cfg.set_field("pitch_deg", FieldValue::F32(-60.0)),
        Err(InspectError::OutOfRange { .. })
    ));
    assert!(matches!(
        cfg.set_field("tag", FieldValue::String("mk3".to_string())),
        Err(InspectError::ReadOnly(_))
    ));
    assert_eq!(cfg.secret_nonce, 99);
}

#[test]
fn core_sources_have_zero_hashmap_wallclock_or_gpu_dependencies() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let entries = fs::read_dir(&src_dir).expect("core src dir must be readable");
    let mut checked = 0_usize;
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(&path).expect("rs file must be readable");
        let code_only: String = content
            .lines()
            .filter(|line| {
                let trimmed = line.trim_start();
                !trimmed.starts_with("//")
            })
            .collect::<Vec<_>>()
            .join("\n");

        for forbidden in [
            "std::collections::HashMap",
            "std::collections::HashSet",
            "RandomState",
            "std::time::Instant",
            "std::time::SystemTime",
            "wgpu",
            "winit",
            "gilrs",
        ] {
            assert!(
                !code_only.contains(forbidden),
                "core source {} must not use `{forbidden}`",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(checked >= 10, "expected core source files to be audited");
}

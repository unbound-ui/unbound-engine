use std::env;
use std::f32::consts::TAU;
use std::process;
use std::time::Instant;

use unbound_engine::core::spatial::{SpatialHashGrid, segment_circle_hit};
use unbound_engine::core::{
    Blake3Hasher, DeterministicRng, EngineApp, Entity, LayeredWorldHash, PerfPercentiles,
    PreviousTransform, SimPerfRecorder, Transform, Vec2, Vec3, hash_to_hex,
};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};

const DEFAULT_SEED: u64 = 0xB011_E74E_2026_0001;
const DEFAULT_TICKS: u64 = 240;
const DEFAULT_INITIAL_BULLETS: usize = 3072;
const MAX_ACTIVE_BULLETS: usize = 4096;
const WAVE_INTERVAL_TICKS: u64 = 15;
const WAVE_BURST_COUNT: usize = 128;
const CHECKPOINT_INTERVAL: u64 = 30;
const FIXED_DT: f32 = 1.0 / 60.0;
const ARENA_HALF_EXTENT: f32 = 32.0;
const SPATIAL_CELL_SIZE: f32 = 2.0;
const PLAYER_HIT_RADIUS: f32 = 0.35;
const PLAYER_GRAZE_RADIUS: f32 = 1.45;
const BULLET_RADIUS: f32 = 0.22;
const BARRIER_COUNT: usize = 4;
const BARRIER_RADIUS: f32 = 1.25;

#[derive(Debug, Clone, Copy)]
struct CliOptions {
    seed: u64,
    total_ticks: u64,
    initial_bullets: usize,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            seed: DEFAULT_SEED,
            total_ticks: DEFAULT_TICKS,
            initial_bullets: DEFAULT_INITIAL_BULLETS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BulletTag {
    emitter_id: u16,
    ttl_ticks: u16,
}

#[derive(Debug, Clone, Copy)]
struct BulletSlot {
    entity: Entity,
    pos: Vec2,
    vel: Vec2,
    spin_rad_per_sec: f32,
    ttl_ticks: u16,
    emitter_id: u16,
    grazed: bool,
}

#[derive(Debug, Clone, Copy)]
struct BarrierTarget {
    pos: Vec2,
    radius: f32,
}

struct StressRunResult {
    checkpoint_hashes: Vec<(u64, LayeredWorldHash)>,
    final_world_hash: LayeredWorldHash,
    bullet_state_hash: [u8; 32],
    perf: PerfPercentiles,
    elapsed_secs: f64,
    total_spawned: u64,
    total_recycled: u64,
    total_hits: u64,
    total_grazes: u64,
    total_barrier_absorbs: u64,
    total_bullet_steps: u64,
    peak_active_bullets: usize,
    final_active_bullets: usize,
    final_world_entities: usize,
}

fn fail_cli(message: &str) -> ! {
    eprintln!("bullet_hell_stress_slice error: {message}");
    process::exit(2);
}

fn parse_required_arg<T: std::str::FromStr>(args: &mut env::Args, flag: &str) -> T {
    let raw = args
        .next()
        .unwrap_or_else(|| fail_cli(&format!("missing value for `{flag}`")));
    raw.parse::<T>()
        .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `{flag}`")))
}

fn parse_cli() -> CliOptions {
    let mut opts = CliOptions::default();
    let mut args = env::args();
    let _ = args.next();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--seed" => {
                opts.seed = parse_required_arg(&mut args, "--seed");
            }
            "--ticks" => {
                let parsed: u64 = parse_required_arg(&mut args, "--ticks");
                if parsed == 0 {
                    fail_cli("`--ticks` must be greater than 0");
                }
                opts.total_ticks = parsed;
            }
            "--bullets" => {
                let parsed: usize = parse_required_arg(&mut args, "--bullets");
                if parsed == 0 {
                    fail_cli("`--bullets` must be greater than 0");
                }
                opts.initial_bullets = parsed;
            }
            _ => {}
        }
    }
    opts
}

fn player_position_at_tick(tick: u64) -> Vec2 {
    let t = (tick as f32) * FIXED_DT;
    let x = (t * 0.95).sin() * 11.5;
    let y = (t * 1.90).sin() * 6.5;
    Vec2::new(x, y)
}

fn barrier_targets_at_tick(tick: u64) -> [BarrierTarget; BARRIER_COUNT] {
    let base_angle = (tick as f32) * FIXED_DT * 0.65;
    let orbit_radius = 15.0;
    let angle_1 = base_angle + TAU * 0.25;
    let angle_2 = base_angle + TAU * 0.5;
    let angle_3 = base_angle + TAU * 0.75;
    [
        BarrierTarget {
            pos: Vec2::new(
                base_angle.cos() * orbit_radius,
                base_angle.sin() * orbit_radius,
            ),
            radius: BARRIER_RADIUS,
        },
        BarrierTarget {
            pos: Vec2::new(angle_1.cos() * orbit_radius, angle_1.sin() * orbit_radius),
            radius: BARRIER_RADIUS,
        },
        BarrierTarget {
            pos: Vec2::new(angle_2.cos() * orbit_radius, angle_2.sin() * orbit_radius),
            radius: BARRIER_RADIUS,
        },
        BarrierTarget {
            pos: Vec2::new(angle_3.cos() * orbit_radius, angle_3.sin() * orbit_radius),
            radius: BARRIER_RADIUS,
        },
    ]
}

fn spawn_bullet_wave(
    app: &mut EngineApp,
    slots: &mut Vec<BulletSlot>,
    count: usize,
    tick: u64,
    emitter_id: u16,
) -> usize {
    if count == 0 {
        return 0;
    }

    let mut specs = Vec::with_capacity(count);
    {
        let rng = app
            .resources_mut()
            .get_mut::<DeterministicRng>()
            .expect("DeterministicRng registered in headless app");
        let phase_offset = (tick as f32) * 0.13 + f32::from(emitter_id) * 0.7;
        for idx in 0..count {
            let frac = (idx as f32) / (count as f32);
            let angle = phase_offset + frac * TAU * 3.0;
            let ring_radius = 2.0 + rng.range_f32(0.0, 22.0);
            let pos = Vec2::new(angle.cos() * ring_radius, angle.sin() * ring_radius);
            let speed = 5.5 + rng.range_f32(0.0, 9.5);
            let vel = Vec2::new(angle.cos() * speed, angle.sin() * speed);
            let spin_rad_per_sec = if idx % 2 == 0 { 0.45 } else { -0.45 };
            let ttl_ticks = 90 + (rng.next_u64() % 150) as u16;
            specs.push((pos, vel, spin_rad_per_sec, ttl_ticks));
        }
    }

    let bundles = specs.iter().map(|&(pos, _, _, ttl_ticks)| {
        let tf = Transform::from_translation(Vec3::new(pos.x, 0.5, pos.y));
        (
            tf,
            PreviousTransform(tf),
            BulletTag {
                emitter_id,
                ttl_ticks,
            },
        )
    });
    let entities = app.world_mut().spawn_batch(bundles);
    assert_eq!(entities.len(), specs.len());

    for (entity, (pos, vel, spin_rad_per_sec, ttl_ticks)) in entities.into_iter().zip(specs) {
        slots.push(BulletSlot {
            entity,
            pos,
            vel,
            spin_rad_per_sec,
            ttl_ticks,
            emitter_id,
            grazed: false,
        });
    }
    count
}

#[allow(clippy::too_many_arguments)]
fn compute_bullet_state_hash(
    app: &EngineApp,
    player_pos: Vec2,
    total_spawned: u64,
    total_recycled: u64,
    total_hits: u64,
    total_grazes: u64,
    total_barrier_absorbs: u64,
    slots: &[BulletSlot],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_vec2(player_pos);
    hasher.write_u64(total_spawned);
    hasher.write_u64(total_recycled);
    hasher.write_u64(total_hits);
    hasher.write_u64(total_grazes);
    hasher.write_u64(total_barrier_absorbs);
    hasher.write_u64(slots.len() as u64);
    for slot in slots {
        let tag = app
            .world()
            .get::<BulletTag>(slot.entity)
            .expect("surviving bullet entity must hold BulletTag");
        assert_eq!(tag.emitter_id, slot.emitter_id);
        assert_eq!(tag.ttl_ticks, slot.ttl_ticks);
        hasher.write_u64(slot.entity.to_bits().get());
        hasher.write_vec2(slot.pos);
        hasher.write_vec2(slot.vel);
        hasher.write_u32(u32::from(tag.ttl_ticks));
        hasher.write_u32(u32::from(tag.emitter_id));
        hasher.write_bool(slot.grazed);
    }
    hasher.finalize()
}

fn run_bullet_hell_stress(opts: CliOptions) -> StressRunResult {
    let mut app = assemble_headless_app(opts.seed);
    let max_active = MAX_ACTIVE_BULLETS.max(opts.initial_bullets);
    let origin = Transform::from_translation(Vec3::new(0.0, 0.5, 0.0));
    let player_entity = app.world_mut().spawn((origin, PreviousTransform(origin)));

    let mut slots = Vec::with_capacity(max_active);
    let mut spatial_grid = SpatialHashGrid::new(SPATIAL_CELL_SIZE);
    let mut query_hits = Vec::with_capacity(256);
    let mut recycle_flags = Vec::with_capacity(max_active);
    let mut prev_positions = Vec::with_capacity(max_active);
    let mut perf_recorder = SimPerfRecorder::with_capacity(opts.total_ticks as usize);
    let mut checkpoint_hashes = Vec::new();

    let initial_spawned = spawn_bullet_wave(&mut app, &mut slots, opts.initial_bullets, 0, 0);
    let mut total_spawned = initial_spawned as u64;
    let mut total_recycled = 0_u64;
    let mut total_hits = 0_u64;
    let mut total_grazes = 0_u64;
    let mut total_barrier_absorbs = 0_u64;
    let mut total_bullet_steps = 0_u64;
    let mut peak_active_bullets = slots.len();
    let mut player_pos = player_position_at_tick(0);

    let run_start = Instant::now();

    for tick in 1..=opts.total_ticks {
        let tick_start = Instant::now();

        app.step_fixed_ticks(1);

        let prev_player_pos = player_pos;
        player_pos = player_position_at_tick(tick);
        let prev_player_world = Vec3::new(prev_player_pos.x, 0.5, prev_player_pos.y);
        let curr_player_world = Vec3::new(player_pos.x, 0.5, player_pos.y);
        if let Ok(mut prev_tf) = app.world_mut().get_mut::<PreviousTransform>(player_entity) {
            prev_tf.0 = Transform::from_translation(prev_player_world);
        }
        if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(player_entity) {
            tf.translation = curr_player_world;
        }

        if tick % WAVE_INTERVAL_TICKS == 0 && slots.len() < max_active {
            let room = max_active - slots.len();
            let batch = WAVE_BURST_COUNT.min(room);
            let emitter_id = ((tick / WAVE_INTERVAL_TICKS) % 4) as u16;
            let spawned = spawn_bullet_wave(&mut app, &mut slots, batch, tick, emitter_id);
            total_spawned = total_spawned.saturating_add(spawned as u64);
        }

        peak_active_bullets = peak_active_bullets.max(slots.len());
        total_bullet_steps = total_bullet_steps.saturating_add(slots.len() as u64);

        spatial_grid.clear();
        prev_positions.clear();
        recycle_flags.clear();
        recycle_flags.resize(slots.len(), false);

        for (idx, slot) in slots.iter_mut().enumerate() {
            let prev_pos = slot.pos;
            prev_positions.push(prev_pos);

            let rot_angle = slot.spin_rad_per_sec * FIXED_DT;
            let (sin_a, cos_a) = rot_angle.sin_cos();
            let vx = slot.vel.x * cos_a - slot.vel.y * sin_a;
            let vy = slot.vel.x * sin_a + slot.vel.y * cos_a;
            slot.vel = Vec2::new(vx, vy);
            slot.pos += slot.vel * FIXED_DT;
            slot.ttl_ticks = slot.ttl_ticks.saturating_sub(1);

            let out_of_bounds =
                slot.pos.x.abs() > ARENA_HALF_EXTENT || slot.pos.y.abs() > ARENA_HALF_EXTENT;
            if slot.ttl_ticks == 0 || out_of_bounds {
                recycle_flags[idx] = true;
            } else {
                spatial_grid.insert(idx as u64, slot.pos);
            }
        }

        let player_query_radius = PLAYER_GRAZE_RADIUS + BULLET_RADIUS + 0.5;
        spatial_grid.query_radius_into(player_pos, player_query_radius, &mut query_hits);
        for &raw_idx in &query_hits {
            let idx = raw_idx as usize;
            if recycle_flags[idx] {
                continue;
            }
            let prev_pos = prev_positions[idx];
            let curr_pos = slots[idx].pos;
            if segment_circle_hit(
                prev_pos,
                curr_pos,
                player_pos,
                PLAYER_HIT_RADIUS + BULLET_RADIUS,
            )
            .is_some()
            {
                recycle_flags[idx] = true;
                total_hits = total_hits.saturating_add(1);
            } else if !slots[idx].grazed
                && segment_circle_hit(
                    prev_pos,
                    curr_pos,
                    player_pos,
                    PLAYER_GRAZE_RADIUS + BULLET_RADIUS,
                )
                .is_some()
            {
                slots[idx].grazed = true;
                total_grazes = total_grazes.saturating_add(1);
            }
        }

        let barriers = barrier_targets_at_tick(tick);
        for barrier in barriers {
            let query_radius = barrier.radius + BULLET_RADIUS + 0.5;
            spatial_grid.query_radius_into(barrier.pos, query_radius, &mut query_hits);
            for &raw_idx in &query_hits {
                let idx = raw_idx as usize;
                if recycle_flags[idx] {
                    continue;
                }
                if segment_circle_hit(
                    prev_positions[idx],
                    slots[idx].pos,
                    barrier.pos,
                    barrier.radius + BULLET_RADIUS,
                )
                .is_some()
                {
                    recycle_flags[idx] = true;
                    total_barrier_absorbs = total_barrier_absorbs.saturating_add(1);
                }
            }
        }

        let mut write_idx = 0_usize;
        for read_idx in 0..slots.len() {
            let slot = slots[read_idx];
            if recycle_flags[read_idx] {
                app.world_mut()
                    .despawn(slot.entity)
                    .expect("active bullet entity must exist for despawn");
                total_recycled = total_recycled.saturating_add(1);
            } else {
                let prev_pos = prev_positions[read_idx];
                let prev_world = Vec3::new(prev_pos.x, 0.5, prev_pos.y);
                let curr_world = Vec3::new(slot.pos.x, 0.5, slot.pos.y);
                if let Ok(mut prev_tf) = app.world_mut().get_mut::<PreviousTransform>(slot.entity) {
                    prev_tf.0 = Transform::from_translation(prev_world);
                }
                if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(slot.entity) {
                    tf.translation = curr_world;
                }
                if let Ok(mut tag) = app.world_mut().get_mut::<BulletTag>(slot.entity) {
                    tag.ttl_ticks = slot.ttl_ticks;
                }
                slots[write_idx] = slot;
                write_idx += 1;
            }
        }
        slots.truncate(write_idx);

        if tick % CHECKPOINT_INTERVAL == 0 || tick == opts.total_ticks {
            checkpoint_hashes.push((tick, compute_layered_world_hash(&app)));
        }

        perf_recorder.record_sample_us(tick_start.elapsed().as_micros() as u64);
    }

    let elapsed_secs = run_start.elapsed().as_secs_f64();
    let final_world_hash = compute_layered_world_hash(&app);
    let bullet_state_hash = compute_bullet_state_hash(
        &app,
        player_pos,
        total_spawned,
        total_recycled,
        total_hits,
        total_grazes,
        total_barrier_absorbs,
        &slots,
    );

    StressRunResult {
        checkpoint_hashes,
        final_world_hash,
        bullet_state_hash,
        perf: perf_recorder.percentiles(),
        elapsed_secs,
        total_spawned,
        total_recycled,
        total_hits,
        total_grazes,
        total_barrier_absorbs,
        total_bullet_steps,
        peak_active_bullets,
        final_active_bullets: slots.len(),
        final_world_entities: app.world().alive_count(),
    }
}

fn main() {
    let opts = parse_cli();
    let run_a = run_bullet_hell_stress(opts);
    let run_b = run_bullet_hell_stress(opts);

    assert_eq!(
        run_a.checkpoint_hashes.len(),
        run_b.checkpoint_hashes.len(),
        "checkpoint count diverged across dual runs"
    );
    for ((tick_a, hash_a), (tick_b, hash_b)) in run_a
        .checkpoint_hashes
        .iter()
        .zip(run_b.checkpoint_hashes.iter())
    {
        assert_eq!(tick_a, tick_b);
        assert_eq!(
            hash_a, hash_b,
            "LayeredWorldHash diverged at checkpoint tick {tick_a}"
        );
    }
    assert_eq!(
        run_a.final_world_hash, run_b.final_world_hash,
        "final LayeredWorldHash diverged across dual runs"
    );
    assert_eq!(
        run_a.bullet_state_hash, run_b.bullet_state_hash,
        "bullet state hash diverged across dual runs"
    );
    assert_eq!(run_a.total_spawned, run_b.total_spawned);
    assert_eq!(run_a.total_recycled, run_b.total_recycled);
    assert_eq!(run_a.total_hits, run_b.total_hits);
    assert_eq!(run_a.total_grazes, run_b.total_grazes);
    assert_eq!(run_a.total_barrier_absorbs, run_b.total_barrier_absorbs);
    assert_eq!(run_a.peak_active_bullets, run_b.peak_active_bullets);
    assert_eq!(run_a.final_active_bullets, run_b.final_active_bullets);
    assert_eq!(run_a.final_world_entities, run_a.final_active_bullets + 1);
    assert!(
        run_a.total_spawned >= opts.initial_bullets as u64,
        "stress slice must spawn at least the configured initial bullet batch"
    );
    assert!(
        run_a.total_recycled > 0,
        "stress slice must recycle expired or collided bullets"
    );

    let safe_secs = run_a.elapsed_secs.max(1e-6);
    let ticks_per_sec = (opts.total_ticks as f64) / safe_secs;
    let bullet_steps_per_sec = (run_a.total_bullet_steps as f64) / safe_secs;
    let world_hex = hash_to_hex(&run_a.final_world_hash.world_hash);
    let bullet_hex = hash_to_hex(&run_a.bullet_state_hash);

    println!(
        "bullet_hell_stress_slice OK | determinism=PASS | seed=0x{:016x} | ticks={} | spawned={} | recycled={} | peak_active={} | final_active={} | hits={} | grazes={} | barrier_absorbs={} | frame_us=(p50={},p95={},p99={},max={}) | throughput=({:.1} ticks/s, {:.0} bullet_steps/s) | checkpoints={} | world_hash={}.. | bullet_hash={}..",
        opts.seed,
        opts.total_ticks,
        run_a.total_spawned,
        run_a.total_recycled,
        run_a.peak_active_bullets,
        run_a.final_active_bullets,
        run_a.total_hits,
        run_a.total_grazes,
        run_a.total_barrier_absorbs,
        run_a.perf.p50_us,
        run_a.perf.p95_us,
        run_a.perf.p99_us,
        run_a.perf.max_us,
        ticks_per_sec,
        bullet_steps_per_sec,
        run_a.checkpoint_hashes.len(),
        &world_hex[..16],
        &bullet_hex[..16],
    );
}

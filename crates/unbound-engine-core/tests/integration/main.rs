mod aggro_threat_table;
mod alloc_guard_p2;
mod command_ledger;
mod cooldown_charge_tracker;
mod deterministic_combat_hit_window_ledger;
mod deterministic_combo_chain_decay_ledger;
mod deterministic_cooldown_charge_recharge_ledger;
mod deterministic_status_effect_stack_ledger;
mod deterministic_task_budget;
mod e3_behavior_tree_blackboard;
mod e3_gameplay_primitives;
mod e3_scene_stack;
mod e5_profiler_flamegraph;
mod ecs_determinism_stress;
mod faction_reputation_ledger_tests;
mod loot_table_pity_roller;
mod quest_objective_dag_tracker_tests;
mod resource_pool_regen_ledger;
mod schedule_conditions_tests;
mod spatial_event_bus;
mod state_schedule;
mod status_effect_stack_ledger;
mod time_machine;
mod time_scale_scheduler;
mod utility_scorer;
mod w4_core_stress;
mod w5_command_buffer_and_hierarchy;
mod w5_core_stress;
mod w5_event_bus_and_schedule;
mod wf1_det_hash;
mod wf1_schedule_dag;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{
    AllocBudgetReport, AllocSnapshot, Blake3Hasher, BudgetVerdict, CircleBody, DeterministicHasher,
    DeterministicRng, DirtyDomain, EngineApp, Entity, EntityFlags, FieldKind, FieldValue,
    FixedTimestepClock, GlobalTransform, HashLayer, InputState, InspectError, Inspectable,
    LayeredWorldHash, NumericRange, PerfBudgetBaseline, PerfPercentiles, PieParticipant, Plugin,
    PreviousTransform, Quat, SimPerfRecorder, SpatialHashGrid, SpatialHashGrid2D,
    SpatialHashGrid3D, Stage, Transform, Vec2, Vec3, blake3_hash, evaluate_budget, hash_rng_clock,
    hash_to_hex, par_map_deterministic, propagate_transforms, set_parent, solve_circle_separations,
    solve_circle_separations_with_scratch,
};

struct ThreadCountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for ThreadCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: ThreadCountingAllocator = ThreadCountingAllocator;

fn measure_thread_allocations<F: FnOnce()>(f: F) -> usize {
    THREAD_ALLOCATIONS.with(|count| count.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    THREAD_ALLOCATIONS.with(Cell::get)
}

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

struct MockPieSubsystem {
    name: &'static str,
    committed_value: u64,
    transient_buffer: Vec<u64>,
    saved_value: Option<u64>,
}

impl PieParticipant for MockPieSubsystem {
    fn participant_name(&self) -> &'static str {
        self.name
    }

    fn capture_pie_snapshot(&mut self) {
        self.saved_value = Some(self.committed_value);
    }

    fn reset_pie_state(&mut self) {
        self.transient_buffer.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(value) = self.saved_value.take() {
            self.committed_value = value;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(self.name);
        hasher.write_u64(self.committed_value);
        hasher.write_u64(self.transient_buffer.len() as u64);
        for &item in &self.transient_buffer {
            hasher.write_u64(item);
        }
        hasher.finalize()
    }
}

#[test]
fn pie_participant_contract_supports_dynamic_dispatch_and_zero_leak_rollback() {
    let mut nav = MockPieSubsystem {
        name: "nav",
        committed_value: 101,
        transient_buffer: Vec::new(),
        saved_value: None,
    };
    let mut input = MockPieSubsystem {
        name: "input",
        committed_value: 202,
        transient_buffer: Vec::new(),
        saved_value: None,
    };

    let pre_hashes = [nav.state_hash(), input.state_hash()];
    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [&mut nav, &mut input];
        for participant in participants.iter_mut() {
            participant.capture_pie_snapshot();
        }
    }

    nav.committed_value = 9001;
    nav.transient_buffer.extend_from_slice(&[7, 8, 9]);
    input.committed_value = 9002;
    input.transient_buffer.push(42);
    assert_ne!(nav.state_hash(), pre_hashes[0]);
    assert_ne!(input.state_hash(), pre_hashes[1]);

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [&mut nav, &mut input];
        assert_eq!(participants[0].participant_name(), "nav");
        assert_eq!(participants[1].participant_name(), "input");
        for participant in participants.iter_mut() {
            participant.reset_pie_state();
            participant.restore_pie_snapshot();
        }
    }

    assert_eq!(nav.state_hash(), pre_hashes[0]);
    assert_eq!(input.state_hash(), pre_hashes[1]);
    assert!(nav.transient_buffer.is_empty());
    assert!(input.transient_buffer.is_empty());
}

#[test]
fn layered_world_hash_normalizes_floats_and_isolates_all_six_sublayers() {
    let rng = DeterministicRng::new(0xDEAD_BEEF);
    let mut clock = FixedTimestepClock::default();
    let _ = clock.advance(1.0 / 60.0);

    let mut ecs_a = Blake3Hasher::new();
    ecs_a.write_transform(&Transform::from_xyz(0.0, -0.0, f32::NAN));
    let mut ecs_b = Blake3Hasher::new();
    ecs_b.write_transform(&Transform::from_xyz(-0.0, 0.0, f32::from_bits(0xFFC0_7777)));
    assert_eq!(ecs_a.finalize(), ecs_b.finalize());

    let baseline = LayeredWorldHash::from_layers(
        ecs_a.finalize(),
        blake3_hash(b"physics:v1"),
        blake3_hash(b"nav:v1"),
        blake3_hash(b"input:v1"),
        hash_rng_clock(&rng, &clock),
        blake3_hash(b"animation:v1"),
    );
    assert!(baseline.verify_world_hash());
    assert_eq!(baseline.world_hash_hex().len(), 64);
    assert_eq!(baseline.world_hash_hex(), hash_to_hex(&baseline.world_hash));

    for layer in HashLayer::ALL {
        let mut candidate = baseline;
        let mutated = blake3_hash(format!("mutated:{}", layer.as_str()).as_bytes());
        match layer {
            HashLayer::Ecs => candidate.ecs_hash = mutated,
            HashLayer::Physics => candidate.physics_hash = mutated,
            HashLayer::Nav => candidate.nav_hash = mutated,
            HashLayer::Input => candidate.input_hash = mutated,
            HashLayer::RngClock => candidate.rng_clock_hash = mutated,
            HashLayer::Animation => candidate.animation_hash = mutated,
        }
        candidate.world_hash = candidate.compute_world_hash();

        assert!(candidate.verify_world_hash());
        assert_ne!(candidate.world_hash, baseline.world_hash);
        assert_eq!(baseline.first_divergent_layer(&candidate), Some(layer));
        let diffs = baseline.diff_layers(&candidate);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].layer, layer);
        assert_eq!(diffs[0].expected, baseline.layer_hash(layer));
        assert_eq!(diffs[0].actual, mutated);
    }
}

#[test]
fn spatial_separation_is_zero_allocation_in_steady_state() {
    let mut bodies: Vec<CircleBody> = (0..128)
        .map(|i| CircleBody {
            id: i as u64,
            position: Vec2::new((i % 16) as f32 * 0.45, (i / 16) as f32 * 0.45),
            radius: 0.4,
        })
        .collect();
    let mut grid = SpatialHashGrid::new(2.0);
    let mut query_scratch = Vec::with_capacity(64);
    let mut offsets_scratch = Vec::with_capacity(bodies.len());

    let snapshot = bodies.clone();
    solve_circle_separations_with_scratch(
        &mut bodies,
        &mut grid,
        &mut query_scratch,
        &mut offsets_scratch,
        0.5,
        0.2,
    );
    let allocs_with_scratch = measure_thread_allocations(|| {
        for _ in 0..8 {
            bodies.copy_from_slice(&snapshot);
            solve_circle_separations_with_scratch(
                &mut bodies,
                &mut grid,
                &mut query_scratch,
                &mut offsets_scratch,
                0.5,
                0.2,
            );
        }
    });
    assert_eq!(
        allocs_with_scratch, 0,
        "solve_circle_separations_with_scratch must not allocate in steady state"
    );

    bodies.copy_from_slice(&snapshot);
    solve_circle_separations(&mut bodies, &mut grid, &mut query_scratch, 0.5, 0.2);
    let allocs_default = measure_thread_allocations(|| {
        for _ in 0..8 {
            bodies.copy_from_slice(&snapshot);
            solve_circle_separations(&mut bodies, &mut grid, &mut query_scratch, 0.5, 0.2);
        }
    });
    assert_eq!(
        allocs_default, 0,
        "solve_circle_separations must not allocate in steady state"
    );
}

#[test]
fn spatial_hash_grids_reclaim_empty_buckets_during_long_range_roaming() {
    let mut grid2d = SpatialHashGrid::new(2.0);
    for frame in 0..100_i32 {
        grid2d.clear();
        let origin = Vec2::new(frame as f32 * 25.0, (frame % 7) as f32 * 25.0);
        for k in 0..4_u64 {
            grid2d.insert(k, origin + Vec2::new(k as f32 * 0.2, 0.0));
        }
        assert!(
            grid2d.bucket_count() <= 4,
            "2D grid leaked empty buckets: {}",
            grid2d.bucket_count()
        );
    }
    grid2d.clear();
    grid2d.clear();
    assert_eq!(grid2d.bucket_count(), 0);

    let mut grid3d = SpatialHashGrid3D::new(2.0);
    for frame in 0..100_i32 {
        grid3d.clear();
        let origin = Vec3::new(frame as f32 * 25.0, 0.0, (frame % 5) as f32 * 25.0);
        for k in 0..4_u64 {
            grid3d.insert(k, origin + Vec3::new(k as f32 * 0.2, 0.0, 0.0));
        }
        assert!(
            grid3d.bucket_count() <= 4,
            "3D grid leaked empty buckets: {}",
            grid3d.bucket_count()
        );
    }
    grid3d.clear();
    grid3d.prune_empty_buckets();
    assert_eq!(grid3d.bucket_count(), 0);
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("core src dir must be readable");
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursive(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn core_sources_have_zero_hashmap_wallclock_or_gpu_dependencies() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut rs_files = Vec::new();
    collect_rs_files_recursive(&src_dir, &mut rs_files);
    rs_files.sort();

    let mut checked = 0_usize;
    let mut saw_time_machine = false;
    for path in &rs_files {
        if path
            .components()
            .any(|comp| comp.as_os_str() == "time_machine")
        {
            saw_time_machine = true;
        }
        let content = fs::read_to_string(path).expect("rs file must be readable");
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
    assert!(
        saw_time_machine,
        "recursive audit must cover src/time_machine/** files"
    );
}

#[test]
fn perf_recorder_computes_exact_percentiles_for_empty_single_and_100_samples() {
    let mut recorder = SimPerfRecorder::new();
    assert_eq!(recorder.sample_count(), 0);
    assert_eq!(
        recorder.percentiles(),
        PerfPercentiles {
            sample_count: 0,
            p50_us: 0,
            p95_us: 0,
            p99_us: 0,
            max_us: 0,
        }
    );

    recorder.record_sample_us(777);
    assert_eq!(recorder.sample_count(), 1);
    assert_eq!(
        recorder.percentiles(),
        PerfPercentiles {
            sample_count: 1,
            p50_us: 777,
            p95_us: 777,
            p99_us: 777,
            max_us: 777,
        }
    );

    recorder.clear();
    assert_eq!(recorder.sample_count(), 0);

    for sample in (1_u64..=100).rev() {
        recorder.record_sample_us(sample);
    }
    assert_eq!(recorder.sample_count(), 100);
    assert_eq!(
        recorder.percentiles(),
        PerfPercentiles {
            sample_count: 100,
            p50_us: 50,
            p95_us: 95,
            p99_us: 99,
            max_us: 100,
        }
    );
}

#[test]
fn perf_budget_evaluator_enforces_pass_warn_fail_and_hard_max_thresholds() {
    let baseline = PerfBudgetBaseline::new("swarm_1024_step", 1_000, 1_800);
    assert_eq!(baseline.warn_regression_pct, 25);
    assert_eq!(baseline.fail_regression_pct, 50);

    let pass_sample = PerfPercentiles {
        sample_count: 100,
        p50_us: 900,
        p95_us: 1_200,
        p99_us: 1_300,
        max_us: 1_400,
    };
    assert_eq!(
        evaluate_budget(&pass_sample, &baseline),
        BudgetVerdict::Pass
    );

    let warn_sample = PerfPercentiles {
        sample_count: 100,
        p50_us: 1_000,
        p95_us: 1_300,
        p99_us: 1_400,
        max_us: 1_500,
    };
    match evaluate_budget(&warn_sample, &baseline) {
        BudgetVerdict::Warn { regression_pct } => {
            assert!((regression_pct - 30.0).abs() < 1e-9);
        }
        other => panic!("expected Warn verdict for +30% regression, got {other:?}"),
    }

    let fail_regression = PerfPercentiles {
        sample_count: 100,
        p50_us: 1_200,
        p95_us: 1_550,
        p99_us: 1_650,
        max_us: 1_700,
    };
    assert!(evaluate_budget(&fail_regression, &baseline).is_fail());

    let fail_hard_max = PerfPercentiles {
        sample_count: 100,
        p50_us: 1_000,
        p95_us: 1_801,
        p99_us: 1_900,
        max_us: 2_000,
    };
    match evaluate_budget(&fail_hard_max, &baseline) {
        BudgetVerdict::Fail { reason } => {
            assert!(reason.contains("hard_max_p95_us"));
        }
        other => panic!("expected hard_max Fail verdict, got {other:?}"),
    }
}

#[test]
fn perf_budget_baseline_ron_roundtrip_is_byte_for_byte_deterministic() {
    let baseline = PerfBudgetBaseline {
        metric_name: "core/fixed_update_1024".to_string(),
        baseline_p95_us: 2_400,
        hard_max_p95_us: 4_500,
        warn_regression_pct: 25,
        fail_regression_pct: 50,
    };

    let ron_a = baseline.to_ron_string();
    let ron_b = baseline.to_ron_string();
    assert_eq!(ron_a.as_bytes(), ron_b.as_bytes());

    let roundtrip = PerfBudgetBaseline::from_ron_str(&ron_a).expect("valid RON baseline");
    assert_eq!(roundtrip, baseline);
    assert_eq!(roundtrip.to_ron_string().as_bytes(), ron_a.as_bytes());
}

#[test]
fn alloc_budget_report_and_snapshot_delta_enforce_zero_allocation_budget() {
    let before = AllocSnapshot::new(12, 4_096);
    let after_clean = AllocSnapshot::new(12, 4_096);
    let clean_report =
        AllocBudgetReport::from_snapshots("spatial_step_steady_state", before, after_clean, 0);
    assert_eq!(clean_report.alloc_count, 0);
    assert_eq!(clean_report.alloc_bytes, 0);
    assert!(clean_report.is_within_budget());

    let after_dirty = AllocSnapshot::new(15, 4_352);
    let dirty_report =
        AllocBudgetReport::from_snapshots("spatial_step_steady_state", before, after_dirty, 0);
    assert_eq!(dirty_report.alloc_count, 3);
    assert_eq!(dirty_report.alloc_bytes, 256);
    assert!(!dirty_report.is_within_budget());

    let direct_zero = AllocBudgetReport::new("zero_alloc_hot_path", 0, 0, 0);
    assert!(direct_zero.is_within_budget());

    let direct_over = AllocBudgetReport::new("zero_alloc_hot_path", 1, 64, 0);
    assert!(!direct_over.is_within_budget());
}

#[test]
fn rng_fork_stream_isolates_parent_is_bit_deterministic_and_statistically_independent() {
    const ROOT_SEED: u64 = 0xC0DE_CAFE_1234_5678;

    let mut parent_a = DeterministicRng::new(ROOT_SEED);
    let mut parent_b = DeterministicRng::new(ROOT_SEED);

    let mut child_tag_101 = DeterministicRng::new(1);
    let fork_allocs = measure_thread_allocations(|| {
        child_tag_101 = parent_a.fork_stream(101);
        let _ = parent_a.fork_stream(202);
        let _ = parent_a.fork_stream(303);
    });
    assert_eq!(fork_allocs, 0, "fork_stream must not allocate on the heap");
    assert_eq!(parent_a.state(), parent_b.state());

    for _ in 0..128 {
        let _ = child_tag_101.next_u64();
    }
    for _ in 0..64 {
        assert_eq!(parent_a.next_u64(), parent_b.next_u64());
    }

    let mut run_a = DeterministicRng::new(ROOT_SEED).fork_stream(0x55AA_0001);
    let mut run_b = DeterministicRng::new(ROOT_SEED).fork_stream(0x55AA_0001);
    for _ in 0..128 {
        assert_eq!(run_a.next_u64(), run_b.next_u64());
        let ra = run_a.next_range_f32(-50.0, 50.0);
        let rb = run_b.next_range_f32(-50.0, 50.0);
        assert_eq!(ra.to_bits(), rb.to_bits());
        assert!((-50.0..=50.0).contains(&ra));

        let va = run_a.next_unit_vec2();
        let vb = run_b.next_unit_vec2();
        assert_eq!(va.x.to_bits(), vb.x.to_bits());
        assert_eq!(va.y.to_bits(), vb.y.to_bits());
        assert!((va.length() - 1.0).abs() < 1e-5);
    }

    let root = DeterministicRng::new(ROOT_SEED);
    let mut stream_a = root.fork_stream(1);
    let mut stream_b = root.fork_stream(2);
    assert_ne!(stream_a.state(), stream_b.state());

    const N: usize = 4096;
    let mut sum_x = 0.0_f64;
    let mut sum_y = 0.0_f64;
    let mut sum_xx = 0.0_f64;
    let mut sum_yy = 0.0_f64;
    let mut sum_xy = 0.0_f64;
    let mut total_hamming = 0_u64;
    let mut exact_u64_matches = 0_usize;

    for _ in 0..N {
        let ua = stream_a.next_u64();
        let ub = stream_b.next_u64();
        if ua == ub {
            exact_u64_matches += 1;
        }
        total_hamming += u64::from((ua ^ ub).count_ones());

        let x = f64::from(stream_a.next_f32());
        let y = f64::from(stream_b.next_f32());
        sum_x += x;
        sum_y += y;
        sum_xx += x * x;
        sum_yy += y * y;
        sum_xy += x * y;
    }

    let n = N as f64;
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;
    let var_x = sum_xx / n - mean_x * mean_x;
    let var_y = sum_yy / n - mean_y * mean_y;
    let cov_xy = sum_xy / n - mean_x * mean_y;
    let corr = cov_xy / (var_x.sqrt() * var_y.sqrt());
    let avg_hamming = (total_hamming as f64) / n;

    assert_eq!(exact_u64_matches, 0);
    assert!(
        (0.45..=0.55).contains(&mean_x),
        "unexpected mean_x={mean_x}"
    );
    assert!(
        (0.45..=0.55).contains(&mean_y),
        "unexpected mean_y={mean_y}"
    );
    assert!(
        corr.abs() < 0.08,
        "distinct forked streams must be uncorrelated, got r={corr}"
    );
    assert!(
        (28.0..=36.0).contains(&avg_hamming),
        "expected ~32 differing bits per u64, got {avg_hamming}"
    );
}

#[test]
fn spatial_grid_2d_and_3d_range_queries_match_brute_force_with_zero_steady_state_allocs() {
    let mut rng = DeterministicRng::new(0x5A17_2026);

    let mut entries_2d = Vec::with_capacity(256);
    let mut grid_2d = SpatialHashGrid2D::new(2.5);
    for idx in 0..256_u64 {
        let id = if idx % 16 == 0 { idx / 2 } else { idx };
        let pos = Vec2::new(
            rng.next_range_f32(-20.0, 20.0),
            rng.next_range_f32(-20.0, 20.0),
        );
        entries_2d.push((id, pos));
        grid_2d.insert(id, pos);
    }

    let mut entries_3d = Vec::with_capacity(256);
    let mut grid_3d = SpatialHashGrid3D::new(2.5);
    for idx in 0..256_u64 {
        let id = if idx % 16 == 0 { idx / 2 } else { idx };
        let pos = Vec3::new(
            rng.next_range_f32(-20.0, 20.0),
            rng.next_range_f32(-20.0, 20.0),
            rng.next_range_f32(-20.0, 20.0),
        );
        entries_3d.push((id, pos));
        grid_3d.insert(id, pos);
    }

    let mut radius_queries_2d = Vec::with_capacity(500);
    let mut aabb_queries_2d = Vec::with_capacity(500);
    let mut radius_queries_3d = Vec::with_capacity(500);
    let mut aabb_queries_3d = Vec::with_capacity(500);

    for step in 0..500_usize {
        let c2 = Vec2::new(
            rng.next_range_f32(-18.0, 18.0),
            rng.next_range_f32(-18.0, 18.0),
        );
        let r2 = if step == 0 {
            0.0
        } else if step == 1 {
            -1.0
        } else {
            rng.next_range_f32(0.5, 9.0)
        };
        radius_queries_2d.push((c2, r2));

        let half2 = Vec2::new(rng.next_range_f32(0.5, 8.0), rng.next_range_f32(0.5, 8.0));
        if step == 2 {
            aabb_queries_2d.push((c2 + half2, c2 - half2));
        } else {
            aabb_queries_2d.push((c2 - half2, c2 + half2));
        }

        let c3 = Vec3::new(
            rng.next_range_f32(-18.0, 18.0),
            rng.next_range_f32(-18.0, 18.0),
            rng.next_range_f32(-18.0, 18.0),
        );
        let r3 = if step == 0 {
            0.0
        } else if step == 1 {
            -1.0
        } else {
            rng.next_range_f32(0.5, 9.0)
        };
        radius_queries_3d.push((c3, r3));

        let half3 = Vec3::new(
            rng.next_range_f32(0.5, 8.0),
            rng.next_range_f32(0.5, 8.0),
            rng.next_range_f32(0.5, 8.0),
        );
        if step == 2 {
            aabb_queries_3d.push((c3 + half3, c3 - half3));
        } else {
            aabb_queries_3d.push((c3 - half3, c3 + half3));
        }
    }

    let mut out_2d = Vec::with_capacity(512);
    let mut out_3d = Vec::with_capacity(512);
    grid_2d.query_radius_into(Vec2::ZERO, 5.0, &mut out_2d);
    grid_3d.query_radius_into(Vec3::ZERO, 5.0, &mut out_3d);

    let allocs_2d = measure_thread_allocations(|| {
        for &(center, radius) in &radius_queries_2d {
            grid_2d.query_radius_into(center, radius, &mut out_2d);
        }
        for &(min, max) in &aabb_queries_2d {
            grid_2d.query_aabb_into(min, max, &mut out_2d);
        }
    });
    assert_eq!(
        allocs_2d, 0,
        "500 consecutive 2D query_radius_into + query_aabb_into calls must not allocate"
    );

    let allocs_3d = measure_thread_allocations(|| {
        for &(center, radius) in &radius_queries_3d {
            grid_3d.query_radius_into(center, radius, &mut out_3d);
        }
        for &(min, max) in &aabb_queries_3d {
            grid_3d.query_aabb_into(min, max, &mut out_3d);
        }
    });
    assert_eq!(
        allocs_3d, 0,
        "500 consecutive 3D query_radius_into + query_aabb_into calls must not allocate"
    );

    let mut expected = Vec::with_capacity(512);
    for &(center, radius) in &radius_queries_2d {
        grid_2d.query_radius_into(center, radius, &mut out_2d);
        expected.clear();
        if radius >= 0.0 {
            let r_sq = radius * radius;
            for &(id, pos) in &entries_2d {
                if pos.distance_squared(center) <= r_sq {
                    expected.push(id);
                }
            }
            expected.sort_unstable();
            expected.dedup();
        }
        assert_eq!(out_2d, expected);
    }

    for &(min, max) in &aabb_queries_2d {
        grid_2d.query_aabb_into(min, max, &mut out_2d);
        expected.clear();
        if min.x <= max.x && min.y <= max.y {
            for &(id, pos) in &entries_2d {
                if pos.x >= min.x && pos.x <= max.x && pos.y >= min.y && pos.y <= max.y {
                    expected.push(id);
                }
            }
            expected.sort_unstable();
            expected.dedup();
        }
        assert_eq!(out_2d, expected);
    }

    for &(center, radius) in &radius_queries_3d {
        grid_3d.query_radius_into(center, radius, &mut out_3d);
        expected.clear();
        if radius >= 0.0 {
            let r_sq = radius * radius;
            for &(id, pos) in &entries_3d {
                if pos.distance_squared(center) <= r_sq {
                    expected.push(id);
                }
            }
            expected.sort_unstable();
            expected.dedup();
        }
        assert_eq!(out_3d, expected);
    }

    for &(min, max) in &aabb_queries_3d {
        grid_3d.query_aabb_into(min, max, &mut out_3d);
        expected.clear();
        if min.x <= max.x && min.y <= max.y && min.z <= max.z {
            for &(id, pos) in &entries_3d {
                if pos.x >= min.x
                    && pos.x <= max.x
                    && pos.y >= min.y
                    && pos.y <= max.y
                    && pos.z >= min.z
                    && pos.z <= max.z
                {
                    expected.push(id);
                }
            }
            expected.sort_unstable();
            expected.dedup();
        }
        assert_eq!(out_3d, expected);
    }
}

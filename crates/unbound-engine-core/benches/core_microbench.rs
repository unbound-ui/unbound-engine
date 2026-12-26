use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use unbound_engine_core::{
    Blake3Hasher, BudgetVerdict, DeterministicRng, EngineApp, EventOverflowPolicy,
    EventReaderCursor, EventRegistry, FixedTimestepClock, LayeredWorldHash, PerfBudgetBaseline,
    PerfPercentiles, PieParticipant, SimPerfRecorder, Stage, Transform, Vec3, World,
    evaluate_budget, hash_rng_clock, hash_to_hex,
};

const BENCH_SEED: u64 = 0x5EED_CAFE_1234_5678;

#[derive(Debug, Clone, Copy)]
struct BenchVelocity(Vec3);

#[derive(Debug, Clone, Copy)]
struct BenchHealth {
    current: u32,
    max: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BenchSignal {
    frame: u32,
    ordinal: u32,
    payload: u64,
}

#[derive(Debug, Clone, Copy)]
struct RunConfig {
    smoke_mode: bool,
    strict_budget: bool,
    json_output: bool,
    list_only: bool,
    warmup_iters: usize,
    sample_iters: usize,
}

impl RunConfig {
    fn from_args(args: &[String]) -> Self {
        let smoke_mode = args.iter().any(|arg| arg == "--test");
        let strict_budget = args.iter().any(|arg| arg == "--strict");
        let json_output = args.iter().any(|arg| arg == "--json");
        let list_only = args.iter().any(|arg| arg == "--list");
        let (warmup_iters, sample_iters) = if smoke_mode { (1, 3) } else { (5, 40) };
        Self {
            smoke_mode,
            strict_budget,
            json_output,
            list_only,
            warmup_iters,
            sample_iters,
        }
    }
}

struct BenchOutcome {
    baseline: PerfBudgetBaseline,
    percentiles: PerfPercentiles,
    verdict: BudgetVerdict,
    digest_hex: String,
    items_per_iter: usize,
}

fn build_entity_bundles(count: usize, seed: u64) -> Vec<(Transform, BenchVelocity, BenchHealth)> {
    let mut rng = DeterministicRng::new(seed);
    let mut bundles = Vec::with_capacity(count);
    for idx in 0..count {
        let pos = Vec3::new(
            rng.range_f32(-100.0, 100.0),
            rng.range_f32(-10.0, 10.0),
            rng.range_f32(-100.0, 100.0),
        );
        let vel = Vec3::new(rng.range_f32(-5.0, 5.0), 0.0, rng.range_f32(-5.0, 5.0));
        let max_hp = 100_u32.saturating_add((idx as u32 % 5) * 25);
        bundles.push((
            Transform::from_translation(pos),
            BenchVelocity(vel),
            BenchHealth {
                current: max_hp,
                max: max_hp,
            },
        ));
    }
    bundles
}

fn hash_signal(hasher: &mut Blake3Hasher, signal: &BenchSignal) {
    hasher.write_u32(signal.frame);
    hasher.write_u32(signal.ordinal);
    hasher.write_u64(signal.payload);
}

fn hash_ecs_world_state(world: &World) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    let entities = world.entities_sorted();
    hasher.write_u64(entities.len() as u64);
    for entity in entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(transform) = world.get::<Transform>(entity) {
            hasher.write_transform(&transform);
        }
        if let Ok(velocity) = world.get::<BenchVelocity>(entity) {
            hasher.write_vec3(velocity.0);
        }
        if let Ok(health) = world.get::<BenchHealth>(entity) {
            hasher.write_u32(health.current);
            hasher.write_u32(health.max);
        }
    }
    hasher.finalize()
}

fn measure_deterministic<F>(
    baseline: PerfBudgetBaseline,
    items_per_iter: usize,
    config: RunConfig,
    mut work: F,
) -> BenchOutcome
where
    F: FnMut() -> [u8; 32],
{
    let mut expected_digest: Option<[u8; 32]> = None;

    for _ in 0..config.warmup_iters {
        let digest = black_box(work());
        if let Some(prev) = expected_digest {
            assert_eq!(
                digest, prev,
                "benchmark `{}` produced non-deterministic digest during warmup",
                baseline.metric_name
            );
        } else {
            expected_digest = Some(digest);
        }
    }

    let mut recorder = SimPerfRecorder::with_capacity(config.sample_iters);
    for _ in 0..config.sample_iters {
        let started = Instant::now();
        let digest = black_box(work());
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        recorder.record_sample_us(elapsed_us);
        if let Some(prev) = expected_digest {
            assert_eq!(
                digest, prev,
                "benchmark `{}` produced non-deterministic digest across samples",
                baseline.metric_name
            );
        } else {
            expected_digest = Some(digest);
        }
    }

    let percentiles = recorder.percentiles();
    let verdict = evaluate_budget(&percentiles, &baseline);
    let digest_hex = hash_to_hex(&expected_digest.unwrap_or([0_u8; 32]));

    BenchOutcome {
        baseline,
        percentiles,
        verdict,
        digest_hex,
        items_per_iter,
    }
}

fn bench_ecs_spawn_batch(config: RunConfig) -> BenchOutcome {
    let entity_count = if config.smoke_mode { 256 } else { 2_048 };
    let templates = build_entity_bundles(entity_count, BENCH_SEED);
    let baseline = PerfBudgetBaseline::new("ecs_spawn_batch_2048", 1_500, 4_000);

    measure_deterministic(baseline, entity_count, config, || {
        let mut world = World::new();
        let spawned = world.spawn_batch(templates.iter().copied());
        assert_eq!(world.alive_count(), entity_count);
        assert_eq!(spawned.len(), entity_count);

        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(spawned.len() as u64);
        for entity in spawned {
            hasher.write_u64(entity.to_bits().get());
        }
        hasher.finalize()
    })
}

fn bench_ecs_query_cached_iter(config: RunConfig) -> BenchOutcome {
    let entity_count = if config.smoke_mode { 256 } else { 2_048 };
    let templates = build_entity_bundles(entity_count, BENCH_SEED ^ 0xA11C_E001);
    let mut world = World::new();
    let _ = world.spawn_batch(templates.iter().copied());
    let _ = world.query_entities_cached::<&Transform>();
    let baseline = PerfBudgetBaseline::new("ecs_query_cached_iter_2048", 400, 1_500);

    measure_deterministic(baseline, entity_count, config, || {
        let mut sum = Vec3::ZERO;
        for (transform, velocity) in world.query::<(&Transform, &BenchVelocity)>().iter() {
            sum += transform.translation + velocity.0 * 0.016_666_668;
        }
        let cached_len = world.query_entities_cached::<&Transform>().len();
        assert_eq!(cached_len, entity_count);
        assert!(world.query_cache().stats().hits > 0);

        let mut acc_x = 0.0_f32;
        world.for_each_cached_mut::<Transform>(|_entity, transform| {
            acc_x += transform.translation.x;
        });

        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(cached_len as u64);
        hasher.write_vec3(sum);
        hasher.write_f32(acc_x);
        hasher.finalize()
    })
}

fn bench_fixed_update_step(config: RunConfig) -> BenchOutcome {
    let entity_count = if config.smoke_mode { 128 } else { 1_024 };
    let ticks_per_sample = if config.smoke_mode { 4_u32 } else { 16_u32 };
    let total_items = entity_count * (ticks_per_sample as usize);
    let templates = build_entity_bundles(entity_count, BENCH_SEED ^ 0xF1ED_0002);
    let baseline = PerfBudgetBaseline::new("fixed_update_step_1024x16", 3_000, 8_000);

    measure_deterministic(baseline, total_items, config, || {
        let mut app = EngineApp::with_clock(FixedTimestepClock::default());
        let _ = app.world_mut().spawn_batch(templates.iter().copied());
        app.insert_resource(0_u64);

        app.add_system(Stage::FixedUpdate, "bench_integrate_motion", |ctx| {
            let dt = ctx.time.fixed_dt;
            for (transform, velocity) in ctx.world.query_mut::<(&mut Transform, &BenchVelocity)>() {
                transform.translation += velocity.0 * dt;
            }
        });

        app.add_system(Stage::Update, "bench_count_frames", |ctx| {
            if let Some(counter) = ctx.resources.get_mut::<u64>() {
                *counter = counter.saturating_add(1);
            }
        });

        app.step_fixed_ticks(ticks_per_sample);
        assert_eq!(app.tick(), u64::from(ticks_per_sample));
        assert_eq!(
            app.resources().get::<u64>().copied(),
            Some(u64::from(ticks_per_sample))
        );

        hash_ecs_world_state(app.world())
    })
}

fn bench_state_hash_layered(config: RunConfig) -> BenchOutcome {
    let entity_count = if config.smoke_mode { 256 } else { 2_048 };
    let templates = build_entity_bundles(entity_count, BENCH_SEED ^ 0x4A54_0003);
    let mut world = World::new();
    let _ = world.spawn_batch(templates.iter().copied());
    let rng = DeterministicRng::new(BENCH_SEED);
    let clock = FixedTimestepClock::default();
    let baseline = PerfBudgetBaseline::new("state_hash_layered_2048", 1_500, 4_000);

    measure_deterministic(baseline, entity_count, config, || {
        let ecs_hash = hash_ecs_world_state(&world);
        let rng_clock_hash = hash_rng_clock(&rng, &clock);
        let layered = LayeredWorldHash::from_layers(
            ecs_hash,
            [0_u8; 32],
            [0_u8; 32],
            [0_u8; 32],
            rng_clock_hash,
            [0_u8; 32],
        );
        assert!(layered.verify_world_hash());
        layered.world_hash
    })
}

fn bench_event_bus_throughput(config: RunConfig) -> BenchOutcome {
    let frames = if config.smoke_mode { 2_u32 } else { 4_u32 };
    let events_per_frame = if config.smoke_mode {
        256_u32
    } else {
        4_096_u32
    };
    let total_events = u64::from(frames) * u64::from(events_per_frame);
    let total_items = usize::try_from(total_events).unwrap_or(usize::MAX);
    let baseline = PerfBudgetBaseline::new("event_bus_throughput_16384", 1_200, 3_500);

    measure_deterministic(baseline, total_items, config, || {
        let mut registry = EventRegistry::new();
        registry.register_with_policy::<BenchSignal>(
            Some(usize::try_from(events_per_frame).unwrap_or(4_096)),
            EventOverflowPolicy::DropOldest,
        );
        let mut cursor = EventReaderCursor::<BenchSignal>::new();
        let mut read_hasher = Blake3Hasher::new();

        for frame in 0..frames {
            let base = u64::from(frame) * u64::from(events_per_frame);
            registry
                .bus_mut::<BenchSignal>()
                .extend((0..events_per_frame).map(|ordinal| BenchSignal {
                    frame,
                    ordinal,
                    payload: (base + u64::from(ordinal)).wrapping_mul(0x9E37_79B9_7F4A_7C15),
                }));

            for (seq, signal) in cursor.read_from_registry_with_sequence(&registry) {
                read_hasher.write_u64(seq);
                hash_signal(&mut read_hasher, signal);
            }

            registry.update();
        }

        assert_eq!(cursor.read_total(), total_events);
        assert_eq!(cursor.missed_count(), 0);

        let bus_hash = registry
            .bus::<BenchSignal>()
            .map_or([0_u8; 32], |bus| bus.state_hash_with(hash_signal));
        let mut final_hasher = Blake3Hasher::new();
        final_hasher.write_bytes(&read_hasher.finalize());
        final_hasher.write_bytes(&bus_hash);
        final_hasher.write_bytes(&registry.state_hash());
        final_hasher.finalize()
    })
}

fn verdict_label(verdict: &BudgetVerdict) -> &'static str {
    match verdict {
        BudgetVerdict::Pass => "PASS",
        BudgetVerdict::Warn { .. } => "WARN",
        BudgetVerdict::Fail { .. } => "FAIL",
    }
}

fn print_human_report(config: RunConfig, outcomes: &[BenchOutcome]) {
    let mode = if config.smoke_mode {
        "smoke(--test)"
    } else {
        "bench"
    };
    println!(
        "unbound-engine-core microbench [mode={}, warmup={}, samples={}]",
        mode, config.warmup_iters, config.sample_iters
    );
    for outcome in outcomes {
        println!(
            "  {:<28} items={:<7} p50={:>6}us p95={:>6}us p99={:>6}us max={:>6}us budget={:>5}/{:>5}us verdict={:<4} digest={}..",
            outcome.baseline.metric_name,
            outcome.items_per_iter,
            outcome.percentiles.p50_us,
            outcome.percentiles.p95_us,
            outcome.percentiles.p99_us,
            outcome.percentiles.max_us,
            outcome.baseline.baseline_p95_us,
            outcome.baseline.hard_max_p95_us,
            verdict_label(&outcome.verdict),
            &outcome.digest_hex[..12],
        );
    }
}

fn print_json_report(config: RunConfig, outcomes: &[BenchOutcome]) {
    let mode = if config.smoke_mode { "smoke" } else { "bench" };
    println!("{{");
    println!("  \"mode\": \"{mode}\",");
    println!("  \"warmup_iters\": {},", config.warmup_iters);
    println!("  \"sample_iters\": {},", config.sample_iters);
    println!("  \"benchmarks\": [");
    for (idx, outcome) in outcomes.iter().enumerate() {
        let comma = if idx + 1 < outcomes.len() { "," } else { "" };
        println!(
            "    {{\"metric_name\": \"{}\", \"items_per_iter\": {}, \"p50_us\": {}, \"p95_us\": {}, \"p99_us\": {}, \"max_us\": {}, \"baseline_p95_us\": {}, \"hard_max_p95_us\": {}, \"verdict\": \"{}\", \"digest\": \"{}\"}}{}",
            outcome.baseline.metric_name,
            outcome.items_per_iter,
            outcome.percentiles.p50_us,
            outcome.percentiles.p95_us,
            outcome.percentiles.p99_us,
            outcome.percentiles.max_us,
            outcome.baseline.baseline_p95_us,
            outcome.baseline.hard_max_p95_us,
            verdict_label(&outcome.verdict),
            outcome.digest_hex,
            comma,
        );
    }
    println!("  ]");
    println!("}}");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = RunConfig::from_args(&args);

    if config.list_only {
        println!("ecs_spawn_batch_2048: benchmark");
        println!("ecs_query_cached_iter_2048: benchmark");
        println!("fixed_update_step_1024x16: benchmark");
        println!("state_hash_layered_2048: benchmark");
        println!("event_bus_throughput_16384: benchmark");
        return ExitCode::SUCCESS;
    }

    let outcomes = vec![
        bench_ecs_spawn_batch(config),
        bench_ecs_query_cached_iter(config),
        bench_fixed_update_step(config),
        bench_state_hash_layered(config),
        bench_event_bus_throughput(config),
    ];

    if config.json_output {
        print_json_report(config, &outcomes);
    } else {
        print_human_report(config, &outcomes);
    }

    if config.strict_budget && !config.smoke_mode {
        let mut failed = false;
        for outcome in &outcomes {
            if let BudgetVerdict::Fail { reason } = &outcome.verdict {
                eprintln!("PERF BUDGET FAIL: {reason}");
                failed = true;
            }
        }
        if failed {
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

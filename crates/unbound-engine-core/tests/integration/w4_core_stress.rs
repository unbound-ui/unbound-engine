//! Wave-4 核心架构深化压力测试与边界验收：
//! - 万级实体四阶段调度与 `DirtySet` 高频合并/清洗抖动；
//! - `EventBus` 突发溢出环形/背压遥测与 `PieParticipant` 退出零残留契约；
//! - 双跑逐比特一致确定性断言与 `LayeredWorldHash` 子系统差异诊断；
//! - 非法/畸形输入零 panic 清洗。

use std::collections::BTreeMap;

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, DirtyDomain, DirtySet, EngineApp, Entity, EventBus,
    EventOverflowPolicy, EventRegistry, FixedTimestepClock, HashLayer, LayeredWorldHash,
    PieParticipant, Stage, Transform, Vec3, blake3_hash, hash_rng_clock, hex_to_hash,
};

#[derive(Debug, Clone, Copy)]
struct StressPos(Vec3);

#[derive(Debug, Clone, Copy)]
struct StressVel(Vec3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BurstRingEvent {
    tick: u64,
    seq: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BurstBackpressureEvent {
    tick: u64,
    seq: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TransientPieEvent(u64);

#[derive(Default)]
struct ChurnStats {
    total_taken_transform: usize,
    total_pruned_dead: usize,
    total_merged_custom: usize,
    last_ring_len: usize,
    last_bp_len: usize,
}

#[test]
fn ten_thousand_entities_scheduler_and_dirty_set_churn_stays_deterministic() {
    const ENTITY_COUNT: usize = 10_000;
    const TICKS: u32 = 12;

    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(0x4004_1000_2026_0001))
        .insert_resource(ChurnStats::default())
        .register_event_with_policy::<BurstRingEvent>(Some(128), EventOverflowPolicy::DropOldest)
        .add_system(Stage::Init, "spawn_ten_thousand_entities", |ctx| {
            let mut spawned = Vec::with_capacity(ENTITY_COUNT);
            for i in 0..ENTITY_COUNT {
                let x = (i % 100) as f32 * 0.5;
                let z = (i / 100) as f32 * 0.5;
                let entity = ctx.world.spawn((
                    StressPos(Vec3::new(x, 0.0, z)),
                    StressVel(Vec3::new(0.25, 0.0, -0.125)),
                ));
                spawned.push(entity);
            }
            ctx.dirty.mark_many(DirtyDomain::Transform, spawned);
        })
        .add_system(Stage::FixedUpdate, "churn_dirty_and_despawn", |ctx| {
            let tick = ctx.time.tick;
            let dt = ctx.time.fixed_dt;
            let mut rng = *ctx
                .resources
                .get::<DeterministicRng>()
                .expect("rng resource");

            // 模拟局部子系统产出的临时 DirtySet，随后确定性合并回全局 DirtySet。
            let mut worker_dirty = DirtySet::new();
            let mut to_despawn = Vec::new();
            let mut updated_entities = Vec::new();

            let entities = ctx
                .world
                .query_entities_sorted::<(&StressPos, &StressVel)>();
            for (idx, &entity) in entities.iter().enumerate() {
                if idx % 20 == (tick as usize % 20) {
                    if let Ok(mut pos) = ctx.world.get_mut::<StressPos>(entity) {
                        pos.0.x += dt;
                        pos.0.z -= dt * 0.5;
                    }
                    updated_entities.push(entity);
                }
                if idx % 37 == (tick as usize % 37) {
                    worker_dirty.mark_domains(
                        entity,
                        [DirtyDomain::Render, DirtyDomain::Custom((tick % 4) as u16)],
                    );
                }
                if idx % 500 == 0 && rng.next_u64().is_multiple_of(2) {
                    to_despawn.push(entity);
                }
            }

            ctx.dirty
                .mark_many(DirtyDomain::Transform, updated_entities);
            let merged = ctx.dirty.merge_take(&mut worker_dirty);
            assert!(worker_dirty.is_all_empty());

            // 故意先保留脏标记再销毁实体，验证 retain_alive 边界清洗零悬空残留。
            for entity in to_despawn {
                let _ = ctx.world.despawn(entity);
            }
            let pruned = ctx.dirty.retain_alive(ctx.world);

            for &domain in &[DirtyDomain::Transform, DirtyDomain::Render] {
                for entity in ctx.dirty.entities(domain) {
                    assert!(
                        ctx.world.is_alive(entity),
                        "dirty entity must be alive after retain_alive"
                    );
                }
            }

            *ctx.resources
                .get_mut::<DeterministicRng>()
                .expect("rng resource") = rng;

            if let Some(stats) = ctx.resources.get_mut::<ChurnStats>() {
                stats.total_pruned_dead += pruned;
                stats.total_merged_custom += merged;
            }
        })
        .add_system(Stage::RenderExtract, "consume_dirty_sets", |ctx| {
            let taken = ctx.dirty.take(DirtyDomain::Transform);
            for pair in taken.windows(2) {
                assert!(
                    pair[0].to_bits().get() < pair[1].to_bits().get(),
                    "taken dirty entities must stay strictly sorted"
                );
            }
            ctx.dirty.clear_domain(DirtyDomain::Render);
            for custom_id in 0..4_u16 {
                ctx.dirty.clear_domain(DirtyDomain::Custom(custom_id));
            }
            assert!(ctx.dirty.is_all_empty());
            assert_eq!(ctx.dirty.domain_count(), 0);
            if let Some(stats) = ctx.resources.get_mut::<ChurnStats>() {
                stats.total_taken_transform += taken.len();
            }
        });

    app.step_fixed_ticks(TICKS);

    let stats = app.resources().get::<ChurnStats>().expect("churn stats");
    assert_eq!(app.tick(), u64::from(TICKS));
    assert!(stats.total_taken_transform >= ENTITY_COUNT);
    assert!(stats.total_merged_custom > 0);
    assert!(app.dirty().is_all_empty());
    assert_eq!(app.dirty().domain_count(), 0);
    assert!(app.world().alive_count() < ENTITY_COUNT);
    assert!(app.world().alive_count() > 9_000);
}

#[test]
fn event_bus_burst_overflow_ring_backpressure_and_pie_zero_residual() {
    const BURST: u32 = 20_000;
    const CAP: usize = 64;

    // 1. 环形缓冲（DropOldest）突发 20,000 条：保留最后 64 条且严格 FIFO。
    let mut ring = EventBus::<BurstRingEvent>::with_ring_capacity(CAP);
    ring.extend((0..BURST).map(|seq| BurstRingEvent { tick: 1, seq }));
    assert_eq!(ring.len(), CAP);
    assert_eq!(
        ring.as_slice().first().copied(),
        Some(BurstRingEvent {
            tick: 1,
            seq: BURST - CAP as u32,
        })
    );
    assert_eq!(
        ring.as_slice().last().copied(),
        Some(BurstRingEvent {
            tick: 1,
            seq: BURST - 1,
        })
    );
    let ring_t = ring.telemetry();
    assert_eq!(ring_t.pushed_total, u64::from(BURST));
    assert_eq!(ring_t.accepted_total, u64::from(BURST));
    assert_eq!(ring_t.dropped_current, u64::from(BURST) - CAP as u64);
    assert_eq!(ring_t.dropped_total, u64::from(BURST) - CAP as u64);
    assert_eq!(ring_t.peak_buffered, CAP);

    // 翻转后 previous 保留最后 64 条，dropped_previous 接管上一帧丢弃数。
    ring.swap_buffers();
    assert_eq!(ring.len(), 0);
    assert_eq!(ring.previous_slice().len(), CAP);
    assert_eq!(ring.telemetry().dropped_current, 0);
    assert_eq!(
        ring.telemetry().dropped_previous,
        u64::from(BURST) - CAP as u64
    );

    // 2. 背压尾丢弃（DropNewest）突发 20,000 条：保留最早 64 条且严格 FIFO。
    let mut bp = EventBus::<BurstBackpressureEvent>::with_backpressure_capacity(CAP);
    bp.extend((0..BURST).map(|seq| BurstBackpressureEvent { tick: 2, seq }));
    assert_eq!(bp.len(), CAP);
    assert_eq!(
        bp.as_slice().first().copied(),
        Some(BurstBackpressureEvent { tick: 2, seq: 0 })
    );
    assert_eq!(
        bp.as_slice().last().copied(),
        Some(BurstBackpressureEvent {
            tick: 2,
            seq: CAP as u32 - 1,
        })
    );
    let bp_t = bp.telemetry();
    assert_eq!(bp_t.pushed_total, u64::from(BURST));
    assert_eq!(bp_t.accepted_total, CAP as u64);
    assert_eq!(bp_t.dropped_current, u64::from(BURST) - CAP as u64);
    assert_eq!(bp_t.dropped_total, u64::from(BURST) - CAP as u64);

    // 3. 多轮 PIE 进出：通过 dyn PieParticipant 验证 EventRegistry + DirtySet 零残留回滚。
    let mut registry = EventRegistry::new();
    registry.register_with_policy::<BurstRingEvent>(Some(CAP), EventOverflowPolicy::DropOldest);
    registry
        .register_with_policy::<BurstBackpressureEvent>(Some(CAP), EventOverflowPolicy::DropNewest);

    let mut dirty = DirtySet::new();
    let mut world = unbound_engine_core::World::new();
    let baseline_entity = world.spawn(());
    let pie_only_entity = world.spawn(());
    dirty.mark(DirtyDomain::Transform, baseline_entity);

    let baseline_events_hash = registry.state_hash();
    let baseline_dirty_hash = dirty.state_hash();

    for round in 0..3_u64 {
        {
            let participants: &mut [&mut dyn PieParticipant] = &mut [&mut registry, &mut dirty];
            for p in participants.iter_mut() {
                p.capture_pie_snapshot();
            }
        }

        // 试玩期间制造突发事件溢出、动态新增临时通道、篡改策略与脏集污染。
        registry
            .bus_mut::<BurstRingEvent>()
            .extend((0..1_024_u32).map(|seq| BurstRingEvent { tick: round, seq }));
        registry
            .bus_mut::<BurstBackpressureEvent>()
            .extend((0..1_024_u32).map(|seq| BurstBackpressureEvent { tick: round, seq }));
        registry.register_with_policy::<BurstRingEvent>(Some(8), EventOverflowPolicy::DropNewest);
        registry.send(TransientPieEvent(round));
        registry.swap_all();
        registry.send(TransientPieEvent(round + 100));

        dirty.mark_domains(
            pie_only_entity,
            [
                DirtyDomain::Render,
                DirtyDomain::Physics,
                DirtyDomain::Custom(5),
            ],
        );

        assert_ne!(registry.state_hash(), baseline_events_hash);
        assert_ne!(dirty.state_hash(), baseline_dirty_hash);

        {
            let participants: &mut [&mut dyn PieParticipant] = &mut [&mut registry, &mut dirty];
            for p in participants.iter_mut() {
                p.reset_pie_state();
                p.restore_pie_snapshot();
            }
        }

        assert_eq!(registry.state_hash(), baseline_events_hash);
        assert_eq!(registry.channel_count(), 2);
        assert_eq!(registry.total_buffered(), 0);
        assert_eq!(registry.total_dropped(), 0);
        assert!(registry.bus::<TransientPieEvent>().is_none());
        let ring_bus = registry
            .bus::<BurstRingEvent>()
            .expect("baseline ring bus must survive PIE exit");
        assert_eq!(ring_bus.max_capacity(), Some(CAP));
        assert_eq!(ring_bus.overflow_policy(), EventOverflowPolicy::DropOldest);

        assert_eq!(dirty.state_hash(), baseline_dirty_hash);
        assert_eq!(
            dirty.entities(DirtyDomain::Transform),
            vec![baseline_entity]
        );
        assert!(dirty.is_empty(DirtyDomain::Custom(5)));
    }
}

struct DeterminismRunSnapshot {
    checkpoints: Vec<LayeredWorldHash>,
    events_hash: [u8; 32],
    dirty_hash: [u8; 32],
}

fn execute_deterministic_dual_run(seed: u64) -> DeterminismRunSnapshot {
    const ENTITIES: usize = 2_048;

    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(seed))
        .insert_resource(ChurnStats::default())
        .register_event_with_policy::<BurstRingEvent>(Some(32), EventOverflowPolicy::DropOldest)
        .register_event_with_policy::<BurstBackpressureEvent>(
            Some(16),
            EventOverflowPolicy::DropNewest,
        )
        .add_system(Stage::Init, "init_dual_run", |ctx| {
            let mut rng = *ctx
                .resources
                .get::<DeterministicRng>()
                .expect("rng resource");
            for _ in 0..ENTITIES {
                let pos = Vec3::new(rng.range_f32(-10.0, 10.0), 0.0, rng.range_f32(-10.0, 10.0));
                let vel = Vec3::new(rng.range_f32(-1.0, 1.0), 0.0, rng.range_f32(-1.0, 1.0));
                let e = ctx.world.spawn((StressPos(pos), StressVel(vel)));
                ctx.dirty.mark(DirtyDomain::Transform, e);
            }
            *ctx.resources
                .get_mut::<DeterministicRng>()
                .expect("rng resource") = rng;
        })
        .add_system(Stage::FixedUpdate, "step_dual_run", |ctx| {
            let tick = ctx.time.tick;
            let dt = ctx.time.fixed_dt;
            let mut rng = *ctx
                .resources
                .get::<DeterministicRng>()
                .expect("rng resource");

            let entities = ctx
                .world
                .query_entities_sorted::<(&StressPos, &StressVel)>();
            let mut local_dirty = DirtySet::new();
            for (i, &entity) in entities.iter().enumerate() {
                if i % 8 == (tick as usize % 8) {
                    let vel = ctx.world.get::<StressVel>(entity).expect("vel").0;
                    if let Ok(mut pos) = ctx.world.get_mut::<StressPos>(entity) {
                        pos.0 += vel * dt;
                    }
                    local_dirty.mark(DirtyDomain::Transform, entity);
                }
            }
            let _ = ctx.dirty.merge_take(&mut local_dirty);

            let burst_count = 40 + (rng.next_u64() % 25) as u32;
            ctx.events
                .bus_mut::<BurstRingEvent>()
                .extend((0..burst_count).map(|seq| BurstRingEvent { tick, seq }));
            ctx.events
                .bus_mut::<BurstBackpressureEvent>()
                .extend((0..burst_count).map(|seq| BurstBackpressureEvent { tick, seq }));

            *ctx.resources
                .get_mut::<DeterministicRng>()
                .expect("rng resource") = rng;
        })
        .add_system(Stage::Update, "observe_events", |ctx| {
            let ring_len = ctx.events.read::<BurstRingEvent>().len();
            let bp_len = ctx.events.read::<BurstBackpressureEvent>().len();
            if let Some(stats) = ctx.resources.get_mut::<ChurnStats>() {
                stats.last_ring_len = ring_len;
                stats.last_bp_len = bp_len;
            }
        });

    let mut checkpoints = Vec::with_capacity(4);
    for _ in 0..4 {
        app.step_fixed_ticks(5);
        let mut ecs_hasher = Blake3Hasher::new();
        for entity in app.world().entities_sorted() {
            ecs_hasher.write_u64(entity.to_bits().get());
            if let Ok(pos) = app.world().get::<StressPos>(entity) {
                ecs_hasher.write_vec3(pos.0);
            }
        }
        let rng = app
            .resources()
            .get::<DeterministicRng>()
            .expect("rng resource");
        let layered = LayeredWorldHash::from_layers(
            ecs_hasher.finalize(),
            blake3_hash(b"physics:dual_run"),
            blake3_hash(b"nav:dual_run"),
            app.events().state_hash(),
            hash_rng_clock(rng, app.clock()),
            app.dirty().state_hash(),
        );
        checkpoints.push(layered);
    }

    DeterminismRunSnapshot {
        checkpoints,
        events_hash: app.events().state_hash(),
        dirty_hash: app.dirty().state_hash(),
    }
}

#[test]
fn dual_run_bit_exact_determinism_with_layered_world_hash_diagnostics() {
    let run_a = execute_deterministic_dual_run(0x5EED_2026_1225_0001);
    let run_b = execute_deterministic_dual_run(0x5EED_2026_1225_0001);

    assert_eq!(run_a.checkpoints.len(), run_b.checkpoints.len());
    for (a, b) in run_a.checkpoints.iter().zip(run_b.checkpoints.iter()) {
        assert_eq!(a, b);
        let diag = a.diagnose_against(b);
        assert!(diag.is_consistent());
        assert_eq!(diag.divergent_mask, 0);

        // 黄金回放兼容性断言：world_hash 必须精确等于 6 子层按固定顺序串联的 BLAKE3。
        let mut raw_concat = [0_u8; 32 * 6];
        raw_concat[0..32].copy_from_slice(&a.ecs_hash);
        raw_concat[32..64].copy_from_slice(&a.physics_hash);
        raw_concat[64..96].copy_from_slice(&a.nav_hash);
        raw_concat[96..128].copy_from_slice(&a.input_hash);
        raw_concat[128..160].copy_from_slice(&a.rng_clock_hash);
        raw_concat[160..192].copy_from_slice(&a.animation_hash);
        assert_eq!(a.world_hash, blake3_hash(&raw_concat));
    }
    assert_eq!(run_a.events_hash, run_b.events_hash);
    assert_eq!(run_a.dirty_hash, run_b.dirty_hash);

    // 验证不同种子在首个失步子层诊断中的精准归因。
    let run_c = execute_deterministic_dual_run(0x5EED_2026_1225_9999);
    let diff_diag = run_a.checkpoints[3].diagnose_against(&run_c.checkpoints[3]);
    assert!(!diff_diag.is_consistent());
    assert_eq!(diff_diag.first_divergent, Some(HashLayer::Ecs));
    assert!(diff_diag.divergent_mask & HashLayer::Ecs.bit_mask() != 0);
    assert!(diff_diag.divergent_mask & HashLayer::RngClock.bit_mask() != 0);

    // 验证 from_layer_map 局部组装与单层 set_layer 自动重算 world_hash。
    let mut map = BTreeMap::new();
    map.insert(HashLayer::Ecs, run_a.checkpoints[0].ecs_hash);
    let mut assembled = LayeredWorldHash::from_layer_map(&map);
    assert!(assembled.verify_world_hash());
    assembled.set_layer(HashLayer::Physics, blake3_hash(b"physics:patched"));
    assert!(assembled.verify_world_hash());
}

#[test]
fn malformed_and_edge_inputs_never_panic_across_core_primitives() {
    // 1. EventBus：零容量、超大 usize::MAX 预分配保护与动态缩容。
    let mut zero_ring = EventBus::<u32>::with_ring_capacity(0);
    zero_ring.push(1);
    zero_ring.extend([2, 3, 4]);
    assert!(zero_ring.is_all_empty());
    assert_eq!(zero_ring.dropped_total(), 4);
    assert!(zero_ring.drain_all().is_empty());
    zero_ring.swap_buffers();
    zero_ring.reset_pie_state();
    assert_eq!(zero_ring.dropped_total(), 0);

    let mut huge_cap_bus = EventBus::<u32>::with_backpressure_capacity(usize::MAX);
    huge_cap_bus.push(7);
    assert_eq!(huge_cap_bus.as_slice(), &[7]);
    huge_cap_bus.set_overflow_policy(Some(0), EventOverflowPolicy::DropNewest);
    assert!(huge_cap_bus.is_empty());
    assert_eq!(huge_cap_bus.dropped_total(), 1);

    // 2. DirtySet：已销毁实体、空域与未知 Custom 域边界操作零 panic。
    let mut world = unbound_engine_core::World::new();
    let dead: Entity = world.spawn(());
    world.despawn(dead).expect("despawn");

    let mut dirty = DirtySet::new();
    assert!(!dirty.unmark(DirtyDomain::Custom(u16::MAX), dead));
    assert!(dirty.take(DirtyDomain::Custom(u16::MAX)).is_empty());
    assert!(dirty.entities(DirtyDomain::Custom(u16::MAX)).is_empty());
    dirty.clear_domain(DirtyDomain::Custom(u16::MAX));
    dirty.mark(DirtyDomain::Custom(u16::MAX), dead);
    assert_eq!(dirty.retain_alive(&world), 1);
    assert!(dirty.is_all_empty());

    let empty_other = DirtySet::new();
    assert_eq!(dirty.merge(&empty_other), 0);

    // 3. FixedTimestepClock 与 EngineApp：NaN / +/-Inf / 负步长清洗。
    let mut clock = FixedTimestepClock::new(f32::NAN, -1.0);
    assert!(clock.fixed_dt().is_finite() && clock.fixed_dt() > 0.0);
    assert!(clock.max_frame_dt().is_finite() && clock.max_frame_dt() >= clock.fixed_dt());
    clock.set_time_scale(f32::NAN);
    assert_eq!(clock.time_scale(), 0.0);
    clock.set_time_scale(-5.0);
    assert_eq!(clock.time_scale(), 0.0);
    clock.set_time_scale(f32::INFINITY);
    assert_eq!(clock.time_scale(), 0.0);
    assert_eq!(clock.advance(f32::NAN), 0);
    assert_eq!(clock.advance(f32::INFINITY), 0);
    assert_eq!(clock.advance(f32::NEG_INFINITY), 0);
    assert_eq!(clock.advance(-0.5), 0);

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(0.0, f32::INFINITY));
    let r1 = app.step_frame(f32::NAN);
    let r2 = app.step_frame(f32::INFINITY);
    let r3 = app.step_frame(-10.0);
    assert_eq!(r1.fixed_steps, 0);
    assert_eq!(r2.fixed_steps, 0);
    assert_eq!(r3.fixed_steps, 0);
    assert!(r1.alpha.is_finite() && r2.alpha.is_finite() && r3.alpha.is_finite());
    app.reset_pie_transient_state();
    assert!(app.dirty().is_all_empty());
    assert_eq!(app.events().total_buffered(), 0);

    // 4. LayeredWorldHash / Blake3Hasher / hex_to_hash / HashLayer::from_str_name 畸形输入清洗。
    let mut h1 = Blake3Hasher::new();
    h1.write_transform(&Transform::from_xyz(
        -0.0,
        f32::NAN,
        f32::from_bits(0x7FA0_0001),
    ));
    let mut h2 = Blake3Hasher::new();
    h2.write_transform(&Transform::from_xyz(
        0.0,
        f32::from_bits(0xFFC0_1234),
        f32::from_bits(0xFFFF_FFFF),
    ));
    assert_eq!(h1.finalize(), h2.finalize());

    let non_ascii_64_bytes = "\u{00E9}".repeat(32);
    assert_eq!(non_ascii_64_bytes.len(), 64);
    assert_eq!(hex_to_hash(&non_ascii_64_bytes), None);
    assert_eq!(hex_to_hash(&"g".repeat(64)), None);
    assert_eq!(hex_to_hash(&"a".repeat(63)), None);
    assert_eq!(hex_to_hash(&"a".repeat(65)), None);

    for bad_name in ["", "ECS", "ecs ", " physics", "unknown", "\u{00E9}"] {
        assert_eq!(HashLayer::from_str_name(bad_name), None);
    }
}

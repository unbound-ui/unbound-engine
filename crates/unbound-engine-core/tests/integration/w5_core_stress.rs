//! Wave-5 引擎核心高压集成测试与确定性验收：
//! - 50,000 实体确定性迭代、生命周期钩子、`QueryCache` 命中与双跑逐比特一致断言；
//! - 固定步长时间缩放（慢动作/暂停/快进）与子步进 `max_substeps` 防死亡螺旋；
//! - 默认 `scale = 1.0` 与既有黄金回放 100% 逐比特兼容校验；
//! - 子步进边界与畸形输入（`NaN`/`±Inf`/负值/极端上下界）零 panic 清洗；
//! - `FixedStepAccumulator`、`FixedTimestepClock`、`QueryCache` 与 `EngineApp` 多轮 PIE 复位（含 panic 回滚）零残留。

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use unbound_engine_core::{
    Blake3Hasher, CommandBuffer, DEFAULT_FIXED_DT, DeterministicRng, DirtyDomain, EngineApp,
    FixedStepAccumulator, FixedTimestepClock, HashLayer, LayeredWorldHash, LifecycleEventKind,
    MAX_ALLOWED_SUBSTEPS, MAX_TIME_SCALE, PieParticipant, QueryCache, Stage, SubstepConfig,
    TimeScale, Vec3, blake3_hash, hash_rng_clock,
};

#[derive(Debug, Clone, Copy)]
struct MassPos(Vec3);

#[derive(Debug, Clone, Copy)]
struct MassVel(Vec3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EliteTag(u32);

#[derive(Default)]
struct HookCounters {
    spawn_early: u64,
    spawn_late: u64,
    despawn_count: u64,
    elite_insert_count: u64,
    elite_remove_count: u64,
    order_violations: u64,
}

fn run_fifty_thousand_entity_simulation(seed: u64) -> ([u8; 32], LayeredWorldHash, u64, u64, u64) {
    const ENTITY_COUNT: usize = 50_000;
    const STEADY_TICKS: u32 = 4;
    const CHURN_TICKS: u32 = 2;

    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(seed));

    let counters = Arc::new(Mutex::new(HookCounters::default()));
    let c_early = Arc::clone(&counters);
    app.world_mut().register_on_spawn(-10, move |_| {
        let mut guard = c_early.lock().expect("counters lock");
        guard.spawn_early += 1;
    });
    let c_late = Arc::clone(&counters);
    app.world_mut().register_on_spawn(10, move |_| {
        let mut guard = c_late.lock().expect("counters lock");
        guard.spawn_late += 1;
        if guard.spawn_late > guard.spawn_early {
            guard.order_violations += 1;
        }
    });
    let c_despawn = Arc::clone(&counters);
    app.world_mut().register_on_despawn(0, move |_| {
        let mut guard = c_despawn.lock().expect("counters lock");
        guard.despawn_count += 1;
    });
    let c_ins = Arc::clone(&counters);
    app.world_mut()
        .register_on_component_insert::<EliteTag, _>(0, move |_| {
            let mut guard = c_ins.lock().expect("counters lock");
            guard.elite_insert_count += 1;
        });
    let c_rem = Arc::clone(&counters);
    app.world_mut()
        .register_on_component_remove::<EliteTag, _>(0, move |_| {
            let mut guard = c_rem.lock().expect("counters lock");
            guard.elite_remove_count += 1;
        });

    // 使用批量生成注入 50,000 个带位置与速度组件的实体。
    let batch = (0..ENTITY_COUNT).map(|i| {
        let x = (i % 250) as f32 * 0.5;
        let z = (i / 250) as f32 * 0.5;
        let vx = if i % 2 == 0 { 0.25 } else { -0.25 };
        let vz = if i % 3 == 0 { 0.125 } else { -0.125 };
        (
            MassPos(Vec3::new(x, 0.0, z)),
            MassVel(Vec3::new(vx, 0.0, vz)),
        )
    });
    let spawned = app.world_mut().spawn_batch(batch);
    assert_eq!(spawned.len(), ENTITY_COUNT);
    assert_eq!(app.world().alive_count(), ENTITY_COUNT);

    // 稳态阶段：结构纪元不变，重复使用确定性缓存遍历全部 50,000 实体。
    app.add_system(Stage::FixedUpdate, "integrate_50k_cached", |ctx| {
        let dt = ctx.time.fixed_dt;
        ctx.world.for_each_cached_mut::<MassPos>(|entity, pos| {
            let parity = (entity.to_bits().get() & 1) as f32;
            pos.0.x += dt * (0.5 + parity * 0.25);
            pos.0.z -= dt * 0.125;
        });
    });

    app.step_fixed_ticks(STEADY_TICKS);

    let steady_stats = app.world().query_cache().stats();
    assert_eq!(steady_stats.misses, 1, "first 50k query must miss once");
    assert_eq!(
        steady_stats.hits,
        u64::from(STEADY_TICKS - 1),
        "subsequent steady ticks must hit query cache without re-sorting"
    );

    // 抖动阶段：通过延迟 CommandBuffer 与单组件增删触发结构纪元失效与生命周期钩子。
    let mut cmd = CommandBuffer::new();
    let sample_entities = app.world_mut().query_entities_cached::<&MassPos>().to_vec();
    assert_eq!(sample_entities.len(), ENTITY_COUNT);
    for (idx, &entity) in sample_entities.iter().enumerate() {
        if idx % 1000 == 0 {
            cmd.despawn(entity);
        }
    }
    app.world_mut().apply_commands(&mut cmd);

    let after_despawn_alive = app.world().alive_count();
    assert_eq!(after_despawn_alive, ENTITY_COUNT - 50);

    // 给前 40 个存活实体动态添加并移除一半 EliteTag。
    let alive_sorted = app.world_mut().query_entities_cached::<&MassPos>().to_vec();
    for (idx, &entity) in alive_sorted.iter().take(40).enumerate() {
        app.world_mut()
            .insert_one(entity, EliteTag(idx as u32))
            .expect("insert EliteTag");
    }
    for &entity in alive_sorted.iter().take(20) {
        let removed = app
            .world_mut()
            .remove_one::<EliteTag>(entity)
            .expect("remove EliteTag");
        assert!(removed.0 < 20);
    }

    // 再推进若干固定步，确保结构变更后缓存已自动重建并保持全量一致。
    app.step_fixed_ticks(CHURN_TICKS);

    // 计算 50,000 级世界完整确定性 BLAKE3 哈希。
    let mut ecs_hasher = Blake3Hasher::new();
    let final_entities = app
        .world_mut()
        .query_entities_cached::<(&MassPos, &MassVel)>()
        .to_vec();
    assert_eq!(final_entities.len(), after_despawn_alive);

    let mut prev_bits = 0_u64;
    for &entity in &final_entities {
        let bits = entity.to_bits().get();
        assert!(
            bits > prev_bits,
            "cached entity list must be strictly sorted by Entity::to_bits()"
        );
        prev_bits = bits;

        let pos = *app.world().get::<MassPos>(entity).expect("pos");
        let vel = *app.world().get::<MassVel>(entity).expect("vel");
        ecs_hasher.write_u64(bits);
        ecs_hasher.write_vec3(pos.0);
        ecs_hasher.write_vec3(vel.0);
        if let Ok(tag) = app.world().get::<EliteTag>(entity) {
            ecs_hasher.write_u32(tag.0);
        }
    }
    let ecs_hash = ecs_hasher.finalize();

    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .expect("rng resource");
    let layered = LayeredWorldHash::new(
        ecs_hash,
        blake3_hash(b"w5-physics"),
        blake3_hash(b"w5-nav"),
        blake3_hash(b"w5-input"),
        hash_rng_clock(rng, app.clock()),
        blake3_hash(b"w5-animation"),
    );

    let guard = counters.lock().expect("counters lock");
    assert_eq!(guard.order_violations, 0);
    assert_eq!(guard.spawn_early, ENTITY_COUNT as u64);
    assert_eq!(guard.spawn_late, ENTITY_COUNT as u64);
    assert_eq!(guard.despawn_count, 50);
    assert_eq!(guard.elite_insert_count, 40);
    assert_eq!(guard.elite_remove_count, 20);

    let cache_stats = app.world().query_cache().stats();
    (
        ecs_hash,
        layered,
        cache_stats.hits,
        cache_stats.misses,
        guard.despawn_count,
    )
}

#[test]
fn fifty_thousand_entities_deterministic_iteration_and_dual_run_bitwise_match() {
    let seed = 0x5005_0050_0000_2026;
    let (ecs_a, layered_a, hits_a, misses_a, despawns_a) =
        run_fifty_thousand_entity_simulation(seed);
    let (ecs_b, layered_b, hits_b, misses_b, despawns_b) =
        run_fifty_thousand_entity_simulation(seed);

    assert_eq!(
        ecs_a, ecs_b,
        "50k entity ECS state hash must match bit-for-bit"
    );
    assert_eq!(
        layered_a.world_hash, layered_b.world_hash,
        "50k entity LayeredWorldHash must match bit-for-bit"
    );
    assert_eq!(layered_a.diff_layers(&layered_b), Vec::<HashLayer>::new());
    assert_eq!(hits_a, hits_b);
    assert_eq!(misses_a, misses_b);
    assert_eq!(despawns_a, despawns_b);
    assert!(hits_a >= 3);
}

/// 模拟既有 `FixedTimestepClock`（Wave-5 之前）在 `scale = 1.0` 下的原始累加行为，用于逐比特兼容回归。
struct LegacyClockReference {
    fixed_dt: f32,
    max_frame_dt: f32,
    accumulator: f32,
    step_count: u64,
    unscaled_elapsed: f64,
    sim_elapsed: f64,
}

impl LegacyClockReference {
    fn new(fixed_dt: f32, max_frame_dt: f32) -> Self {
        Self {
            fixed_dt,
            max_frame_dt,
            accumulator: 0.0,
            step_count: 0,
            unscaled_elapsed: 0.0,
            sim_elapsed: 0.0,
        }
    }

    fn advance(&mut self, delta_seconds: f32) -> u32 {
        if !delta_seconds.is_finite() || delta_seconds <= 0.0 {
            return 0;
        }
        let clamped_unscaled = delta_seconds.min(self.max_frame_dt);
        self.unscaled_elapsed += f64::from(clamped_unscaled);
        let scaled = (clamped_unscaled * 1.0_f32).min(self.max_frame_dt);
        self.accumulator += scaled;

        let mut steps: u32 = 0;
        while self.accumulator + 1e-6 >= self.fixed_dt {
            self.accumulator = (self.accumulator - self.fixed_dt).max(0.0);
            self.step_count = self.step_count.saturating_add(1);
            self.sim_elapsed += f64::from(self.fixed_dt);
            steps = steps.saturating_add(1);
        }
        steps
    }

    fn alpha(&self) -> f32 {
        (self.accumulator / self.fixed_dt).clamp(0.0, 1.0)
    }
}

#[test]
fn default_scale_one_is_bitwise_compatible_with_legacy_replay_and_supports_dilation() {
    let mut rng = DeterministicRng::new(0x5151_2026_0001);
    let mut clock = FixedTimestepClock::default();
    let mut legacy = LegacyClockReference::new(DEFAULT_FIXED_DT, 0.1);
    let rng_for_hash = DeterministicRng::new(0x9999_AAAA_BBBB_CCCC);

    for _ in 0..300 {
        let dt = rng.next_range_f32(0.001, 0.15);
        let steps_new = clock.advance(dt);
        let steps_old = legacy.advance(dt);

        assert_eq!(steps_new, steps_old);
        assert_eq!(clock.step_count(), legacy.step_count);
        assert_eq!(clock.accumulator().to_bits(), legacy.accumulator.to_bits());
        assert_eq!(clock.alpha().to_bits(), legacy.alpha().to_bits());
        assert_eq!(clock.sim_elapsed().to_bits(), legacy.sim_elapsed.to_bits());
        assert_eq!(
            clock.unscaled_elapsed().to_bits(),
            legacy.unscaled_elapsed.to_bits()
        );
        assert_eq!(clock.clamped_frame_count(), 0);
    }

    // 双跑同一抖动帧序列，验证 hash_rng_clock 逐比特完全一致。
    let hash_a = hash_rng_clock(&rng_for_hash, &clock);
    let mut rng_b = DeterministicRng::new(0x5151_2026_0001);
    let mut clock_b = FixedTimestepClock::default();
    for _ in 0..300 {
        let dt = rng_b.next_range_f32(0.001, 0.15);
        let _ = clock_b.advance(dt);
    }
    assert_eq!(hash_a, hash_rng_clock(&rng_for_hash, &clock_b));

    // 慢动作（0.25x）：4 帧 1/60s 恰好推进 1 个固定步。
    let mut slow_app = EngineApp::new();
    slow_app
        .clock_mut()
        .set_time_scale_typed(TimeScale::new(0.25));
    let mut slow_total = 0_u32;
    for _ in 0..4 {
        let r = slow_app.step_frame(DEFAULT_FIXED_DT);
        slow_total += r.fixed_steps;
    }
    assert_eq!(slow_total, 1);
    assert_eq!(slow_app.tick(), 1);

    // 快进（4.0x）：单帧 1/60s 推进 4 个固定步。
    let mut fast_app = EngineApp::with_clock(FixedTimestepClock::with_substep_config(
        SubstepConfig::new(DEFAULT_FIXED_DT, 0.1, 16),
    ));
    fast_app
        .clock_mut()
        .set_time_scale_typed(TimeScale::new(4.0));
    let fast_report = fast_app.step_frame(DEFAULT_FIXED_DT);
    assert_eq!(fast_report.fixed_steps, 4);
    assert_eq!(fast_app.tick(), 4);
}

#[test]
fn substep_boundaries_death_spiral_and_malformed_inputs_never_panic() {
    // 1. 畸形配置参数清洗。
    let cfg_bad = SubstepConfig::new(f32::NAN, f32::NEG_INFINITY, 0);
    assert!(cfg_bad.fixed_dt().is_finite() && cfg_bad.fixed_dt() > 0.0);
    assert!(cfg_bad.max_frame_dt().is_finite() && cfg_bad.max_frame_dt() >= cfg_bad.fixed_dt());
    assert_eq!(cfg_bad.max_substeps(), 1);

    let cfg_huge = SubstepConfig::new(-0.5, f32::INFINITY, u32::MAX);
    assert_eq!(cfg_huge.max_substeps(), MAX_ALLOWED_SUBSTEPS);

    // 2. TimeScale 畸形值清洗与上限钳制。
    for bad in [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -100.0,
        -0.0,
        0.0,
    ] {
        let ts = TimeScale::new(bad);
        assert_eq!(ts.get().to_bits(), 0.0_f32.to_bits());
        assert!(ts.is_paused());
    }
    assert_eq!(TimeScale::new(f32::MAX).get(), MAX_TIME_SCALE);
    assert_eq!(TimeScale::with_max(10.0, f32::NAN).get(), 10.0);
    assert_eq!(TimeScale::with_max(10.0, 2.5).get(), 2.5);

    // 3. 防死亡螺旋硬上限（discard_excess = true 与 false 两种策略）。
    let cfg_discard = SubstepConfig::new(DEFAULT_FIXED_DT, 0.5, 3).with_discard_excess(true);
    let mut acc_discard = FixedStepAccumulator::new(cfg_discard).with_scale(TimeScale::new(4.0));
    let r_spike = acc_discard.advance(1000.0);
    assert_eq!(r_spike.steps, 3);
    assert!(r_spike.clamped_by_max_substeps);
    assert!(r_spike.discarded_seconds > 0.0 && r_spike.discarded_seconds.is_finite());
    assert_eq!(acc_discard.accumulator(), 0.0);
    assert_eq!(acc_discard.clamped_frame_count(), 1);
    assert!(acc_discard.discarded_time_total() > 0.0);

    let cfg_keep_rem = SubstepConfig::new(DEFAULT_FIXED_DT, 0.5, 3).with_discard_excess(false);
    let mut acc_keep = FixedStepAccumulator::new(cfg_keep_rem).with_scale(TimeScale::new(4.0));
    let r_keep = acc_keep.advance(0.5);
    assert_eq!(r_keep.steps, 3);
    assert!(r_keep.clamped_by_max_substeps);
    assert!(acc_keep.accumulator() >= 0.0 && acc_keep.accumulator() < DEFAULT_FIXED_DT);
    assert!(r_keep.alpha >= 0.0 && r_keep.alpha <= 1.0);

    // 4. 连续注入畸形 delta（NaN / ±Inf / 负值 / 极小正值 / f32::MAX）零 panic。
    let mut clock =
        FixedTimestepClock::with_substep_config(SubstepConfig::new(DEFAULT_FIXED_DT, 0.1, 4));
    clock.set_time_scale(8.0);
    for &dt in &[
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0,
        -1.0,
        -1e30,
        0.0,
        f32::MIN_POSITIVE,
        f32::MAX,
    ] {
        let report = clock.advance_substeps(dt);
        assert!(report.steps <= 4);
        assert!(report.alpha.is_finite() && (0.0..=1.0).contains(&report.alpha));
        assert!(report.unscaled_dt.is_finite() && report.unscaled_dt >= 0.0);
        assert!(report.scaled_dt.is_finite() && report.scaled_dt >= 0.0);
        assert!(report.discarded_seconds.is_finite() && report.discarded_seconds >= 0.0);
    }
    assert!(clock.accumulator().is_finite() && clock.accumulator() >= 0.0);
    assert!(clock.sim_elapsed().is_finite());
    assert!(clock.unscaled_elapsed().is_finite());
}

#[test]
fn pie_participant_reset_leaves_zero_residual_across_normal_and_panic_exits() {
    let mut clock =
        FixedTimestepClock::with_substep_config(SubstepConfig::new(DEFAULT_FIXED_DT, 0.2, 6));
    let _ = clock.advance(0.025);
    let clock_baseline = clock.state_hash();

    let mut world = unbound_engine_core::World::new();
    let e1 = world.spawn((10_u32,));
    let e2 = world.spawn((20_u32,));
    let mut cache = QueryCache::new();
    assert_eq!(cache.query_entities_sorted::<&u32>(&world), &[e1, e2]);
    let cache_baseline = cache.state_hash();

    let mut app = EngineApp::new();
    app.world_mut().set_lifecycle_log_enabled(true);

    // 连续两轮 PIE（第 1 轮正常退出，第 2 轮模拟 panic 回滚）。
    for round in 0..2 {
        clock.capture_pie_snapshot();
        cache.capture_pie_snapshot();

        let play_result = catch_unwind(AssertUnwindSafe(|| {
            // 试玩期重度污染：快进、防死亡螺旋截断、大量实体生成与缓存命中/失效。
            clock.set_time_scale(8.0);
            let _ = clock.advance_substeps(0.5);
            clock.set_max_substeps(2);
            let _ = clock.advance_substeps(0.5);

            for i in 0..500_u32 {
                let ent = world.spawn((i,));
                app.dirty_mut().mark(DirtyDomain::Transform, ent);
                let _ = app.world_mut().spawn((i,));
            }
            let _ = cache.query_entities_sorted::<&u32>(&world);
            cache.invalidate::<&u32>();
            let _ = cache.query_entities_sorted::<&u32>(&world);

            assert_ne!(clock.state_hash(), clock_baseline);
            assert_ne!(cache.state_hash(), cache_baseline);
            assert!(!app.world().lifecycle_events().is_empty());

            if round == 1 {
                panic!("simulated play-in-editor crash");
            }
        }));

        if round == 0 {
            assert!(play_result.is_ok());
        } else {
            assert!(play_result.is_err());
        }

        // PIE 退出统一复位与快照还原。
        clock.reset_pie_state();
        clock.restore_pie_snapshot();
        cache.reset_pie_state();
        cache.restore_pie_snapshot();
        app.reset_pie_transient_state();

        assert_eq!(
            clock.state_hash(),
            clock_baseline,
            "round {round}: FixedTimestepClock must restore exact baseline hash"
        );
        assert_eq!(
            cache.state_hash(),
            cache_baseline,
            "round {round}: QueryCache must restore exact baseline hash"
        );
        assert!(app.dirty().is_all_empty());
        assert_eq!(app.events().total_buffered(), 0);
        assert!(app.world().query_cache().is_empty());
        assert!(app.world().lifecycle_events().is_empty());
        assert_eq!(app.world().query_cache().stats().hits, 0);
        assert_eq!(app.world().query_cache().stats().misses, 0);
    }

    // 验证空实体与生命周期日志独立工作正常。
    assert!(world.is_alive(e1));
    assert!(world.is_alive(e2));
    app.world_mut().set_lifecycle_log_enabled(true);
    let e_check = app.world_mut().spawn_empty();
    let events = app.world_mut().drain_lifecycle_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].entity, e_check);
    assert_eq!(events[0].kind, LifecycleEventKind::Spawned);
    assert_eq!(events[0].sequence, 0);
}

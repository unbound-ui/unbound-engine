//! `fracture_impulse_threshold_breaker` 集成测试。

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    FRACTURE_BPS_SCALE, FRACTURE_IMPULSE_THRESHOLD_BREAKER_HASH_DOMAIN, FracturableBodySpec,
    FractureBodyId, FractureBreakerConfig, FractureEventKind, FractureImpulseThresholdBreaker,
    FractureTriggerReason, FragmentEvictionReason, FragmentId, ImpulseSample,
};

fn body_spec(
    id: u64,
    threshold_ns: u64,
    max_damage: u64,
    max_splits: u16,
    priority: u16,
    auto_register_fragments: bool,
) -> FracturableBodySpec {
    FracturableBodySpec {
        id: FractureBodyId(id),
        impulse_threshold_ns: threshold_ns,
        max_cumulative_damage: max_damage,
        max_splits,
        fragment_tier: 0,
        priority,
        mass_grams: 4_000,
        auto_register_fragments,
    }
}

fn impulse(body_id: u64, impulse_ns: u64, source_tag: u64) -> ImpulseSample {
    ImpulseSample {
        body_id: FractureBodyId(body_id),
        impulse_ns,
        impact_point_mm: [500, 1_200, -300],
        impact_normal_bps: [0, 10_000, 0],
        source_tag,
    }
}

#[test]
fn fracture_threshold_cumulative_damage_and_cascading_sub_fragments() {
    assert_eq!(
        FRACTURE_IMPULSE_THRESHOLD_BREAKER_HASH_DOMAIN,
        b"unbound.physics.fracture_impulse_threshold_breaker.v1"
    );
    assert_eq!(FRACTURE_BPS_SCALE, 10_000);

    let cfg = FractureBreakerConfig {
        max_active_fragments: 16,
        max_fracture_tier: 2,
        ..FractureBreakerConfig::default()
    };
    let mut breaker = FractureImpulseThresholdBreaker::with_config(cfg).expect("合法配置");

    // 刚体 1：支持自动注册次级子碎片；刚体 2：通过累积损伤断裂。
    breaker
        .register_body(body_spec(1, 10_000, 20_000, 2, 200, true))
        .expect("注册刚体 1");
    breaker
        .register_body(body_spec(2, 12_000, 15_000, 3, 100, false))
        .expect("注册刚体 2");

    // Tick 1：刚体 1 单次超阈值立即断裂，生成 2 个一级碎片并自动注册为次级可破坏刚体；
    // 刚体 2 承受 8_000 冲量仅推进累积损伤。
    let r1 = breaker.step_tick(&[impulse(1, 12_000, 1), impulse(2, 8_000, 2)]);
    assert_eq!(r1.fractured_bodies, vec![FractureBodyId(1)]);
    assert_eq!(r1.spawned_fragments.len(), 2);
    assert_eq!(breaker.stats().registered_bodies, 4);

    // 找出自动注册的次级刚体并触发二次断裂（一级 -> 二级）
    let child_ids: Vec<FractureBodyId> = breaker
        .bodies()
        .values()
        .filter(|b| b.spec.fragment_tier == 1)
        .map(|b| b.spec.id)
        .collect();
    assert_eq!(child_ids.len(), 2);

    // Tick 2：刚体 2 再受 8_000 冲量（累计 16_000 >= 15_000 触发累积损伤断裂），
    // 同时其中一个次级碎片受到 7_000 冲量（超过继承阈值 6_500）触发二级断裂。
    let r2 = breaker.step_tick(&[impulse(2, 8_000, 3), impulse(child_ids[0].0, 7_000, 4)]);
    assert_eq!(r2.fractured_bodies.len(), 2);
    assert!(r2.fractured_bodies.contains(&FractureBodyId(2)));
    assert!(r2.fractured_bodies.contains(&child_ids[0]));
    // 活跃碎片：2 (tier1) + 3 (from body 2) + 2 (tier2 from child 0) = 7
    assert_eq!(r2.active_fragment_count, 7);
    assert_eq!(breaker.stats().total_fractures, 3);
    assert_eq!(breaker.stats().total_fragments_spawned, 7);

    let saw_body2_cumulative = breaker.event_log().iter().any(|ev| {
        matches!(
            ev.kind,
            FractureEventKind::BodyFractured {
                body_id: FractureBodyId(2),
                reason: FractureTriggerReason::CumulativeDamageExceeded,
                spawned_fragments: 3,
                ..
            }
        )
    });
    assert!(saw_body2_cumulative);
}

#[test]
fn deterministic_budget_eviction_and_out_of_order_replay_equivalence() {
    let run_scenario = |reverse_batches: bool| -> ([u8; 32], String, usize, u64, u64) {
        let cfg = FractureBreakerConfig {
            max_active_fragments: 4,
            max_event_log_len: 128,
            ..FractureBreakerConfig::default()
        };
        let mut breaker = FractureImpulseThresholdBreaker::with_config(cfg).expect("合法配置");

        breaker
            .register_body(body_spec(10, 5_000, 10_000, 3, 20, false))
            .expect("body 10");
        breaker
            .register_body(body_spec(20, 5_000, 10_000, 3, 80, false))
            .expect("body 20");
        breaker
            .register_body(body_spec(30, 5_000, 10_000, 2, 10, false))
            .expect("body 30");

        let batches = [
            vec![impulse(10, 6_000, 101), impulse(20, 2_500, 102)],
            vec![
                impulse(20, 8_000, 201),
                impulse(30, 5_500, 202),
                impulse(10, 9_000, 203), // 已断裂刚体应被确定性忽略
            ],
        ];

        for mut batch in batches {
            if reverse_batches {
                batch.reverse();
            }
            let _ = breaker.step_tick(&batch);
        }

        // 验证预算上限严格守恒且淘汰事件均带 BudgetExceeded 原因
        assert!(breaker.stats().active_fragments <= 4);
        assert!(breaker.stats().total_fragments_evicted > 0);
        assert!(breaker.event_log().iter().any(|ev| {
            matches!(
                ev.kind,
                FractureEventKind::FragmentEvicted {
                    reason: FragmentEvictionReason::BudgetExceeded,
                    ..
                }
            )
        }));

        // 验证主动移除碎片与重放一致
        let first_frag = *breaker
            .active_fragments()
            .keys()
            .next()
            .expect("至少保留一个活跃碎片");
        let _ = breaker.despawn_fragment(first_frag).expect("手动移除碎片");

        let stats = breaker.stats();
        (
            breaker.state_hash(),
            breaker.state_hash_hex(),
            stats.active_fragments,
            stats.total_fragments_evicted,
            stats.total_fragments_degraded,
        )
    };

    let forward = run_scenario(false);
    let reversed = run_scenario(true);
    assert_eq!(forward, reversed);
}

#[test]
fn pie_participant_rollback_and_reset_zero_residual_integration() {
    let cfg = FractureBreakerConfig {
        max_active_fragments: 6,
        max_event_log_len: 64,
        ..FractureBreakerConfig::default()
    };
    let mut breaker = FractureImpulseThresholdBreaker::with_config(cfg).expect("合法配置");
    let baseline_empty_hash = breaker.state_hash();
    assert_eq!(
        breaker.participant_name(),
        "physics.fracture_impulse_threshold_breaker"
    );

    // 编辑器初始阶段注册刚体并运行 1 步（尚未断裂）
    breaker
        .register_body(body_spec(100, 10_000, 20_000, 4, 50, false))
        .expect("注册刚体 100");
    breaker
        .register_body(body_spec(200, 8_000, 16_000, 3, 90, false))
        .expect("注册刚体 200");
    breaker.step_tick(&[impulse(100, 4_000, 1)]);

    let pre_pie_hash = breaker.state_hash();
    let pre_pie_stats = breaker.stats();

    // 进入 PIE：捕获快照
    breaker.capture_pie_snapshot();

    // PIE 期间发生多次剧烈断裂、预算淘汰与手动清理
    let r_pie = breaker.step_tick(&[impulse(100, 12_000, 2), impulse(200, 9_000, 3)]);
    assert_eq!(r_pie.fractured_bodies.len(), 2);
    assert_eq!(r_pie.active_fragment_count, 6);
    assert_eq!(r_pie.evicted_fragments, vec![FragmentId(1)]);
    assert_ne!(breaker.state_hash(), pre_pie_hash);

    // 退出 PIE 并回滚：先 reset_pie_state 再 restore_pie_snapshot
    breaker.reset_pie_state();
    assert_eq!(breaker.state_hash(), baseline_empty_hash);
    assert_eq!(breaker.stats().registered_bodies, 0);
    assert_eq!(breaker.stats().active_fragments, 0);
    assert!(breaker.event_log().is_empty());

    breaker.restore_pie_snapshot();
    assert_eq!(breaker.state_hash(), pre_pie_hash);
    assert_eq!(breaker.stats(), pre_pie_stats);

    // 回滚后重跑完全相同的 PIE 冲击序列，应得到逐字节一致的结果与哈希
    let r_pie_replay = breaker.step_tick(&[impulse(100, 12_000, 2), impulse(200, 9_000, 3)]);
    assert_eq!(r_pie_replay, r_pie);
}

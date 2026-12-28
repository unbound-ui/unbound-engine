use unbound_engine_assets::{
    AssetStreamingBandwidthCapGovernor, BandwidthCapConfig, BandwidthCapError,
    BandwidthLoadRequest, BandwidthProfile, BandwidthTierSpec, PRIORITY_BACKGROUND,
    PRIORITY_EMERGENCY, PRIORITY_HIGH, PRIORITY_NORMAL,
};
use unbound_engine_core::pie::PieParticipant;

fn multi_tier_config() -> BandwidthCapConfig {
    BandwidthCapConfig {
        normal_cruise: BandwidthTierSpec {
            bytes_per_tick: 1_000,
            burst_cap_bytes: 3_000,
            emergency_reserve_bps: 2_500, // 750B reserved
        },
        cutscene_burst: BandwidthTierSpec {
            bytes_per_tick: 3_000,
            burst_cap_bytes: 6_000,
            emergency_reserve_bps: 2_000, // 1200B reserved
        },
        background_throttle: BandwidthTierSpec {
            bytes_per_tick: 500,
            burst_cap_bytes: 1_000,
            emergency_reserve_bps: 4_000, // 400B reserved
        },
        initial_profile: BandwidthProfile::NormalCruise,
        emergency_priority_threshold: PRIORITY_HIGH,
        max_pending_requests: 16,
    }
}

#[test]
fn integration_multi_tick_streaming_lifecycle_with_profile_transitions() {
    let mut gov =
        AssetStreamingBandwidthCapGovernor::new(multi_tier_config()).expect("valid governor");

    // 入队 3 个不同优先级与距离权重的流式资产
    gov.enqueue_request(BandwidthLoadRequest {
        asset_id: 10,
        total_bytes: 1_500,
        priority: PRIORITY_NORMAL,
        distance_weight: 200,
    })
    .expect("enqueue 10");
    gov.enqueue_request(BandwidthLoadRequest {
        asset_id: 20,
        total_bytes: 900,
        priority: PRIORITY_EMERGENCY,
        distance_weight: 50,
    })
    .expect("enqueue 20");
    gov.enqueue_request(BandwidthLoadRequest {
        asset_id: 30,
        total_bytes: 1_200,
        priority: PRIORITY_BACKGROUND,
        distance_weight: 999,
    })
    .expect("enqueue 30");

    // Tick 1 (NormalCruise): 注入 1000B；紧急资产 20 拿走 900B 并完成，剩余 100B < 750B 预留线，普通/后台全延后
    let r1 = gov.advance_tick();
    assert_eq!(r1.tick, 1);
    assert_eq!(r1.emergency_granted_bytes, 900);
    assert_eq!(r1.normal_granted_bytes, 0);
    assert_eq!(r1.completed_count, 1);
    assert_eq!(r1.deferred_count, 2);
    assert_eq!(r1.remaining_tokens_bytes, 100);
    assert_eq!(r1.approved_loads[0].asset_id, 20);
    assert!(r1.approved_loads[0].completed);

    // 切换至 CutsceneBurst：每 tick 3000B，预留 1200B
    // Tick 2: 100 + 3000 = 3100B；非紧急可用 3100 - 1200 = 1900B
    // 资产 10（PRIORITY_NORMAL）全额获批 1500B 完成，资产 30（PRIORITY_BACKGROUND）获批 400B 剩余 800B
    gov.set_profile(BandwidthProfile::CutsceneBurst);
    let r2 = gov.advance_tick();
    assert_eq!(r2.active_profile, BandwidthProfile::CutsceneBurst);
    assert_eq!(r2.effective_budget_bytes, 3_100);
    assert_eq!(r2.normal_granted_bytes, 1_900);
    assert_eq!(r2.remaining_tokens_bytes, 1_200);
    assert_eq!(r2.completed_count, 1);
    assert_eq!(r2.approved_loads.len(), 2);
    assert_eq!(r2.approved_loads[0].asset_id, 10);
    assert!(r2.approved_loads[0].completed);
    assert_eq!(r2.approved_loads[1].asset_id, 30);
    assert_eq!(r2.approved_loads[1].granted_bytes, 400);
    assert_eq!(r2.approved_loads[1].remaining_bytes, 800);

    // 切换至 BackgroundThrottle：burst_cap 1000 立即钳制当前 1200B -> 1000B，预留 400B
    // Tick 3: 钳制后 1000B（注入 0B），非紧急可用 600B -> 资产 30 获批 600B 剩余 200B
    gov.set_profile(BandwidthProfile::BackgroundThrottle);
    assert_eq!(gov.available_tokens_bytes(), 1_000);
    let r3 = gov.advance_tick();
    assert_eq!(r3.injected_bytes, 0);
    assert_eq!(r3.normal_granted_bytes, 600);
    assert_eq!(r3.remaining_tokens_bytes, 400);
    assert_eq!(r3.pending_bytes, 200);

    // Tick 4: 400 + 500 = 900B，非紧急可用 500B -> 资产 30 获批最后 200B 完成，剩余 700B
    let r4 = gov.advance_tick();
    assert_eq!(r4.total_granted_bytes, 200);
    assert_eq!(r4.completed_count, 1);
    assert_eq!(r4.pending_request_count, 0);
    assert_eq!(r4.remaining_tokens_bytes, 700);
    assert_eq!(gov.total_completed_requests(), 3);
    assert_eq!(gov.total_granted_bytes(), 3_600);
}

#[test]
fn integration_permutation_invariance_and_dynamic_reprioritization() {
    let cfg = multi_tier_config();
    let mut gov_a = AssetStreamingBandwidthCapGovernor::new(cfg).expect("gov a");
    let mut gov_b = AssetStreamingBandwidthCapGovernor::new(cfg).expect("gov b");

    let batch = [
        BandwidthLoadRequest {
            asset_id: 105,
            total_bytes: 400,
            priority: PRIORITY_NORMAL,
            distance_weight: 100,
        },
        BandwidthLoadRequest {
            asset_id: 101,
            total_bytes: 400,
            priority: PRIORITY_NORMAL,
            distance_weight: 100,
        },
        BandwidthLoadRequest {
            asset_id: 103,
            total_bytes: 400,
            priority: PRIORITY_NORMAL,
            distance_weight: 300,
        },
        BandwidthLoadRequest {
            asset_id: 109,
            total_bytes: 400,
            priority: PRIORITY_BACKGROUND,
            distance_weight: 900,
        },
    ];

    for req in batch {
        gov_a.enqueue_request(req).expect("enqueue a");
    }
    for req in batch.into_iter().rev() {
        gov_b.enqueue_request(req).expect("enqueue b");
    }

    // 提权 109 为紧急高优，取消 105
    gov_a
        .update_request_priority(109, PRIORITY_EMERGENCY, 1)
        .expect("reprioritize a");
    gov_b
        .update_request_priority(109, PRIORITY_EMERGENCY, 1)
        .expect("reprioritize b");
    assert_eq!(
        gov_a.cancel_request(105).expect("cancel a").asset_id,
        gov_b.cancel_request(105).expect("cancel b").asset_id
    );
    assert_eq!(
        gov_a.cancel_request(999_999),
        Err(BandwidthCapError::AssetRequestNotFound { asset_id: 999_999 })
    );

    assert_eq!(gov_a.state_hash(), gov_b.state_hash());
    assert_eq!(gov_a.state_hash_hex(), gov_b.state_hash_hex());

    let mut reports_a = Vec::new();
    let mut reports_b = Vec::new();
    for _ in 0..4 {
        reports_a.push(gov_a.advance_tick());
        reports_b.push(gov_b.advance_tick());
    }
    assert_eq!(reports_a, reports_b);
    assert_eq!(gov_a.state_hash(), gov_b.state_hash());
    assert_eq!(reports_a[0].approved_loads[0].asset_id, 109);
}

#[test]
fn integration_pie_participant_rollback_and_zero_residue_isolation() {
    let mut gov =
        AssetStreamingBandwidthCapGovernor::new(multi_tier_config()).expect("valid governor");

    // 编辑器态预置：推进 2 tick 蓄积令牌并挂起 1 个未完成请求
    gov.enqueue_request(BandwidthLoadRequest {
        asset_id: 42,
        total_bytes: 2_000,
        priority: PRIORITY_NORMAL,
        distance_weight: 120,
    })
    .expect("enqueue editor asset");
    let _ = gov.advance_tick();
    let _ = gov.advance_tick();

    let editor_hash = PieParticipant::state_hash(&gov);
    let editor_hex = gov.state_hash_hex();
    assert_eq!(
        gov.participant_name(),
        "assets.asset_streaming_bandwidth_cap_governor"
    );

    // 进入 PIE：捕获快照 -> 模拟多档位、多请求、动态改规格运行 -> 重置 -> 恢复快照
    gov.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&gov), editor_hash);

    gov.set_profile(BandwidthProfile::CutsceneBurst);
    gov.update_tier_spec(
        BandwidthProfile::CutsceneBurst,
        BandwidthTierSpec {
            bytes_per_tick: 5_000,
            burst_cap_bytes: 10_000,
            emergency_reserve_bps: 1_000,
        },
    )
    .expect("update cutscene spec");
    gov.enqueue_request(BandwidthLoadRequest {
        asset_id: 777,
        total_bytes: 3_000,
        priority: PRIORITY_EMERGENCY,
        distance_weight: 500,
    })
    .expect("enqueue pie asset");
    let _ = gov.advance_tick();
    let _ = gov.advance_tick();
    assert_ne!(PieParticipant::state_hash(&gov), editor_hash);

    gov.reset_pie_state();
    assert_eq!(gov.current_tick(), 0);
    assert_eq!(gov.available_tokens_bytes(), 0);
    assert_eq!(gov.pending_count(), 0);
    assert_eq!(gov.total_granted_bytes(), 0);
    assert_eq!(gov.total_completed_requests(), 0);
    assert_eq!(gov.active_profile(), BandwidthProfile::NormalCruise);

    gov.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&gov), editor_hash);
    assert_eq!(gov.state_hash_hex(), editor_hex);
    assert_eq!(
        gov.config()
            .spec_for(BandwidthProfile::CutsceneBurst)
            .bytes_per_tick,
        3_000
    );
    assert!(gov.pending_request(42).is_some());
    assert!(gov.pending_request(777).is_none());
}

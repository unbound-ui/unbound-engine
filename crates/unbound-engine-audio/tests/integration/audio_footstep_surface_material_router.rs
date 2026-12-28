use unbound_engine_audio::{
    AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN, AudioFootstepSurfaceMaterialRouter,
    FootstepEntityId, FootstepRouteDecision, FootstepRouteRequest, FootstepRouterConfig,
    FootstepRouterError, FootstepSoundBankId, FootstepSpeedTier, FootstepSuppressReason,
    FootstepSurfaceMaterialId, FootstepSurfaceRule, FootstepVariantId,
};
use unbound_engine_core::PieParticipant;

fn make_rule(
    mat: u32,
    bank: u32,
    variants: &[u32],
    base_gain_bps: u32,
    interval_scale_bps: u32,
) -> FootstepSurfaceRule {
    FootstepSurfaceRule::new(
        FootstepSurfaceMaterialId::new(mat),
        FootstepSoundBankId::new(bank),
        variants
            .iter()
            .copied()
            .map(FootstepVariantId::new)
            .collect(),
    )
    .with_base_gain_bps(base_gain_bps)
    .with_interval_scale_bps(interval_scale_bps)
}

#[test]
fn footstep_router_surface_switching_speed_tiers_and_log_stats_end_to_end() {
    let mud = FootstepSurfaceMaterialId::new(10);
    let tile = FootstepSurfaceMaterialId::new(20);
    let fallback = FootstepSurfaceMaterialId::new(1);

    let mut router = AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
        fallback_material: Some(fallback),
        trigger_log_capacity: 4,
        ..FootstepRouterConfig::default()
    })
    .expect("valid router config");

    router
        .register_material(make_rule(1, 100, &[1, 2], 7_000, 10_000))
        .expect("register fallback");
    // Mud slows cadence by 125% (interval_scale_bps = 12_500) and dampens gain to 8_000 bps.
    router
        .register_material(make_rule(10, 110, &[101, 102, 103], 8_000, 12_500))
        .expect("register mud");
    router
        .register_material(make_rule(20, 120, &[201, 202], 10_000, 10_000))
        .expect("register tile");

    let player = FootstepEntityId::new(7);

    // Step 1: Walk on mud at t=1_000 ms (walk min_interval=380 * 1.25 = 475 ms, gain=8_000 * 7_500 / 10_000 = 6_000 bps).
    let ev1 = router
        .route(FootstepRouteRequest::new(player, mud, 3_000, 1_500, 1_000))
        .expect("step 1")
        .event()
        .expect("step 1 should trigger");
    assert_eq!(ev1.material_id, mud);
    assert_eq!(ev1.sound_bank_id, FootstepSoundBankId::new(110));
    assert_eq!(ev1.speed_tier, FootstepSpeedTier::Walk);
    assert_eq!(ev1.effective_interval_ms, 475);
    assert_eq!(ev1.effective_gain_bps, 6_000);

    // Step 2: 450 ms later on mud while still walking -> throttled (450 < 475).
    let throttled = router
        .route(FootstepRouteRequest::new(player, mud, 3_000, 1_500, 1_450))
        .expect("step 2");
    assert_eq!(
        throttled,
        FootstepRouteDecision::Suppressed(FootstepSuppressReason::EntityThrottled)
    );

    // Step 3: Transition onto tile while running at t=1_500 ms (500 >= 240) -> triggers with tile bank.
    let ev3 = router
        .route(FootstepRouteRequest::new(player, tile, 5_500, 1_500, 1_500))
        .expect("step 3")
        .event()
        .expect("step 3 should trigger");
    assert_eq!(ev3.material_id, tile);
    assert_eq!(ev3.sound_bank_id, FootstepSoundBankId::new(120));
    assert_eq!(ev3.speed_tier, FootstepSpeedTier::Run);
    assert_eq!(ev3.effective_gain_bps, 10_000);

    // Step 4: Unregistered material routes to fallback cleanly.
    let ev4 = router
        .route(FootstepRouteRequest::new(
            player,
            FootstepSurfaceMaterialId::new(999),
            1_000,
            1_500,
            2_200,
        ))
        .expect("step 4 fallback")
        .event()
        .expect("fallback should trigger");
    assert_eq!(ev4.material_id, fallback);
    assert_eq!(ev4.sound_bank_id, FootstepSoundBankId::new(100));
    assert_eq!(ev4.speed_tier, FootstepSpeedTier::Sneak);

    // Generate 3 more steps to verify bounded trigger_log capacity (4).
    for idx in 0..3_u64 {
        let ts = 2_600 + idx * 300;
        let _ = router
            .route(FootstepRouteRequest::new(player, tile, 5_500, 1_500, ts))
            .expect("extra step")
            .event()
            .expect("extra step triggered");
    }

    assert_eq!(router.trigger_log().len(), 4);
    assert_eq!(router.recent_triggers(2).len(), 2);
    assert_eq!(router.stats().triggered_count, 6);
    assert_eq!(router.stats().suppressed_entity_throttled, 1);
    assert_eq!(router.material_stats(mud).triggered_count, 1);
    assert_eq!(router.material_stats(mud).suppressed_entity_throttled, 1);
    assert_eq!(router.material_stats(tile).triggered_count, 4);
    assert_eq!(router.material_stats(fallback).triggered_count, 1);
}

#[test]
fn footstep_router_batch_arbitration_is_order_independent_and_deterministic() {
    assert_eq!(
        AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN,
        b"unbound.audio.audio_footstep_surface_material_router.v1"
    );

    let cfg = FootstepRouterConfig {
        max_global_concurrent: 3,
        default_voice_duration_ms: 250,
        ref_distance_mm: 2_000,
        max_audible_distance_mm: 22_000,
        min_audible_gain_bps: 100,
        ..FootstepRouterConfig::default()
    };

    let stone = FootstepSurfaceMaterialId::new(1);
    let metal = FootstepSurfaceMaterialId::new(2);

    let mut router_a = AudioFootstepSurfaceMaterialRouter::new(cfg).expect("router_a");
    let mut router_b = AudioFootstepSurfaceMaterialRouter::new(cfg).expect("router_b");

    // Register materials in reversed order across instances.
    router_a
        .register_material(make_rule(1, 10, &[1, 2, 3], 10_000, 10_000))
        .expect("a1");
    router_a
        .register_material(make_rule(2, 20, &[11, 12], 9_000, 10_000))
        .expect("a2");

    router_b
        .register_material(make_rule(2, 20, &[11, 12], 9_000, 10_000))
        .expect("b2");
    router_b
        .register_material(make_rule(1, 10, &[1, 2, 3], 10_000, 10_000))
        .expect("b1");

    assert_eq!(router_a.state_hash(), router_b.state_hash());

    let batch_forward = [
        FootstepRouteRequest::new(FootstepEntityId::new(1), stone, 5_000, 15_000, 1_000),
        FootstepRouteRequest::new(FootstepEntityId::new(2), stone, 5_000, 3_000, 1_000),
        FootstepRouteRequest::new(FootstepEntityId::new(3), metal, 4_000, 8_000, 1_000),
        FootstepRouteRequest::new(FootstepEntityId::new(4), stone, 5_500, 2_000, 1_000),
        FootstepRouteRequest::new(FootstepEntityId::new(5), metal, 2_500, 18_000, 1_000),
    ];
    let mut batch_reversed = batch_forward;
    batch_reversed.reverse();

    let out_a = router_a
        .route_batch_at(1_000, &batch_forward)
        .expect("batch_a");
    let out_b = router_b
        .route_batch_at(1_000, &batch_reversed)
        .expect("batch_b");

    assert_eq!(out_a, out_b);
    assert_eq!(router_a.state_hash(), router_b.state_hash());
    assert_eq!(router_a.active_voice_count(), 3);
    assert_eq!(router_a.stats().triggered_count, 3);
    assert_eq!(router_a.stats().suppressed_global_budget, 2);

    // Advance past voice expiry (1_000 + 250 = 1_250 ms) and confirm pruning frees all slots.
    let pruned_a = router_a.prune_expired_voices(1_250).expect("prune_a");
    let pruned_b = router_b.prune_expired_voices(1_250).expect("prune_b");
    assert_eq!(pruned_a, 3);
    assert_eq!(pruned_b, 3);
    assert_eq!(router_a.active_voice_count(), 0);
    assert_eq!(router_a.state_hash(), router_b.state_hash());
}

#[test]
fn footstep_router_pie_rollback_and_time_regression_guards() {
    let mut router = AudioFootstepSurfaceMaterialRouter::default();
    let grass = FootstepSurfaceMaterialId::new(4);
    router
        .register_material(make_rule(4, 40, &[401, 402, 403], 8_500, 10_000))
        .expect("register grass");

    let baseline_hash = router.state_hash();
    router.capture_pie_snapshot();

    // Unknown material without fallback fails cleanly without mutating state.
    assert_eq!(
        router.route(FootstepRouteRequest::new(
            FootstepEntityId::new(1),
            FootstepSurfaceMaterialId::new(404),
            3_000,
            1_000,
            100,
        )),
        Err(FootstepRouterError::UnknownMaterial(
            FootstepSurfaceMaterialId::new(404)
        ))
    );

    // Run active PIE traffic.
    let first = router
        .route(FootstepRouteRequest::new(
            FootstepEntityId::new(1),
            grass,
            5_200,
            2_000,
            500,
        ))
        .expect("pie step 1")
        .event()
        .expect("pie step 1 triggered");
    assert_eq!(first.trigger_seq, 0);
    assert_ne!(router.state_hash(), baseline_hash);

    // Regressing timestamp returns an explicit error.
    assert_eq!(
        router.route(FootstepRouteRequest::new(
            FootstepEntityId::new(1),
            grass,
            5_200,
            2_000,
            499,
        )),
        Err(FootstepRouterError::TimeRegression {
            current_ms: 500,
            requested_ms: 499,
        })
    );

    // Restore PIE snapshot -> exact baseline hash and zero runtime residue.
    router.restore_pie_snapshot();
    assert_eq!(router.state_hash(), baseline_hash);
    assert_eq!(router.last_timestamp_ms(), None);
    assert_eq!(router.next_trigger_seq(), 0);
    assert_eq!(router.active_voice_count(), 0);
    assert_eq!(router.tracked_entity_count(), 0);
    assert!(router.trigger_log().is_empty());
    assert_eq!(router.stats().total_requests, 0);

    // Re-running the exact same sequence after restore yields identical trigger sequence & variant.
    let replay = router
        .route(FootstepRouteRequest::new(
            FootstepEntityId::new(1),
            grass,
            5_200,
            2_000,
            500,
        ))
        .expect("replay step")
        .event()
        .expect("replay triggered");
    assert_eq!(replay, first);
}

use unbound_engine_animation::{
    AnimRootMotionStepAccumulator, ROOT_MOTION_SCALE_BPS_ONE, RootMotionChannelControl,
    RootMotionEntityId, RootMotionLoopBoundarySample, RootMotionStepConfig, RootMotionStepDelta,
    RootMotionStepError, RootMotionVec3Um, normalize_root_yaw_mdeg, shortest_root_yaw_delta_mdeg,
};
use unbound_engine_core::PieParticipant;

#[test]
fn multi_entity_accumulation_clamping_scaling_and_consume_zeroing() {
    let config = RootMotionStepConfig {
        max_entities: 8,
        max_linear_speed_um_per_sec: 10_000_000, // 10 m/s -> 200_000 um per 20 ms
        max_yaw_speed_mdeg_per_sec: 360_000,     // 360 deg/s -> 7_200 mdeg per 20 ms
        max_step_dt_ms: 100,
        max_scale_bps: 30_000,
    };
    let mut acc = AnimRootMotionStepAccumulator::new(config).expect("valid config");

    let hero = RootMotionEntityId(10);
    let boss = RootMotionEntityId(2);
    let frozen_npc = RootMotionEntityId(99);

    acc.register_entity(hero, RootMotionChannelControl::default())
        .expect("register hero");
    acc.register_entity(
        boss,
        RootMotionChannelControl {
            frozen: false,
            translation_scale_bps: 15_000,                 // 1.5x
            yaw_scale_bps: 5_000,                          // 0.5x
            max_linear_speed_override_um_per_sec: Some(0), // unlimited
            max_yaw_speed_override_mdeg_per_sec: Some(0),  // unlimited
        },
    )
    .expect("register boss");
    acc.register_entity(
        frozen_npc,
        RootMotionChannelControl {
            frozen: true,
            ..Default::default()
        },
    )
    .expect("register frozen_npc");

    // Deterministic ascending BTreeMap order
    assert_eq!(acc.entity_ids(), vec![boss, hero, frozen_npc]);

    // Hero submits a step that exceeds linear and yaw speed caps at dt=20ms (max 200_000 um, 7_200 mdeg)
    let hero_step1 = acc
        .submit_delta(hero, RootMotionVec3Um::new(600_000, 0, 800_000), 25_000, 20)
        .expect("hero step 1");
    assert!(hero_step1.clamped_translation);
    assert!(hero_step1.clamped_yaw);
    assert_eq!(
        hero_step1.translation_um,
        RootMotionVec3Um::new(120_000, 0, 160_000)
    );
    assert_eq!(hero_step1.yaw_mdeg, 7_200);

    // Hero submits a normal unclamped step
    let hero_step2 = acc
        .submit_delta(
            hero,
            RootMotionVec3Um::new(10_000, 5_000, -20_000),
            -2_200,
            20,
        )
        .expect("hero step 2");
    assert!(!hero_step2.clamped_translation);
    assert!(!hero_step2.clamped_yaw);

    // Boss submits a scaled step without clamping
    let boss_step = acc
        .submit_delta(boss, RootMotionVec3Um::new(100_000, 0, 200_000), 20_000, 20)
        .expect("boss step");
    assert!(!boss_step.clamped_translation);
    assert!(!boss_step.clamped_yaw);
    assert_eq!(
        boss_step.translation_um,
        RootMotionVec3Um::new(150_000, 0, 300_000)
    );
    assert_eq!(boss_step.yaw_mdeg, 10_000);

    // Frozen NPC ignores submitted deltas
    let npc_step = acc
        .submit_delta(frozen_npc, RootMotionVec3Um::new(500_000, 0, 0), 90_000, 20)
        .expect("frozen step");
    assert_eq!(npc_step, RootMotionStepDelta::ZERO);

    // Consume hero delta and verify zeroing
    let consumed_hero = acc.consume_delta(hero).expect("hero registered");
    assert_eq!(
        consumed_hero.translation_um,
        RootMotionVec3Um::new(130_000, 5_000, 140_000)
    );
    assert_eq!(consumed_hero.yaw_mdeg, 5_000);
    assert_eq!(consumed_hero.step_count, 2);
    assert!(consumed_hero.clamped_translation);
    assert!(consumed_hero.clamped_yaw);

    // Second consume immediately returns zero delta
    let consumed_hero_again = acc.consume_delta(hero).expect("hero still registered");
    assert!(consumed_hero_again.is_zero());

    // Batch consume_all_deltas returns only entities with non-zero pending deltas in BTreeMap order
    let batch = acc.consume_all_deltas();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].0, boss);
    assert_eq!(
        batch[0].1.translation_um,
        RootMotionVec3Um::new(150_000, 0, 300_000)
    );
    assert_eq!(batch[0].1.yaw_mdeg, 10_000);

    // Unfreezing and updating scale works dynamically
    acc.set_frozen(frozen_npc, false).expect("unfreeze");
    acc.set_scale_bps(frozen_npc, 20_000, ROOT_MOTION_SCALE_BPS_ONE)
        .expect("scale");
    let unfrozen_step = acc
        .submit_delta(frozen_npc, RootMotionVec3Um::new(40_000, 0, 0), 3_000, 20)
        .expect("unfrozen step");
    assert_eq!(
        unfrozen_step.translation_um,
        RootMotionVec3Um::new(80_000, 0, 0)
    );
    assert_eq!(unfrozen_step.yaw_mdeg, 3_000);
}

#[test]
fn loop_boundary_seamless_transition_and_yaw_wrapping() {
    let config = RootMotionStepConfig {
        max_linear_speed_um_per_sec: 0,
        max_yaw_speed_mdeg_per_sec: 0,
        ..Default::default()
    };
    let mut acc = AnimRootMotionStepAccumulator::new(config).expect("valid config");
    let runner = RootMotionEntityId(1);
    acc.register_entity(runner, RootMotionChannelControl::default())
        .expect("register runner");

    // Simulate a looping walk clip (2m forward, +90 deg yaw per loop) crossing the loop seam
    let sample_seam = RootMotionLoopBoundarySample {
        prev_translation_um: RootMotionVec3Um::new(0, 0, 1_900_000),
        prev_yaw_mdeg: 170_000,
        curr_translation_um: RootMotionVec3Um::new(0, 0, 150_000),
        curr_yaw_mdeg: -165_000,
        clip_start_translation_um: RootMotionVec3Um::ZERO,
        clip_start_yaw_mdeg: -180_000,
        clip_end_translation_um: RootMotionVec3Um::new(0, 0, 2_000_000),
        clip_end_yaw_mdeg: 180_000,
        loop_wraps: 1,
    };

    let delta = acc
        .submit_loop_boundary_sample(runner, sample_seam, 16)
        .expect("submit seam");
    assert_eq!(delta.translation_um, RootMotionVec3Um::new(0, 0, 250_000));
    assert_eq!(delta.yaw_mdeg, 25_000);
    assert_eq!(delta.wrapped_loops, 1);

    // Accumulate another large yaw step to verify canonical [-180_000, 180_000) wrap
    acc.submit_delta(runner, RootMotionVec3Um::ZERO, 170_000, 16)
        .expect("submit wrap yaw");
    let consumed = acc.consume_delta(runner).expect("consume");
    assert_eq!(consumed.yaw_mdeg, normalize_root_yaw_mdeg(195_000));
    assert_eq!(consumed.yaw_mdeg, -165_000);
    assert_eq!(shortest_root_yaw_delta_mdeg(170_000, -170_000), 20_000);
}

#[test]
fn error_paths_and_capacity_guardrails() {
    let config = RootMotionStepConfig {
        max_entities: 1,
        max_step_dt_ms: 50,
        max_scale_bps: 20_000,
        ..Default::default()
    };
    let mut acc = AnimRootMotionStepAccumulator::new(config).expect("valid config");
    let e1 = RootMotionEntityId(1);
    let e2 = RootMotionEntityId(2);

    acc.register_entity(e1, RootMotionChannelControl::default())
        .expect("register e1");
    assert_eq!(
        acc.register_entity(e2, RootMotionChannelControl::default()),
        Err(RootMotionStepError::CapacityExceeded { max_entities: 1 })
    );
    assert_eq!(
        acc.submit_delta(e2, RootMotionVec3Um::ZERO, 0, 16),
        Err(RootMotionStepError::EntityNotRegistered(e2))
    );
    assert_eq!(
        acc.submit_delta(e1, RootMotionVec3Um::ZERO, 0, 0),
        Err(RootMotionStepError::InvalidDtMs(0))
    );
    assert_eq!(
        acc.submit_delta(e1, RootMotionVec3Um::ZERO, 0, 51),
        Err(RootMotionStepError::InvalidDtMs(51))
    );
    assert_eq!(
        acc.set_scale_bps(e1, 25_000, 10_000),
        Err(RootMotionStepError::InvalidScaleBps {
            scale_bps: 25_000,
            max_scale_bps: 20_000,
        })
    );
}

#[test]
fn pie_participant_snapshot_reset_rollback_and_bit_exact_determinism() {
    let run_scenario = || -> ([u8; 32], [u8; 32], [u8; 32]) {
        let cfg = RootMotionStepConfig::default();
        let mut acc = AnimRootMotionStepAccumulator::new(cfg.clone()).expect("valid config");

        let e_a = RootMotionEntityId(101);
        let e_b = RootMotionEntityId(202);
        acc.register_entity(e_a, RootMotionChannelControl::default())
            .expect("register a");
        acc.register_entity(
            e_b,
            RootMotionChannelControl {
                translation_scale_bps: 12_500,
                yaw_scale_bps: 8_000,
                ..Default::default()
            },
        )
        .expect("register b");

        acc.submit_delta(e_a, RootMotionVec3Um::new(80_000, 0, 120_000), 12_000, 16)
            .expect("step a pre");
        acc.submit_delta(
            e_b,
            RootMotionVec3Um::new(-40_000, 10_000, 90_000),
            -8_000,
            16,
        )
        .expect("step b pre");
        acc.advance_tick();

        let pre_pie_digest = acc.state_digest();
        assert_eq!(pre_pie_digest, PieParticipant::state_hash(&acc));
        assert_eq!(acc.participant_name(), "anim_root_motion_step_accumulator");

        // Capture PIE snapshot
        acc.capture_pie_snapshot();

        // Mutate state heavily during PIE
        acc.submit_delta(e_a, RootMotionVec3Um::new(300_000, 0, 0), 45_000, 16)
            .expect("step a pie");
        let _ = acc.consume_delta(e_b);
        acc.set_frozen(e_b, true).expect("freeze b");
        let e_c = RootMotionEntityId(303);
        acc.register_entity(e_c, RootMotionChannelControl::default())
            .expect("register c");
        acc.advance_tick();
        let mid_pie_digest = acc.state_digest();
        assert_ne!(mid_pie_digest, pre_pie_digest);

        // Reset PIE state and verify zero residue vs fresh instance
        acc.reset_pie_state();
        let fresh_digest = AnimRootMotionStepAccumulator::new(cfg)
            .expect("fresh")
            .state_digest();
        assert_eq!(acc.entity_count(), 0);
        assert_eq!(acc.tick_counter(), 0);
        assert_eq!(acc.state_digest(), fresh_digest);

        // Restore PIE snapshot and verify bit-exact restoration
        acc.restore_pie_snapshot();
        let restored_digest = PieParticipant::state_hash(&acc);
        assert_eq!(restored_digest, pre_pie_digest);
        assert_eq!(acc.entity_count(), 2);
        assert!(acc.contains_entity(e_a));
        assert!(acc.contains_entity(e_b));
        assert!(!acc.contains_entity(e_c));
        assert_eq!(acc.tick_counter(), 1);
        let state_b = acc.channel_state(e_b).expect("b restored");
        assert!(!state_b.control.frozen);
        assert_eq!(state_b.pending.step_count, 1);

        (pre_pie_digest, mid_pie_digest, restored_digest)
    };

    let (pre_1, mid_1, res_1) = run_scenario();
    let (pre_2, mid_2, res_2) = run_scenario();
    assert_eq!(pre_1, pre_2);
    assert_eq!(mid_1, mid_2);
    assert_eq!(res_1, res_2);
}

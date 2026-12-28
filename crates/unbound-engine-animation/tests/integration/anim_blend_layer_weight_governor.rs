use unbound_engine_animation::{
    AnimBlendLayerWeightGovernor, BLEND_LAYER_WEIGHT_BPS_MAX, BlendLayerGovernorConfig,
    BlendLayerGovernorError, BlendLayerId, BlendLayerKind, BlendLayerSpec, BlendTransitionCurve,
    BlendTransitionPolicy, WeightNormalizationMode,
};
use unbound_engine_core::PieParticipant;

#[test]
fn multi_layer_normalization_is_exact_and_excludes_additive_layers() {
    let config = BlendLayerGovernorConfig {
        max_layers: 16,
        max_step_dt_ms: 100,
        silent_cull_threshold_bps: 10,
        normalization_mode: WeightNormalizationMode::ExactUnit,
    };
    let mut gov = AnimBlendLayerWeightGovernor::new(config).expect("valid config");

    // Three equal-weight non-additive layers (each 10_000 bps):
    // 10_000 / 3 = 3333 rem 1 -> remainder must go to highest priority, then lowest BlendLayerId.
    let base_a = BlendLayerId(10);
    let base_b = BlendLayerId(20);
    let upper = BlendLayerId(5);
    let additive = BlendLayerId(30);

    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 10_000,
        ..BlendLayerSpec::new(base_a, BlendLayerKind::Base, 1)
    })
    .expect("register base_a");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 10_000,
        ..BlendLayerSpec::new(base_b, BlendLayerKind::Base, 1)
    })
    .expect("register base_b");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 10_000,
        ..BlendLayerSpec::new(upper, BlendLayerKind::UpperBody, 5)
    })
    .expect("register upper");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 6_500,
        ..BlendLayerSpec::new(additive, BlendLayerKind::Additive, 2)
    })
    .expect("register additive");

    let snap = gov.evaluate_snapshot();
    assert_eq!(snap.pose_weight_sum_bps, BLEND_LAYER_WEIGHT_BPS_MAX);
    assert_eq!(snap.additive_weight_sum_bps, 6_500);
    assert_eq!(snap.active_layer_count, 4);
    assert_eq!(snap.culled_layer_count, 0);

    // UpperBody has highest priority (5), so it receives the +1 bps remainder.
    assert_eq!(snap.effective_weight_bps(upper), 3_334);
    assert_eq!(snap.effective_weight_bps(base_a), 3_333);
    assert_eq!(snap.effective_weight_bps(base_b), 3_333);
    // Additive layer retains its full independent weight.
    assert_eq!(snap.effective_weight_bps(additive), 6_500);

    // CapToUnit mode should NOT inflate weights when pose sum is already <= 10_000.
    let mut cap_gov = AnimBlendLayerWeightGovernor::new(BlendLayerGovernorConfig {
        normalization_mode: WeightNormalizationMode::CapToUnit,
        ..Default::default()
    })
    .expect("cap config");
    cap_gov
        .register_layer(BlendLayerSpec {
            initial_weight_bps: 4_000,
            ..BlendLayerSpec::new(BlendLayerId(1), BlendLayerKind::Base, 0)
        })
        .expect("register cap base");
    cap_gov
        .register_layer(BlendLayerSpec {
            initial_weight_bps: 3_000,
            ..BlendLayerSpec::new(BlendLayerId(2), BlendLayerKind::UpperBody, 1)
        })
        .expect("register cap upper");
    let cap_snap = cap_gov.evaluate_snapshot();
    assert_eq!(cap_snap.pose_weight_sum_bps, 7_000);
    assert_eq!(cap_snap.effective_weight_bps(BlendLayerId(1)), 4_000);
    assert_eq!(cap_snap.effective_weight_bps(BlendLayerId(2)), 3_000);
}

#[test]
fn override_ducking_suppresses_lower_layers_and_recovers_cleanly_on_fade_out() {
    let config = BlendLayerGovernorConfig {
        silent_cull_threshold_bps: 10,
        normalization_mode: WeightNormalizationMode::Disabled,
        ..Default::default()
    };
    let mut gov = AnimBlendLayerWeightGovernor::new(config).expect("valid config");

    let base = BlendLayerId(1);
    let upper = BlendLayerId(2);
    let additive = BlendLayerId(3);
    let immune_add = BlendLayerId(4);
    let ovr = BlendLayerId(10);

    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 10_000,
        ..BlendLayerSpec::new(base, BlendLayerKind::Base, 0)
    })
    .expect("base");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 8_000,
        ..BlendLayerSpec::new(upper, BlendLayerKind::UpperBody, 5)
    })
    .expect("upper");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 5_000,
        ..BlendLayerSpec::new(additive, BlendLayerKind::Additive, 5)
    })
    .expect("additive");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 5_000,
        duck_immune: true,
        ..BlendLayerSpec::new(immune_add, BlendLayerKind::Additive, 5)
    })
    .expect("immune additive");
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 0,
        override_ducking_bps: 10_000,
        transition_policy: BlendTransitionPolicy::symmetric(BlendTransitionCurve::Linear, 100),
        ..BlendLayerSpec::new(ovr, BlendLayerKind::Override, 10)
    })
    .expect("override");

    // Fade override in over 100ms in 50ms steps.
    gov.fade_in(ovr).expect("fade in override");
    let mid = gov.step(50).expect("step 50ms");
    assert_eq!(mid.effective_weight_bps(ovr), 5_000);
    assert_eq!(mid.effective_weight_bps(base), 5_000);
    assert_eq!(mid.effective_weight_bps(upper), 4_000);
    assert_eq!(mid.effective_weight_bps(additive), 2_500);
    // Duck-immune additive layer is unaffected.
    assert_eq!(mid.effective_weight_bps(immune_add), 5_000);

    // At 100ms, override reaches 10_000 bps -> non-immune lower layers fully suppressed & culled.
    let full = gov.step(50).expect("step 100ms");
    assert_eq!(full.effective_weight_bps(ovr), 10_000);
    assert_eq!(full.effective_weight_bps(base), 0);
    assert_eq!(full.effective_weight_bps(upper), 0);
    assert_eq!(full.effective_weight_bps(additive), 0);
    assert!(full.layer(base).expect("base entry").culled);
    assert!(full.layer(upper).expect("upper entry").culled);
    assert!(full.layer(additive).expect("additive entry").culled);
    assert_eq!(full.effective_weight_bps(immune_add), 5_000);

    // Muting the active override immediately restores lower layers without waiting for fade-out.
    gov.set_muted(ovr, true).expect("mute override");
    let muted_snap = gov.evaluate_snapshot();
    assert!(muted_snap.layer(ovr).expect("ovr entry").muted);
    assert!(muted_snap.layer(ovr).expect("ovr entry").culled);
    assert_eq!(muted_snap.effective_weight_bps(base), 10_000);
    assert_eq!(muted_snap.effective_weight_bps(upper), 8_000);

    // Unmute, then fade override out smoothly to 0 and confirm full recovery.
    gov.set_muted(ovr, false).expect("unmute override");
    gov.fade_out(ovr).expect("fade out override");
    let half_recover = gov.step(50).expect("recover 50ms");
    assert_eq!(half_recover.effective_weight_bps(ovr), 5_000);
    assert_eq!(half_recover.effective_weight_bps(base), 5_000);
    assert_eq!(half_recover.effective_weight_bps(upper), 4_000);

    let recovered = gov.step(50).expect("recover 100ms");
    assert_eq!(recovered.effective_weight_bps(ovr), 0);
    assert!(recovered.layer(ovr).expect("ovr culled").culled);
    assert_eq!(recovered.effective_weight_bps(base), 10_000);
    assert_eq!(recovered.effective_weight_bps(upper), 8_000);
    assert_eq!(recovered.effective_weight_bps(additive), 5_000);
}

#[test]
fn smooth_fade_boundaries_silent_culling_and_interrupt_retargeting() {
    let config = BlendLayerGovernorConfig {
        silent_cull_threshold_bps: 100, // 1%
        normalization_mode: WeightNormalizationMode::Disabled,
        ..Default::default()
    };
    let mut gov = AnimBlendLayerWeightGovernor::new(config).expect("valid config");

    let layer = BlendLayerId(7);
    gov.register_layer(BlendLayerSpec {
        initial_weight_bps: 0,
        transition_policy: BlendTransitionPolicy {
            curve: BlendTransitionCurve::SmoothStep,
            fade_in_ms: 200,
            fade_out_ms: 100,
        },
        ..BlendLayerSpec::new(layer, BlendLayerKind::UpperBody, 2)
    })
    .expect("register layer");

    // Start SmoothStep fade-in from 0 -> 10_000 over 200ms.
    gov.fade_in(layer).expect("fade in");

    // At 10ms (t = 5% = 500 bps): smoothstep(0.05) = 0.00725 = 72 bps < 100 bps cull threshold.
    let s1 = gov.step(10).expect("step 10ms");
    let entry1 = s1.layer(layer).expect("entry1");
    assert_eq!(entry1.raw_weight_bps, 72);
    assert!(entry1.culled);
    assert_eq!(entry1.effective_weight_bps, 0);

    // At 100ms total (t = 50%): smoothstep(0.5) = 5_000 bps exactly.
    let s2 = gov.step(90).expect("step +90ms");
    assert_eq!(s2.effective_weight_bps(layer), 5_000);
    assert!(gov.layer_state(layer).expect("state").transitioning);

    // Interrupt mid-transition and retarget to 2_000 bps using Instant policy.
    gov.set_target_weight_with_policy(layer, 2_000, BlendTransitionPolicy::INSTANT)
        .expect("instant retarget");
    let st = gov.layer_state(layer).expect("state after instant");
    assert_eq!(st.current_weight_bps, 2_000);
    assert!(!st.transitioning);

    // Fade out from 2_000 -> 0 over 100ms in two 60ms steps (overshoot clamped cleanly to 0).
    gov.fade_out(layer).expect("fade out");
    let s3 = gov.step(60).expect("step 60ms");
    assert!(s3.effective_weight_bps(layer) < 2_000);
    let s4 = gov.step(60).expect("step +60ms overshoot");
    assert_eq!(s4.effective_weight_bps(layer), 0);
    assert!(s4.layer(layer).expect("final entry").culled);
    assert!(!gov.layer_state(layer).expect("final state").transitioning);

    // Invalid weights / dt / capacity errors return cleanly without panicking.
    assert_eq!(
        gov.set_target_weight(layer, 10_001),
        Err(BlendLayerGovernorError::InvalidWeightBps(10_001))
    );
    assert_eq!(
        gov.step(251),
        Err(BlendLayerGovernorError::InvalidDtMs(251))
    );
}

#[test]
fn state_digest_is_bit_exact_across_independent_runs_and_registration_orders() {
    let run_scenario = |reverse_register: bool| -> Vec<[u8; 32]> {
        let mut gov = AnimBlendLayerWeightGovernor::new(BlendLayerGovernorConfig {
            normalization_mode: WeightNormalizationMode::CapToUnit,
            ..Default::default()
        })
        .expect("valid config");

        let specs = [
            BlendLayerSpec {
                initial_weight_bps: 10_000,
                transition_policy: BlendTransitionPolicy::symmetric(
                    BlendTransitionCurve::SmoothStep,
                    120,
                ),
                ..BlendLayerSpec::new(BlendLayerId(1), BlendLayerKind::Base, 0)
            },
            BlendLayerSpec {
                initial_weight_bps: 4_000,
                transition_policy: BlendTransitionPolicy::symmetric(
                    BlendTransitionCurve::EaseOutQuad,
                    160,
                ),
                ..BlendLayerSpec::new(BlendLayerId(2), BlendLayerKind::UpperBody, 5)
            },
            BlendLayerSpec {
                initial_weight_bps: 2_500,
                transition_policy: BlendTransitionPolicy::symmetric(
                    BlendTransitionCurve::EaseInQuad,
                    80,
                ),
                ..BlendLayerSpec::new(BlendLayerId(3), BlendLayerKind::Additive, 3)
            },
            BlendLayerSpec {
                initial_weight_bps: 0,
                override_ducking_bps: 9_000,
                transition_policy: BlendTransitionPolicy::symmetric(
                    BlendTransitionCurve::Linear,
                    100,
                ),
                ..BlendLayerSpec::new(BlendLayerId(4), BlendLayerKind::Override, 20)
            },
        ];

        if reverse_register {
            for spec in specs.into_iter().rev() {
                gov.register_layer(spec).expect("register rev");
            }
        } else {
            for spec in specs {
                gov.register_layer(spec).expect("register fwd");
            }
        }

        let mut digests = vec![gov.state_digest()];
        gov.set_target_weight(BlendLayerId(2), 9_000).expect("t2");
        gov.fade_in(BlendLayerId(4)).expect("fade in ovr");

        for tick in 0..8 {
            let snap = gov.step(20).expect("step");
            assert_eq!(snap.state_digest, gov.state_digest());
            digests.push(snap.state_digest);
            if tick == 4 {
                gov.fade_out(BlendLayerId(4)).expect("fade out ovr");
                gov.set_target_weight(BlendLayerId(3), 7_500).expect("t3");
            }
        }
        digests
    };

    let run_a = run_scenario(false);
    let run_b = run_scenario(true);
    assert_eq!(run_a, run_b);
    assert_ne!(run_a[0], *run_a.last().expect("non-empty"));
}

#[test]
fn pie_participant_capture_reset_restore_and_replay_zero_residue() {
    let config = BlendLayerGovernorConfig::default();
    let mut gov = AnimBlendLayerWeightGovernor::new(config.clone()).expect("valid config");

    let base = BlendLayerId(1);
    let upper = BlendLayerId(2);
    let ovr = BlendLayerId(3);

    gov.register_layer(BlendLayerSpec::new(base, BlendLayerKind::Base, 0))
        .expect("base");
    gov.register_layer(BlendLayerSpec::new(upper, BlendLayerKind::UpperBody, 5))
        .expect("upper");
    gov.register_layer(BlendLayerSpec::new(ovr, BlendLayerKind::Override, 10))
        .expect("ovr");

    gov.set_target_weight(upper, 6_000).expect("upper target");
    gov.step(30).expect("pre-pie step");

    let captured_hash = PieParticipant::state_hash(&gov);
    assert_eq!(captured_hash, gov.state_digest());
    assert_eq!(gov.participant_name(), "anim_blend_layer_weight_governor");

    gov.capture_pie_snapshot();

    // Mutate heavily during PIE session.
    gov.fade_in(ovr).expect("fade in ovr");
    gov.set_muted(upper, true).expect("mute upper");
    let pie_snap_1 = gov.step(40).expect("pie step 1");
    let pie_snap_2 = gov.step(40).expect("pie step 2");
    assert_ne!(pie_snap_2.state_digest, captured_hash);

    // Reset must match a brand-new governor bit-for-bit.
    gov.reset_pie_state();
    assert_eq!(gov.layer_count(), 0);
    assert_eq!(gov.tick_counter(), 0);
    let fresh = AnimBlendLayerWeightGovernor::new(config).expect("fresh");
    assert_eq!(PieParticipant::state_hash(&gov), fresh.state_digest());

    // Restore must recover exact pre-PIE state and replay identically.
    gov.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&gov), captured_hash);
    assert_eq!(gov.layer_count(), 3);
    assert!(!gov.is_muted(upper));

    gov.fade_in(ovr).expect("replay fade in ovr");
    gov.set_muted(upper, true).expect("replay mute upper");
    let replay_snap_1 = gov.step(40).expect("replay step 1");
    let replay_snap_2 = gov.step(40).expect("replay step 2");
    assert_eq!(replay_snap_1, pie_snap_1);
    assert_eq!(replay_snap_2, pie_snap_2);
}

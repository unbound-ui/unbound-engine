use unbound_engine_audio::{
    AttenuationConeProfile, AttenuationProfileId, CONE_COS_BPS_SCALE, ConeEvalInput,
    DEFAULT_AIR_ABSORPTION_START_MM, DEFAULT_MAX_DIST_MM, DEFAULT_MAX_LPF_CUTOFF_HZ,
    DEFAULT_MIN_DIST_MM, DEFAULT_MIN_LPF_CUTOFF_HZ, EmitterId, MAX_ATTENUATION_GAIN_BPS,
    RolloffCurve, SOUND_ATTENUATION_CONE_EVAL_HASH_DOMAIN, SoundAttenuationConeEvaluator,
};
use unbound_engine_core::PieParticipant;

fn make_profile(id: u32, rolloff: RolloffCurve) -> AttenuationConeProfile {
    AttenuationConeProfile {
        profile_id: AttenuationProfileId(id),
        min_dist_mm: 2_000,
        max_dist_mm: 22_000,
        rolloff,
        inner_cone_cos_bps: 8_000,
        outer_cone_cos_bps: -2_000,
        outer_cone_gain_bps: 1_500,
        air_absorption_start_mm: 6_000,
        min_lpf_cutoff_hz: 1_200,
        max_lpf_cutoff_hz: 20_000,
    }
}

#[test]
fn sound_attenuation_cone_eval_distance_curves_monotonicity_and_cutoffs() {
    for rolloff in [
        RolloffCurve::Linear,
        RolloffCurve::InverseDistance,
        RolloffCurve::QuadraticSmooth,
    ] {
        let mut evaluator = SoundAttenuationConeEvaluator::new();
        evaluator.register_profile(make_profile(1, rolloff));

        let near = evaluator.evaluate(ConeEvalInput {
            emitter_id: EmitterId(10),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [1_500, 0, 0],
        });
        assert_eq!(near.distance_mm, 1_500);
        assert_eq!(near.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert_eq!(near.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert_eq!(near.combined_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert!(near.audible);

        let at_min = evaluator.evaluate(ConeEvalInput {
            emitter_id: EmitterId(10),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [2_000, 0, 0],
        });
        assert_eq!(at_min.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
        assert!(at_min.audible);

        let mut prev_gain = MAX_ATTENUATION_GAIN_BPS;
        for step_mm in (2_000_i64..=22_000).step_by(250) {
            let out = evaluator.evaluate(ConeEvalInput {
                emitter_id: EmitterId(10),
                profile_id: AttenuationProfileId(1),
                emitter_pos_mm: [0, 0, 0],
                emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
                listener_pos_mm: [step_mm, 0, 0],
            });
            assert!(out.distance_gain_bps <= prev_gain);
            assert!(out.combined_gain_bps <= MAX_ATTENUATION_GAIN_BPS);
            prev_gain = out.distance_gain_bps;
        }

        let at_max = evaluator.evaluate(ConeEvalInput {
            emitter_id: EmitterId(10),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [22_000, 0, 0],
        });
        assert_eq!(at_max.distance_gain_bps, 0);
        assert_eq!(at_max.combined_gain_bps, 0);
        assert!(!at_max.audible);

        let beyond_max = evaluator.evaluate(ConeEvalInput {
            emitter_id: EmitterId(10),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [35_000, 0, 0],
        });
        assert_eq!(beyond_max.distance_gain_bps, 0);
        assert_eq!(beyond_max.combined_gain_bps, 0);
        assert!(!beyond_max.audible);
    }

    let mut cmp_eval = SoundAttenuationConeEvaluator::new();
    cmp_eval.register_profile(make_profile(1, RolloffCurve::Linear));
    cmp_eval.register_profile(make_profile(2, RolloffCurve::InverseDistance));
    cmp_eval.register_profile(make_profile(3, RolloffCurve::QuadraticSmooth));

    let mid_linear = cmp_eval.evaluate(ConeEvalInput {
        emitter_id: EmitterId(1),
        profile_id: AttenuationProfileId(1),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [12_000, 0, 0],
    });
    let mid_inverse = cmp_eval.evaluate(ConeEvalInput {
        emitter_id: EmitterId(2),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [12_000, 0, 0],
    });
    let mid_quad = cmp_eval.evaluate(ConeEvalInput {
        emitter_id: EmitterId(3),
        profile_id: AttenuationProfileId(3),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [12_000, 0, 0],
    });
    assert_eq!(mid_linear.distance_gain_bps, 5_000);
    assert_eq!(mid_quad.distance_gain_bps, 5_000);
    assert!(mid_inverse.distance_gain_bps < mid_linear.distance_gain_bps);
    assert!(mid_inverse.distance_gain_bps > 0);
}

#[test]
fn sound_attenuation_cone_eval_inner_transition_outer_cone_interpolation() {
    let mut evaluator = SoundAttenuationConeEvaluator::new();
    evaluator.register_profile(AttenuationConeProfile {
        profile_id: AttenuationProfileId(2),
        min_dist_mm: 1_000,
        max_dist_mm: 50_000,
        rolloff: RolloffCurve::Linear,
        inner_cone_cos_bps: 8_000,
        outer_cone_cos_bps: 0,
        outer_cone_gain_bps: 2_000,
        air_absorption_start_mm: 10_000,
        min_lpf_cutoff_hz: 1_500,
        max_lpf_cutoff_hz: 20_000,
    });

    let on_axis = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(1),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [1_000, 0, 0],
    });
    assert_eq!(on_axis.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);

    let inside_inner = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(2),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [9_000, 4_000, 0],
    });
    assert_eq!(inside_inner.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);

    let transition_hi = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(3),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [6_000, 8_000, 0],
    });
    assert_eq!(transition_hi.cone_gain_bps, 8_000);

    let transition_lo = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(4),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [2_000, 9_798, 0],
    });
    assert!(transition_lo.cone_gain_bps < transition_hi.cone_gain_bps);
    assert!(transition_lo.cone_gain_bps > 2_000);

    let perpendicular = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(5),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [0, 5_000, 0],
    });
    assert_eq!(perpendicular.cone_gain_bps, 2_000);

    let behind = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(6),
        profile_id: AttenuationProfileId(2),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [-5_000, 0, 0],
    });
    assert_eq!(behind.cone_gain_bps, 2_000);
}

#[test]
fn sound_attenuation_cone_eval_air_absorption_lpf_monotonic_and_clamped() {
    let mut evaluator = SoundAttenuationConeEvaluator::new();
    evaluator.register_profile(make_profile(3, RolloffCurve::Linear));

    let mut prev_lpf = 20_000_u32;
    for dist in (0_i64..=30_000).step_by(500) {
        let out = evaluator.evaluate(ConeEvalInput {
            emitter_id: EmitterId(7),
            profile_id: AttenuationProfileId(3),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
            listener_pos_mm: [dist, 0, 0],
        });
        assert!((1_200..=20_000).contains(&out.lpf_cutoff_hz));
        assert!(out.lpf_cutoff_hz <= prev_lpf);
        if dist <= 6_000 {
            assert_eq!(out.lpf_cutoff_hz, 20_000);
        }
        if dist >= 22_000 {
            assert_eq!(out.lpf_cutoff_hz, 1_200);
        }
        prev_lpf = out.lpf_cutoff_hz;
    }
}

#[test]
fn sound_attenuation_cone_eval_degenerate_cases_and_unknown_profile_fallback() {
    let mut evaluator = SoundAttenuationConeEvaluator::new();

    let unknown_near = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(100),
        profile_id: AttenuationProfileId(999),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [-i64::from(DEFAULT_MIN_DIST_MM), 0, 0],
    });
    assert_eq!(unknown_near.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
    assert_eq!(unknown_near.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);
    assert_eq!(unknown_near.lpf_cutoff_hz, DEFAULT_MAX_LPF_CUTOFF_HZ);
    assert!(unknown_near.audible);

    let unknown_far = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(101),
        profile_id: AttenuationProfileId(999),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [i64::from(DEFAULT_MAX_DIST_MM), 0, 0],
    });
    assert_eq!(unknown_far.distance_gain_bps, 0);
    assert!(!unknown_far.audible);
    assert_eq!(unknown_far.lpf_cutoff_hz, DEFAULT_MIN_LPF_CUTOFF_HZ);

    let unknown_mid = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(102),
        profile_id: AttenuationProfileId(999),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [i64::from(DEFAULT_AIR_ABSORPTION_START_MM) + 10_000, 0, 0],
    });
    assert!(unknown_mid.lpf_cutoff_hz < DEFAULT_MAX_LPF_CUTOFF_HZ);
    assert!(unknown_mid.lpf_cutoff_hz > DEFAULT_MIN_LPF_CUTOFF_HZ);

    evaluator.register_profile(AttenuationConeProfile {
        profile_id: AttenuationProfileId(4),
        min_dist_mm: 5_000,
        max_dist_mm: 5_000,
        rolloff: RolloffCurve::QuadraticSmooth,
        inner_cone_cos_bps: 5_000,
        outer_cone_cos_bps: 5_000,
        outer_cone_gain_bps: 0,
        air_absorption_start_mm: 8_000,
        min_lpf_cutoff_hz: 2_000,
        max_lpf_cutoff_hz: 2_000,
    });

    let zero_fwd = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(103),
        profile_id: AttenuationProfileId(4),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [0, 0, 0],
        listener_pos_mm: [-3_000, 0, 0],
    });
    assert_eq!(zero_fwd.distance_gain_bps, MAX_ATTENUATION_GAIN_BPS);
    assert_eq!(zero_fwd.cone_gain_bps, MAX_ATTENUATION_GAIN_BPS);
    assert_eq!(zero_fwd.lpf_cutoff_hz, 2_000);
    assert!(zero_fwd.audible);

    let silent_outer = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(104),
        profile_id: AttenuationProfileId(4),
        emitter_pos_mm: [0, 0, 0],
        emitter_forward_bps: [CONE_COS_BPS_SCALE, 0, 0],
        listener_pos_mm: [-3_000, 0, 0],
    });
    assert_eq!(silent_outer.cone_gain_bps, 0);
    assert_eq!(silent_outer.combined_gain_bps, 0);
    assert!(!silent_outer.audible);

    let huge_coords = evaluator.evaluate(ConeEvalInput {
        emitter_id: EmitterId(105),
        profile_id: AttenuationProfileId(4),
        emitter_pos_mm: [-1_000_000_000_000, 2_000_000_000_000, -3_000_000_000_000],
        emitter_forward_bps: [0, 0, CONE_COS_BPS_SCALE],
        listener_pos_mm: [4_000_000_000_000, -5_000_000_000_000, 6_000_000_000_000],
    });
    assert!(huge_coords.distance_mm > 10_000_000_000_000);
    assert_eq!(huge_coords.distance_gain_bps, 0);
    assert!(!huge_coords.audible);
}

#[test]
fn sound_attenuation_cone_eval_emitter_lifecycle_determinism_and_pie_zero_residue() {
    assert_eq!(
        SOUND_ATTENUATION_CONE_EVAL_HASH_DOMAIN,
        b"unbound.audio.sound_attenuation_cone_eval.v1"
    );

    let mut eval_a = SoundAttenuationConeEvaluator::new();
    let mut eval_b = SoundAttenuationConeEvaluator::new();
    eval_a.register_profile(make_profile(1, RolloffCurve::Linear));
    eval_a.register_profile(make_profile(2, RolloffCurve::InverseDistance));
    eval_b.register_profile(make_profile(2, RolloffCurve::InverseDistance));
    eval_b.register_profile(make_profile(1, RolloffCurve::Linear));
    assert_eq!(eval_a.registered_profile_count(), 2);
    assert_eq!(eval_a.state_hash(), eval_b.state_hash());

    let baseline_hash = eval_a.state_hash();
    eval_a.capture_pie_snapshot();

    let inputs = [
        ConeEvalInput {
            emitter_id: EmitterId(20),
            profile_id: AttenuationProfileId(1),
            emitter_pos_mm: [1_000, 2_000, 3_000],
            emitter_forward_bps: [7_071, 7_071, 0],
            listener_pos_mm: [6_000, 4_000, 3_000],
        },
        ConeEvalInput {
            emitter_id: EmitterId(10),
            profile_id: AttenuationProfileId(2),
            emitter_pos_mm: [0, 0, 0],
            emitter_forward_bps: [0, 0, CONE_COS_BPS_SCALE],
            listener_pos_mm: [0, 3_000, 9_000],
        },
    ];

    let out_a0 = eval_a.evaluate(inputs[0]);
    let out_a1 = eval_a.evaluate(inputs[1]);
    let out_b1 = eval_b.evaluate(inputs[1]);
    let out_b0 = eval_b.evaluate(inputs[0]);

    assert_eq!(out_a0, out_b0);
    assert_eq!(out_a1, out_b1);
    assert_eq!(eval_a.last_output(EmitterId(20)), Some(out_a0));
    assert_eq!(eval_a.last_output(EmitterId(10)), Some(out_a1));
    assert_eq!(eval_a.tracked_emitter_count(), 2);
    assert_eq!(eval_a.state_hash(), eval_b.state_hash());
    assert_ne!(eval_a.state_hash(), baseline_hash);

    assert!(eval_a.remove_emitter(EmitterId(20)));
    assert!(!eval_a.remove_emitter(EmitterId(20)));
    assert_eq!(eval_a.last_output(EmitterId(20)), None);
    assert_eq!(eval_a.tracked_emitter_count(), 1);

    eval_a.reset_for_pie();
    assert_eq!(eval_a.tracked_emitter_count(), 0);
    assert_eq!(eval_a.registered_profile_count(), 2);
    assert_eq!(eval_a.state_hash(), baseline_hash);

    let _ = eval_a.evaluate(inputs[0]);
    assert_ne!(eval_a.state_hash(), baseline_hash);
    eval_a.restore_pie_snapshot();
    assert_eq!(eval_a.state_hash(), baseline_hash);
    assert_eq!(eval_a.tracked_emitter_count(), 0);
    assert_eq!(eval_a.registered_profile_count(), 2);
    assert_eq!(eval_a.participant_name(), "sound_attenuation_cone_eval");
}

use unbound_engine_animation::{
    FACIAL_WEIGHT_BPS_SCALE, FacialBlendshapeChannelMixer, FacialChannelId, FacialChannelSpec,
    FacialLayerBlendMode, FacialLayerId, FacialLayerKind, FacialLayerSpec, FacialMixerConfig,
    FacialMutexGroupId, FacialMutexGroupSpec, MutexSuppressionPolicy,
};
use unbound_engine_core::PieParticipant;

fn build_dialogue_expression_mixer() -> FacialBlendshapeChannelMixer {
    let mut mixer =
        FacialBlendshapeChannelMixer::new(FacialMixerConfig::default()).expect("valid config");

    // Group 1 (Mouth): PrioritySuppress so dialogue visemes take priority over emotional mouth shapes.
    mixer
        .register_mutex_group(FacialMutexGroupSpec {
            id: FacialMutexGroupId(1),
            max_total_weight_bps: 10_000,
            policy: MutexSuppressionPolicy::PrioritySuppress,
        })
        .expect("mouth mutex group");

    // Group 2 (Eyes): Normalize so combined eyelid actions stay within 100% closure budget.
    mixer
        .register_mutex_group(FacialMutexGroupSpec {
            id: FacialMutexGroupId(2),
            max_total_weight_bps: 10_000,
            policy: MutexSuppressionPolicy::Normalize,
        })
        .expect("eye mutex group");

    // Channels: 1=jaw_open, 2=mouth_smile, 3=eye_blink_l, 4=eye_squint_l, 5=brow_inner_up
    mixer
        .register_channel(FacialChannelSpec {
            id: FacialChannelId(1),
            mutex_group: Some(FacialMutexGroupId(1)),
            max_weight_bps: 9_000,
            max_rise_rate_bps_per_sec: 40_000,
            max_fall_rate_bps_per_sec: 30_000,
        })
        .expect("jaw_open");
    mixer
        .register_channel(FacialChannelSpec {
            id: FacialChannelId(2),
            mutex_group: Some(FacialMutexGroupId(1)),
            max_weight_bps: 8_500,
            max_rise_rate_bps_per_sec: 20_000,
            max_fall_rate_bps_per_sec: 20_000,
        })
        .expect("mouth_smile");
    mixer
        .register_channel(FacialChannelSpec {
            id: FacialChannelId(3),
            mutex_group: Some(FacialMutexGroupId(2)),
            max_weight_bps: 10_000,
            max_rise_rate_bps_per_sec: 0,
            max_fall_rate_bps_per_sec: 0,
        })
        .expect("eye_blink_l");
    mixer
        .register_channel(FacialChannelSpec {
            id: FacialChannelId(4),
            mutex_group: Some(FacialMutexGroupId(2)),
            max_weight_bps: 8_000,
            max_rise_rate_bps_per_sec: 0,
            max_fall_rate_bps_per_sec: 0,
        })
        .expect("eye_squint_l");
    mixer
        .register_channel(FacialChannelSpec {
            id: FacialChannelId(5),
            mutex_group: None,
            max_weight_bps: 10_000,
            max_rise_rate_bps_per_sec: 25_000,
            max_fall_rate_bps_per_sec: 25_000,
        })
        .expect("brow_inner_up");

    // Layers: Blink (100) > Viseme (60) > Emotion (30) > MicroExpression (10, Additive)
    mixer
        .register_layer(FacialLayerSpec {
            id: FacialLayerId(1),
            kind: FacialLayerKind::MicroExpression,
            priority: 10,
            blend_mode: FacialLayerBlendMode::Additive,
            default_weight_bps: 10_000,
            override_suppression_bps: 0,
        })
        .expect("micro layer");
    mixer
        .register_layer(FacialLayerSpec {
            id: FacialLayerId(2),
            kind: FacialLayerKind::Emotion,
            priority: 30,
            blend_mode: FacialLayerBlendMode::Override,
            default_weight_bps: 10_000,
            override_suppression_bps: 10_000,
        })
        .expect("emotion layer");
    mixer
        .register_layer(FacialLayerSpec {
            id: FacialLayerId(3),
            kind: FacialLayerKind::Viseme,
            priority: 60,
            blend_mode: FacialLayerBlendMode::Override,
            default_weight_bps: 10_000,
            override_suppression_bps: 10_000,
        })
        .expect("viseme layer");
    mixer
        .register_layer(FacialLayerSpec {
            id: FacialLayerId(4),
            kind: FacialLayerKind::Blink,
            priority: 100,
            blend_mode: FacialLayerBlendMode::Override,
            default_weight_bps: 10_000,
            override_suppression_bps: 10_000,
        })
        .expect("blink layer");

    mixer
}

#[test]
fn dialogue_viseme_emotion_blink_and_micro_expression_end_to_end_mix() {
    let mut mixer = build_dialogue_expression_mixer();

    // Emotion smiles (7000) + squints (6000) + raises brow (4000).
    mixer
        .submit_layer_weights(
            FacialLayerId(2),
            &[
                (FacialChannelId(2), 7_000),
                (FacialChannelId(4), 6_000),
                (FacialChannelId(5), 4_000),
            ],
        )
        .expect("submit emotion");

    // Micro-expression adds subtle brow twitch (1500) on top of emotion.
    mixer
        .submit_layer_weight(FacialLayerId(1), FacialChannelId(5), 1_500)
        .expect("submit micro");

    // Viseme opens jaw strongly (9500 -> clamped to 9000).
    mixer
        .submit_layer_weight(FacialLayerId(3), FacialChannelId(1), 9_500)
        .expect("submit viseme");

    // Blink closes eyelid completely (10000), competing with squint (6000) in Eye mutex group.
    mixer
        .submit_layer_weight(FacialLayerId(4), FacialChannelId(3), 10_000)
        .expect("submit blink");

    // Step 10 ticks of 50ms so slew-limited channels reach steady state.
    let mut last = mixer.step(50);
    for _ in 0..9 {
        last = mixer.step(50);
    }

    // Mouth group (PrioritySuppress, cap 10_000): jaw_open (Viseme, prio 60) gets full 9000;
    // mouth_smile (Emotion, prio 30) gets remaining 1000.
    assert_eq!(last.final_weights.get(&FacialChannelId(1)), Some(&9_000));
    assert_eq!(last.final_weights.get(&FacialChannelId(2)), Some(&1_000));
    assert!(
        last.channel_diagnostics
            .get(&FacialChannelId(1))
            .expect("jaw diag")
            .clamped_to_channel_max
    );
    assert_eq!(
        last.channel_diagnostics
            .get(&FacialChannelId(2))
            .expect("smile diag")
            .suppressed_by_mutex_bps,
        6_000
    );

    // Eye group (Normalize, cap 10_000): 10000 and 6000 normalized to floor(10000*10000/16000)=6250
    // and floor(6000*10000/16000)=3750.
    assert_eq!(last.final_weights.get(&FacialChannelId(3)), Some(&6_250));
    assert_eq!(last.final_weights.get(&FacialChannelId(4)), Some(&3_750));
    let eye_group = last
        .mutex_group_diagnostics
        .get(&FacialMutexGroupId(2))
        .expect("eye group diag");
    assert_eq!(eye_group.pre_solve_sum_bps, 16_000);
    assert_eq!(eye_group.post_solve_sum_bps, 10_000);
    assert!(eye_group.suppressed);

    // Brow: Emotion (4000, Override leaves 6000 authority) + MicroExpression (1500 * 0.6 = 900) = 4900.
    assert_eq!(last.final_weights.get(&FacialChannelId(5)), Some(&4_900));
}

#[test]
fn multi_frame_invariants_and_dual_run_bit_exact_determinism() {
    let run_scenario = || -> ([u8; 32], Vec<(u64, [u16; 5])>) {
        let mut mixer = build_dialogue_expression_mixer();
        let mut trace = Vec::new();

        for tick in 0..30_u32 {
            let viseme_jaw = ((tick * 1_700) % 10_001) as u16;
            let emotion_smile = (8_000_u32.saturating_sub(tick * 150)) as u16;
            let blink = if tick % 7 == 0 { 10_000 } else { 0 };
            let squint = if tick % 3 == 0 { 7_500 } else { 2_500 };

            mixer
                .submit_layer_weight(FacialLayerId(3), FacialChannelId(1), viseme_jaw)
                .expect("viseme");
            mixer
                .submit_layer_weights(
                    FacialLayerId(2),
                    &[
                        (FacialChannelId(2), emotion_smile),
                        (FacialChannelId(4), squint),
                    ],
                )
                .expect("emotion");
            mixer
                .submit_layer_weight(FacialLayerId(4), FacialChannelId(3), blink)
                .expect("blink");

            let out = mixer.step(16);

            for &w in out.final_weights.values() {
                assert!(w <= FACIAL_WEIGHT_BPS_SCALE);
            }
            for gdiag in out.mutex_group_diagnostics.values() {
                assert!(gdiag.post_solve_sum_bps <= u32::from(gdiag.cap_bps));
            }

            trace.push((
                out.tick,
                [
                    out.final_weights[&FacialChannelId(1)],
                    out.final_weights[&FacialChannelId(2)],
                    out.final_weights[&FacialChannelId(3)],
                    out.final_weights[&FacialChannelId(4)],
                    out.final_weights[&FacialChannelId(5)],
                ],
            ));
        }

        (mixer.state_hash(), trace)
    };

    let (hash_a, trace_a) = run_scenario();
    let (hash_b, trace_b) = run_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(trace_a, trace_b);
}

#[test]
fn pie_participant_multi_cycle_snapshot_reset_restore_zero_residue() {
    let mut mixer = build_dialogue_expression_mixer();
    assert_eq!(mixer.participant_name(), "facial_blendshape_channel_mixer");

    let clean_hash = PieParticipant::state_hash(&mixer);

    // Establish pre-PIE authored state.
    mixer
        .submit_layer_weights(
            FacialLayerId(2),
            &[(FacialChannelId(2), 5_000), (FacialChannelId(5), 3_000)],
        )
        .expect("pre-pie emotion");
    let pre_out = mixer.step(100);
    let pre_pie_hash = PieParticipant::state_hash(&mixer);
    assert_ne!(pre_pie_hash, clean_hash);

    for _cycle in 0..3 {
        mixer.capture_pie_snapshot();

        // Mutate extensively during PIE play session.
        mixer
            .set_layer_weight(FacialLayerId(2), 2_500)
            .expect("scale emotion");
        mixer
            .submit_layer_weight(FacialLayerId(3), FacialChannelId(1), 9_000)
            .expect("pie viseme");
        mixer
            .submit_layer_weight(FacialLayerId(4), FacialChannelId(3), 10_000)
            .expect("pie blink");
        for _ in 0..5 {
            mixer.step(33);
        }
        assert_ne!(PieParticipant::state_hash(&mixer), pre_pie_hash);

        // Reset clears all runtime state back to clean topology hash.
        mixer.reset_pie_state();
        assert_eq!(PieParticipant::state_hash(&mixer), clean_hash);
        assert_eq!(mixer.tick(), 0);
        for &w in mixer.final_weights().values() {
            assert_eq!(w, 0);
        }

        // Restore brings back exact pre-PIE state with zero residue.
        mixer.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&mixer), pre_pie_hash);
        assert_eq!(mixer.tick(), pre_out.tick);
        assert_eq!(mixer.final_weights(), pre_out.final_weights);
    }
}

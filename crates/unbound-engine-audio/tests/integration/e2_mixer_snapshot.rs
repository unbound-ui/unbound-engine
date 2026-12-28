use unbound_engine_audio::{
    BusMixParams, DEFAULT_HPF_FREQ_HZ, DEFAULT_LPF_FREQ_HZ, MIN_BUS_GAIN_DB, MixerSnapshotBlender,
    NamedMixerSnapshot, SceneDuckingRule, SceneMixerPreset, SnapshotBlendMode, SnapshotBusOverride,
    TransitionCurve, db_to_linear, linear_to_db,
};
use unbound_engine_core::PieParticipant;

#[test]
fn mixer_snapshot_priority_stack_and_weight_normalization() {
    let mut blender = MixerSnapshotBlender::new();
    blender.register_bus(
        "bgm",
        BusMixParams::new()
            .with_gain_db(0.0)
            .with_lpf_cutoff_hz(20_000.0),
    );
    blender.register_bus("sfx", BusMixParams::new().with_gain_db(0.0));

    // Same priority tier (10): two snapshots with weights 0.6 and 0.6 (sum > 1.0 -> normalized 0.5 / 0.5).
    blender.register_snapshot(
        NamedMixerSnapshot::new("tier_a", 10).with_bus_override(
            "bgm",
            SnapshotBusOverride::new()
                .with_gain_db(-10.0)
                .with_lpf_cutoff_hz(2_000.0)
                .with_hpf_cutoff_hz(100.0)
                .with_aux_send("reverb", 0.2),
        ),
    );
    blender.register_snapshot(
        NamedMixerSnapshot::new("tier_b", 10).with_bus_override(
            "bgm",
            SnapshotBusOverride::new()
                .with_gain_db(-20.0)
                .with_lpf_cutoff_hz(6_000.0)
                .with_hpf_cutoff_hz(300.0)
                .with_aux_send("reverb", 0.8),
        ),
    );
    // Higher priority tier (50): PauseMenu-like override.
    blender.register_snapshot(
        NamedMixerSnapshot::new("pause", 50).with_bus_override(
            "bgm",
            SnapshotBusOverride::new()
                .with_gain_db(-30.0)
                .with_lpf_cutoff_hz(1_000.0),
        ),
    );

    assert!(blender.set_snapshot_weight("tier_a", 0.6, 0, TransitionCurve::Linear));
    assert!(blender.set_snapshot_weight("tier_b", 0.6, 0, TransitionCurve::Linear));

    let bgm = blender.resolved_bus("bgm").unwrap();
    assert!((bgm.gain_db - (-15.0)).abs() < 1e-4, "got {}", bgm.gain_db);
    assert!((bgm.lpf_cutoff_hz - 4_000.0).abs() < 1e-2);
    assert!((bgm.hpf_cutoff_hz - 200.0).abs() < 1e-2);
    assert!((bgm.aux_sends["reverb"] - 0.5).abs() < 1e-4);

    // Push higher-priority pause at half weight -> blends halfway from (-15dB, 4000Hz) to (-30dB, 1000Hz).
    assert!(blender.set_snapshot_weight("pause", 0.5, 0, TransitionCurve::Linear));
    let bgm_mid = blender.resolved_bus("bgm").unwrap();
    assert!((bgm_mid.gain_db - (-22.5)).abs() < 1e-4);
    assert!((bgm_mid.lpf_cutoff_hz - 2_500.0).abs() < 1e-2);

    // Push pause to full weight -> completely dominates gain/LPF while preserving lower-tier HPF/reverb.
    assert!(blender.set_snapshot_weight("pause", 1.0, 0, TransitionCurve::Linear));
    let bgm_full = blender.resolved_bus("bgm").unwrap();
    assert!((bgm_full.gain_db - (-30.0)).abs() < 1e-4);
    assert!((bgm_full.lpf_cutoff_hz - 1_000.0).abs() < 1e-2);
    assert!((bgm_full.hpf_cutoff_hz - 200.0).abs() < 1e-2);

    // Exclusive mode resets unspecified parameters back toward base bus state.
    blender.register_snapshot(
        NamedMixerSnapshot::new("exclusive_clean", 100)
            .with_blend_mode(SnapshotBlendMode::Exclusive)
            .with_bus_override("bgm", SnapshotBusOverride::new().with_gain_db(-2.0)),
    );
    assert!(blender.push_snapshot("exclusive_clean", 0, TransitionCurve::Linear));
    let bgm_ex = blender.resolved_bus("bgm").unwrap();
    assert!((bgm_ex.gain_db - (-2.0)).abs() < 1e-4);
    assert!((bgm_ex.lpf_cutoff_hz - 20_000.0).abs() < 1e-2);
    assert!((bgm_ex.hpf_cutoff_hz - DEFAULT_HPF_FREQ_HZ).abs() < 1e-2);
}

#[test]
fn mixer_snapshot_tick_transitions_and_interruption_continuity() {
    for curve in [
        TransitionCurve::Linear,
        TransitionCurve::SmoothStep,
        TransitionCurve::Exponential,
    ] {
        let mut blender = MixerSnapshotBlender::with_default_scene_presets();
        assert!(blender.push_snapshot("underwater", 20, curve));

        let mut prev_gain = blender.resolved_bus("bgm").unwrap().gain_db;
        let mut prev_lpf = blender.resolved_bus("bgm").unwrap().lpf_cutoff_hz;

        // Advance 8 ticks into the transition.
        for _ in 0..8 {
            blender.step_tick();
            let bus = blender.resolved_bus("bgm").unwrap();
            assert!(bus.gain_db <= prev_gain + 1e-5);
            assert!(bus.lpf_cutoff_hz <= prev_lpf + 1e-2);
            prev_gain = bus.gain_db;
            prev_lpf = bus.lpf_cutoff_hz;
        }

        // Interrupt mid-transition by cross-fading to PauseMenu.
        let before_interrupt_gain = prev_gain;
        let before_interrupt_lpf = prev_lpf;
        assert!(blender.transition_to_snapshot("pause_menu", 16, curve));

        // Zero-tick discontinuity check right at interruption point.
        let at_interrupt = blender.resolved_bus("bgm").unwrap();
        assert_eq!(at_interrupt.gain_db, before_interrupt_gain);
        assert_eq!(at_interrupt.lpf_cutoff_hz, before_interrupt_lpf);

        // Step through full cross-fade and verify bounded per-tick deltas (no pop/jump).
        let mut last_gain = at_interrupt.gain_db;
        for _ in 0..16 {
            blender.step_tick();
            let cur_gain = blender.resolved_bus("bgm").unwrap().gain_db;
            assert!(
                (cur_gain - last_gain).abs() < 3.0,
                "curve {curve:?} jumped from {last_gain} to {cur_gain}"
            );
            last_gain = cur_gain;
        }

        assert!(blender.active_layer("underwater").is_none());
        let pause_layer = blender.active_layer("pause_menu").unwrap();
        assert_eq!(pause_layer.current_weight, 1.0);
        assert!(blender.resolved_bus("sfx").unwrap().muted);
        assert_eq!(blender.resolved_bus("sfx").unwrap().linear_gain, 0.0);
    }
}

#[test]
fn mixer_snapshot_dynamic_scene_ducking_matrix() {
    let mut blender = MixerSnapshotBlender::with_default_scene_presets();
    assert!(blender.push_snapshot(
        SceneMixerPreset::Cutscene.name(),
        0,
        TransitionCurve::Linear
    ));

    // Before voice activity, bgm is at cutscene baseline (-3 dB, 16000 Hz) with zero ducking.
    let bgm_idle = blender.resolved_bus("bgm").unwrap().clone();
    assert!((bgm_idle.gain_db - (-3.0)).abs() < 1e-4);
    assert_eq!(bgm_idle.ducking_attenuation_db, 0.0);

    // Activate voice bus above Cutscene threshold (0.15); attack is 2 ticks.
    blender.set_bus_activity("voice", 0.9);
    blender.step_tick();
    assert!((blender.ducking_envelope("voice", "bgm") - 0.5).abs() < 1e-4);
    let bgm_half = blender.resolved_bus("bgm").unwrap();
    assert!((bgm_half.ducking_attenuation_db - (-6.0)).abs() < 1e-4);
    assert!((bgm_half.gain_db - (-9.0)).abs() < 1e-4);

    blender.step_tick();
    assert!((blender.ducking_envelope("voice", "bgm") - 1.0).abs() < 1e-4);
    let bgm_full = blender.resolved_bus("bgm").unwrap();
    assert!((bgm_full.ducking_attenuation_db - (-12.0)).abs() < 1e-4);
    assert!((bgm_full.gain_db - (-15.0)).abs() < 1e-4);
    assert!((bgm_full.lpf_cutoff_hz - 2_400.0).abs() < 1e-2);

    // Drop voice activity to 0; release is 20 ticks.
    blender.set_bus_activity("voice", 0.0);
    blender.step_ticks(20);
    assert_eq!(blender.ducking_envelope("voice", "bgm"), 0.0);
    let bgm_recovered = blender.resolved_bus("bgm").unwrap();
    assert_eq!(bgm_recovered.ducking_attenuation_db, 0.0);
    assert!((bgm_recovered.gain_db - (-3.0)).abs() < 1e-4);
    assert!((bgm_recovered.lpf_cutoff_hz - 16_000.0).abs() < 1e-2);
}

#[test]
fn mixer_snapshot_deterministic_hash_and_order_independence() {
    fn build_and_run(reverse_registration: bool) -> MixerSnapshotBlender {
        let mut blender = MixerSnapshotBlender::new();
        let buses = [
            ("bgm", BusMixParams::new().with_gain_db(-1.0)),
            ("sfx", BusMixParams::new().with_gain_db(0.0)),
            ("voice", BusMixParams::new().with_gain_db(1.0)),
            ("ui", BusMixParams::new().with_gain_db(0.0)),
        ];
        if reverse_registration {
            for (name, params) in buses.into_iter().rev() {
                blender.register_bus(name, params);
            }
            for preset in SceneMixerPreset::ALL.into_iter().rev() {
                blender.register_snapshot(preset.build());
            }
        } else {
            for (name, params) in buses {
                blender.register_bus(name, params);
            }
            for preset in SceneMixerPreset::ALL {
                blender.register_snapshot(preset.build());
            }
        }

        blender.set_base_ducking_rule(
            SceneDuckingRule::new("ui", "bgm", -3.0)
                .with_threshold(0.5)
                .with_attack_release_ticks(2, 6),
        );

        assert!(blender.push_snapshot("combat", 12, TransitionCurve::Exponential));
        blender.step_ticks(5);
        blender.set_bus_activity("voice", 0.8);
        assert!(blender.push_snapshot("underwater", 10, TransitionCurve::SmoothStep));
        blender.step_ticks(4);
        assert!(blender.pop_snapshot("combat", 8, TransitionCurve::Linear));
        blender.step_ticks(6);
        blender
    }

    let run_a = build_and_run(false);
    let run_b = build_and_run(false);
    let run_reordered = build_and_run(true);

    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash(), run_reordered.state_hash());
    assert_eq!(run_a.resolved_buses(), run_reordered.resolved_buses());
}

#[test]
fn mixer_snapshot_pie_participant_zero_residue_rollback() {
    let mut blender = MixerSnapshotBlender::with_default_scene_presets();
    assert_eq!(blender.participant_name(), "audio_mixer_snapshot");

    assert!(blender.push_snapshot("stealth", 10, TransitionCurve::SmoothStep));
    blender.step_ticks(4);
    blender.set_bus_activity("sfx", 0.6);
    blender.step_ticks(2);

    let pre_pie_hash = <MixerSnapshotBlender as PieParticipant>::state_hash(&blender);
    blender.capture_pie_snapshot();
    // Capturing PIE snapshot must not perturb state_hash.
    assert_eq!(blender.state_hash(), pre_pie_hash);

    // Mutate heavily during PIE play session.
    assert!(blender.push_snapshot("pause_menu", 6, TransitionCurve::Linear));
    assert!(blender.push_snapshot("underwater", 8, TransitionCurve::Exponential));
    blender.set_bus_activity("voice", 1.0);
    blender.step_ticks(15);
    assert_ne!(blender.state_hash(), pre_pie_hash);

    // Restore PIE snapshot -> bit-exact rollback with zero residue.
    blender.restore_pie_snapshot();
    assert_eq!(blender.state_hash(), pre_pie_hash);
    assert_eq!(blender.current_tick(), 6);
    assert!(blender.active_layer("pause_menu").is_none());
    assert!(blender.active_layer("underwater").is_none());
    assert!(blender.active_layer("stealth").is_some());

    // Reset PIE state clears runtime layers/envelopes while preserving bus definitions.
    blender.reset_pie_state();
    assert_eq!(blender.current_tick(), 0);
    assert!(blender.active_layers().is_empty());
    assert_eq!(
        blender.resolved_bus("bgm").unwrap().lpf_cutoff_hz,
        DEFAULT_LPF_FREQ_HZ
    );
}

#[test]
fn mixer_snapshot_db_helpers_and_nan_inf_defense() {
    assert_eq!(db_to_linear(MIN_BUS_GAIN_DB), 0.0);
    assert_eq!(db_to_linear(f32::NAN), 0.0);
    assert!((db_to_linear(0.0) - 1.0).abs() < 1e-6);
    assert_eq!(linear_to_db(0.0), MIN_BUS_GAIN_DB);
    assert_eq!(linear_to_db(-1.0), MIN_BUS_GAIN_DB);
    assert_eq!(linear_to_db(f32::NAN), MIN_BUS_GAIN_DB);
    assert_eq!(linear_to_db(f32::INFINITY), MIN_BUS_GAIN_DB);
    assert!((linear_to_db(1.0) - 0.0).abs() < 1e-6);

    let mut blender = MixerSnapshotBlender::with_default_scene_presets();
    blender.set_bus_activity("voice", f32::INFINITY);
    blender.set_bus_activity("sfx", f32::NEG_INFINITY);
    blender.set_bus_activity("bgm", f32::NAN);
    assert!(blender.set_snapshot_weight("combat", f32::INFINITY, 4, TransitionCurve::Exponential));
    assert!(blender.set_snapshot_weight(
        "stealth",
        f32::NEG_INFINITY,
        4,
        TransitionCurve::SmoothStep
    ));
    blender.step_ticks(10);

    for resolved in blender.resolved_buses().values() {
        assert!(resolved.gain_db.is_finite());
        assert!(resolved.linear_gain.is_finite());
        assert!(resolved.lpf_cutoff_hz.is_finite());
        assert!(resolved.hpf_cutoff_hz.is_finite());
        assert!(resolved.mute_weight.is_finite());
        assert!(resolved.ducking_attenuation_db.is_finite());
    }
    let _hash = blender.state_hash();
}

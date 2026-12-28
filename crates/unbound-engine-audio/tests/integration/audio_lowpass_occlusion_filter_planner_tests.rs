use unbound_engine_audio::{
    AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN, AudioLowpassOcclusionFilterPlanner,
    OCCLUSION_BPS_SCALE, OcclusionBarrierLayer, OcclusionEmitterId, OcclusionFilterConfig,
    OcclusionFilterError, OcclusionMaterialId, OcclusionMaterialProfile,
};
use unbound_engine_core::PieParticipant;

#[test]
fn audio_lowpass_occlusion_filter_planner_multi_emitter_smoothing_and_fast_recovery() {
    let config = OcclusionFilterConfig {
        open_cutoff_hz: 16_000,
        min_cutoff_hz: 400,
        max_dry_attenuation_mdb: 20_000,
        occlude_step_hz_per_tick: 800,
        recover_step_hz_per_tick: 2_400,
        dry_occlude_step_mdb_per_tick: 1_000,
        dry_recover_step_mdb_per_tick: 3_000,
    };
    let mut planner = AudioLowpassOcclusionFilterPlanner::new(config).expect("valid config");

    let drywall = OcclusionMaterialId(10);
    let brick = OcclusionMaterialId(20);
    planner.register_material(OcclusionMaterialProfile::new(drywall, 2_000, 2_500));
    planner.register_material(OcclusionMaterialProfile::new(brick, 5_000, 7_500));

    let e_a = OcclusionEmitterId(2);
    let e_b = OcclusionEmitterId(5);

    // Emitter A behind drywall (150mm, 100%) + brick (100mm, 80%):
    // drywall occ = 150 * 2000 * 10000 / 1_000_000 = 3_000 bps, dry = 3_750 mdb
    // brick occ   = 100 * 5000 * 8000 / 1_000_000 = 4_000 bps, dry = 6_000 mdb
    // transmittance = 10_000 * 7_000 / 10_000 * 6_000 / 10_000 = 4_200 bps
    // combined occ = 5_800 bps
    // cutoff = 16_000 - (15_600 * 5_800 / 10_000) = 16_000 - 9_048 = 6_952 Hz
    // dry = 9_750 mdb
    let target_a = planner
        .update_emitter_layers(
            e_a,
            &[
                OcclusionBarrierLayer::new(drywall, 150, OCCLUSION_BPS_SCALE),
                OcclusionBarrierLayer::new(brick, 100, 8_000),
            ],
        )
        .expect("emitter A layers");
    assert_eq!(target_a.effective_occlusion_bps, 5_800);
    assert_eq!(target_a.target_cutoff_hz, 6_952);
    assert_eq!(target_a.target_dry_attenuation_mdb, 9_750);

    // Emitter B directly occluded at 100%.
    let target_b = planner.set_emitter_occlusion_bps(e_b, OCCLUSION_BPS_SCALE);
    assert_eq!(target_b.target_cutoff_hz, 400);
    assert_eq!(target_b.target_dry_attenuation_mdb, 20_000);

    // Verify per-tick slew limit never exceeds occlude_step_hz_per_tick while closing.
    let mut prev_a_cutoff = config.open_cutoff_hz;
    let mut prev_b_cutoff = config.open_cutoff_hz;
    for _ in 0..25 {
        let outs = planner.step_tick();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].emitter_id, e_a);
        assert_eq!(outs[1].emitter_id, e_b);

        let delta_a = prev_a_cutoff.saturating_sub(outs[0].current_cutoff_hz);
        let delta_b = prev_b_cutoff.saturating_sub(outs[1].current_cutoff_hz);
        assert!(delta_a <= config.occlude_step_hz_per_tick);
        assert!(delta_b <= config.occlude_step_hz_per_tick);
        prev_a_cutoff = outs[0].current_cutoff_hz;
        prev_b_cutoff = outs[1].current_cutoff_hz;
    }

    let settled_a = planner.emitter_output(e_a).expect("emitter A present");
    let settled_b = planner.emitter_output(e_b).expect("emitter B present");
    assert!(settled_a.is_settled);
    assert!(settled_b.is_settled);
    assert_eq!(settled_a.current_cutoff_hz, 6_952);
    assert_eq!(settled_b.current_cutoff_hz, 400);

    // Clear occlusion on emitter B and verify fast recovery slope (2_400 Hz/tick) converges in 7 ticks.
    planner
        .update_emitter_layers(e_b, &[])
        .expect("clear emitter B");
    let mut recovery_ticks = 0_u32;
    loop {
        let outs = planner.step_tick();
        recovery_ticks += 1;
        if outs[1].is_settled {
            assert_eq!(outs[1].current_cutoff_hz, config.open_cutoff_hz);
            assert_eq!(outs[1].current_dry_attenuation_mdb, 0);
            break;
        }
        assert!(recovery_ticks < 20, "fast recovery must converge promptly");
    }
    assert_eq!(recovery_ticks, 7);

    assert!(planner.remove_emitter(e_a));
    assert!(!planner.remove_emitter(e_a));
    assert_eq!(planner.emitter_count(), 1);
}

#[test]
fn audio_lowpass_occlusion_filter_planner_determinism_and_pie_rollback() {
    assert_eq!(
        AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN,
        b"unbound.audio.audio_lowpass_occlusion_filter_planner.v1"
    );

    let cfg = OcclusionFilterConfig::default();
    let mut a = AudioLowpassOcclusionFilterPlanner::new(cfg).expect("valid config");
    let mut b = AudioLowpassOcclusionFilterPlanner::new(cfg).expect("valid config");

    let wood = OcclusionMaterialId(1);
    let stone = OcclusionMaterialId(2);
    a.register_material(OcclusionMaterialProfile::new(wood, 1_800, 2_000));
    a.register_material(OcclusionMaterialProfile::new(stone, 4_500, 6_500));
    b.register_material(OcclusionMaterialProfile::new(stone, 4_500, 6_500));
    b.register_material(OcclusionMaterialProfile::new(wood, 1_800, 2_000));

    let baseline_hash = a.state_hash();
    assert_eq!(baseline_hash, b.state_hash());

    // Capture pre-PIE snapshot.
    a.capture_pie_snapshot();

    let layers_1 = [OcclusionBarrierLayer::new(wood, 120, 7_500)];
    let layers_2 = [
        OcclusionBarrierLayer::new(wood, 80, 10_000),
        OcclusionBarrierLayer::new(stone, 150, 9_000),
    ];

    a.update_emitter_layers(OcclusionEmitterId(10), &layers_1)
        .expect("a10");
    a.update_emitter_layers(OcclusionEmitterId(3), &layers_2)
        .expect("a3");
    b.update_emitter_layers(OcclusionEmitterId(3), &layers_2)
        .expect("b3");
    b.update_emitter_layers(OcclusionEmitterId(10), &layers_1)
        .expect("b10");

    for _ in 0..8 {
        assert_eq!(a.step_tick(), b.step_tick());
        assert_eq!(a.state_hash(), b.state_hash());
    }
    assert_ne!(a.state_hash(), baseline_hash);

    // Direct PIE reset clears active emitters and tick back to baseline hash.
    a.reset_pie_state();
    assert_eq!(a.emitter_count(), 0);
    assert_eq!(a.current_tick(), 0);
    assert_eq!(a.state_hash(), baseline_hash);

    // Mutate materials and emitters during a second PIE session, then restore snapshot.
    a.register_material(OcclusionMaterialProfile::new(
        OcclusionMaterialId(77),
        8_000,
        10_000,
    ));
    a.set_emitter_occlusion_bps(OcclusionEmitterId(99), 6_000);
    let _ = a.step_ticks(6);
    assert_ne!(a.state_hash(), baseline_hash);

    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), baseline_hash);
    assert_eq!(a.material_count(), 2);
    assert_eq!(a.emitter_count(), 0);
    assert_eq!(a.current_tick(), 0);
    assert_eq!(
        a.participant_name(),
        "audio_lowpass_occlusion_filter_planner"
    );
}

#[test]
fn audio_lowpass_occlusion_filter_planner_rejects_invalid_inputs() {
    assert!(matches!(
        AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
            dry_occlude_step_mdb_per_tick: 0,
            ..OcclusionFilterConfig::default()
        }),
        Err(OcclusionFilterError::InvalidConfig(_))
    ));
    assert!(matches!(
        AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
            dry_recover_step_mdb_per_tick: 0,
            ..OcclusionFilterConfig::default()
        }),
        Err(OcclusionFilterError::InvalidConfig(_))
    ));

    let planner = AudioLowpassOcclusionFilterPlanner::default();
    assert_eq!(
        planner.evaluate_layers(&[OcclusionBarrierLayer::new(
            OcclusionMaterialId(404),
            100,
            5_000
        )]),
        Err(OcclusionFilterError::UnknownMaterial(OcclusionMaterialId(
            404
        )))
    );
}

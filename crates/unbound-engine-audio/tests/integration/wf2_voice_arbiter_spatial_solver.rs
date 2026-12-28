use std::f32::consts::TAU;

use unbound_engine_audio::{
    BiquadFilter, ConcurrencyGroupConfig, ConcurrencyGroupId, DEFAULT_BIQUAD_Q,
    DEFAULT_DSP_SAMPLE_RATE_HZ, DEFAULT_OCCLUDED_LPF_CUTOFF_HZ, DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ,
    DistanceAttenuationModel, DopplerSolverConfig, DspChain, MIN_LPF_CUTOFF_HZ,
    OcclusionDspMapping, OnePoleLowPass, SpatialAcousticsInput, SpatialAcousticsSolver,
    TriggerDeduplicator, TriggerKey, TriggerThrottleDecision, TriggerThrottlePolicy,
    VoiceAdmissionDecision, VoiceAdmissionRequest, VoiceArbiter, VoiceArbiterConfig, VoiceId,
    VoiceRejectReason, VoiceStealPolicy, ms_to_sample_frames, ms_to_ticks, solve_doppler_ratio,
};
use unbound_engine_core::Vec3;

#[test]
fn wf2_voice_arbiter_full_capacity_steal_policies_and_voice_id_tie_break() {
    let mut arbiter = VoiceArbiter::new(
        VoiceArbiterConfig::new(4)
            .with_global_steal_policy(VoiceStealPolicy::StealLowestPriority)
            .with_default_fade_out_ms(20),
    );

    let grp_sfx = ConcurrencyGroupId::new(1);
    let grp_ui = ConcurrencyGroupId::new(2);
    let grp_zero = ConcurrencyGroupId::new(3);

    arbiter.register_group(
        ConcurrencyGroupConfig::new(grp_sfx, 3)
            .with_steal_policy(VoiceStealPolicy::StealLowestPriority)
            .with_default_priority(5)
            .with_fade_out_ms(12),
    );
    arbiter.register_group(
        ConcurrencyGroupConfig::new(grp_ui, 2)
            .with_steal_policy(VoiceStealPolicy::RejectNew)
            .with_default_priority(50)
            .with_fade_out_ms(10),
    );
    arbiter.register_group(ConcurrencyGroupConfig::new(grp_zero, 0));

    // Zero capacity group always rejects.
    assert_eq!(
        arbiter.admit(VoiceAdmissionRequest::new(VoiceId::new(1), grp_zero), 1),
        VoiceAdmissionDecision::Rejected {
            reason: VoiceRejectReason::ZeroCapacity
        }
    );

    // Fill sfx group to its quota of 3 with identical priority & audibility,
    // differing remaining life and VoiceId.
    assert!(
        arbiter
            .admit(
                VoiceAdmissionRequest::new(VoiceId::new(102), grp_sfx)
                    .with_priority(10)
                    .with_audibility(0.5)
                    .with_duration_ticks(20),
                1,
            )
            .is_admitted()
    );
    assert!(
        arbiter
            .admit(
                VoiceAdmissionRequest::new(VoiceId::new(101), grp_sfx)
                    .with_priority(10)
                    .with_audibility(0.5)
                    .with_duration_ticks(20),
                1,
            )
            .is_admitted()
    );
    assert!(
        arbiter
            .admit(
                VoiceAdmissionRequest::new(VoiceId::new(103), grp_sfx)
                    .with_priority(10)
                    .with_audibility(0.5)
                    .with_duration_ticks(40),
                1,
            )
            .is_admitted()
    );

    // Duplicate VoiceId is rejected without stealing.
    assert_eq!(
        arbiter.admit(VoiceAdmissionRequest::new(VoiceId::new(101), grp_sfx), 2),
        VoiceAdmissionDecision::Rejected {
            reason: VoiceRejectReason::DuplicateVoiceId
        }
    );

    // Lower priority incoming voice cannot steal in StealLowestPriority group.
    assert_eq!(
        arbiter.admit(
            VoiceAdmissionRequest::new(VoiceId::new(104), grp_sfx)
                .with_priority(9)
                .with_audibility(1.0),
            2,
        ),
        VoiceAdmissionDecision::Rejected {
            reason: VoiceRejectReason::GroupCapacityFull
        }
    );

    // Same priority + same audibility steals shorter remaining life, then lowest VoiceId (101).
    let stolen_tie = arbiter.admit(
        VoiceAdmissionRequest::new(VoiceId::new(105), grp_sfx)
            .with_priority(10)
            .with_audibility(0.5)
            .with_duration_ticks(50),
        2,
    );
    assert_eq!(
        stolen_tie,
        VoiceAdmissionDecision::Admitted {
            voice_id: VoiceId::new(105),
            stolen_voice: Some(VoiceId::new(101)),
            fade_out_ms: 12,
            resolved_priority: 10,
        }
    );
    assert_eq!(arbiter.active_voices_in_group(grp_sfx), 3);

    // Admit 1 UI voice -> reaches global limit of 4.
    assert!(
        arbiter
            .admit(
                VoiceAdmissionRequest::new(VoiceId::new(200), grp_ui).with_duration_ticks(100),
                2,
            )
            .is_admitted()
    );
    assert_eq!(arbiter.active_voice_count(), 4);

    // Second UI voice has space in UI group (1 < 2), but global is full (4/4).
    // Global StealLowestPriority steals from SFX (priority 10 < 50), picking VoiceId(102)
    // which has shorter remaining ticks than 103 and 105.
    let global_steal = arbiter.admit(
        VoiceAdmissionRequest::new(VoiceId::new(201), grp_ui).with_duration_ticks(100),
        3,
    );
    assert_eq!(
        global_steal,
        VoiceAdmissionDecision::Admitted {
            voice_id: VoiceId::new(201),
            stolen_voice: Some(VoiceId::new(102)),
            fade_out_ms: 10,
            resolved_priority: 50,
        }
    );
    assert_eq!(arbiter.active_voice_count(), 4);
    assert_eq!(arbiter.active_voices_in_group(grp_ui), 2);
    assert_eq!(arbiter.active_voices_in_group(grp_sfx), 2);

    // Third UI voice is rejected by UI group's RejectNew policy.
    assert_eq!(
        arbiter.admit(
            VoiceAdmissionRequest::new(VoiceId::new(202), grp_ui).with_priority(999),
            3,
        ),
        VoiceAdmissionDecision::Rejected {
            reason: VoiceRejectReason::GroupCapacityFull
        }
    );

    // Runtime audibility update & expiration reaping.
    assert!(arbiter.update_voice_audibility(VoiceId::new(103), f32::NAN));
    assert_eq!(
        arbiter.active_voice(VoiceId::new(103)).unwrap().audibility,
        0.0
    );
    let reaped = arbiter.reap_expired(60);
    assert_eq!(reaped, vec![VoiceId::new(103), VoiceId::new(105)]);
    assert_eq!(arbiter.active_voice_count(), 2);
    assert_eq!(arbiter.telemetry().reaped_count, 2);
}

#[test]
fn wf2_trigger_deduplicator_barrage_coalescing_cooldown_and_burst_limits() {
    let sample_rate = 48_000_u32;
    let min_interval = ms_to_sample_frames(25, sample_rate);
    let burst_window = ms_to_sample_frames(200, sample_rate);
    assert_eq!(min_interval, 1_200);
    assert_eq!(burst_window, 9_600);
    assert_eq!(ms_to_ticks(50, 60), 3);

    let default_policy = TriggerThrottlePolicy::new(min_interval, burst_window, 3)
        .with_coalesce_same_clock(true)
        .with_max_coalesce_gain_boost(1.25);
    let mut dedup = TriggerDeduplicator::new(default_policy);

    let bullet_key = TriggerKey::scoped("sfx/plasma_hit", 7);
    let slot_key = TriggerKey::event_slot(42);
    dedup.set_key_policy(
        slot_key.clone(),
        TriggerThrottlePolicy::new(10, 50, 2).with_coalesce_same_clock(false),
    );

    // 10 simultaneous collisions at sample frame 10_000: first allowed, next 9 coalesced.
    let first = dedup.evaluate(bullet_key.clone(), 10_000, 0.7);
    assert!(first.is_allowed());
    let mut last_gain = 0.7_f32;
    for expected_merge in 2..=10_u32 {
        match dedup.evaluate(bullet_key.clone(), 10_000, 0.7) {
            TriggerThrottleDecision::Coalesced {
                merged_count,
                recommended_gain_scale,
            } => {
                assert_eq!(merged_count, expected_merge);
                assert!(recommended_gain_scale.is_finite());
                assert!(recommended_gain_scale >= last_gain - 1e-6);
                assert!(recommended_gain_scale <= 1.25);
                last_gain = recommended_gain_scale;
            }
            other => panic!("expected Coalesced, got {other:?}"),
        }
    }

    // Within cooldown interval (10_000 + 800 < 11_200) -> throttled.
    assert_eq!(
        dedup.evaluate(bullet_key.clone(), 10_800, 0.8),
        TriggerThrottleDecision::ThrottledCooldown {
            remaining_units: 400
        }
    );

    // Clock regression guard -> throttled rather than panic/wrap.
    assert!(matches!(
        dedup.evaluate(bullet_key.clone(), 9_000, 0.8),
        TriggerThrottleDecision::ThrottledCooldown { .. }
    ));

    // Two more triggers past cooldown hit burst cap (3 triggers in 9_600 frames).
    assert!(dedup.evaluate(bullet_key.clone(), 11_200, 0.8).is_allowed());
    assert!(dedup.evaluate(bullet_key.clone(), 12_400, 0.8).is_allowed());
    assert_eq!(
        dedup.evaluate(bullet_key.clone(), 13_600, 0.8),
        TriggerThrottleDecision::ThrottledBurstLimit {
            window_count: 3,
            max_burst_count: 3
        }
    );

    // Once first trigger ages out of the 9_600-frame window (19_600 - 10_000 >= 9_600),
    // new trigger is admitted.
    assert!(dedup.evaluate(bullet_key.clone(), 19_600, 0.8).is_allowed());

    // EventSlot key with coalescing disabled enforces cooldown even at identical clock.
    assert!(dedup.evaluate(slot_key.clone(), 100, 0.5).is_allowed());
    assert_eq!(
        dedup.evaluate(slot_key.clone(), 100, 0.5),
        TriggerThrottleDecision::ThrottledCooldown {
            remaining_units: 10
        }
    );

    // Prune stale keys cleanly.
    let pruned = dedup.prune_stale(50_000, 10_000);
    assert_eq!(pruned, 2);
    assert_eq!(dedup.tracked_key_count(), 0);
}

#[test]
fn wf2_spatial_acoustics_curves_doppler_occlusion_and_dsp_integration() {
    let models = [
        DistanceAttenuationModel::linear(2.0, 30.0),
        DistanceAttenuationModel::inverse_clamped(2.0, 30.0, 1.25),
        DistanceAttenuationModel::exponential_clamped(2.0, 30.0, 1.5),
    ];

    for model in models {
        assert_eq!(model.evaluate(0.0), 1.0);
        assert_eq!(model.evaluate(-10.0), 1.0);
        assert_eq!(model.evaluate(2.0), 1.0);
        assert_eq!(model.evaluate(30.0), 0.0);
        assert_eq!(model.evaluate(100.0), 0.0);
        assert_eq!(model.evaluate(f32::NAN), 0.0);
        assert_eq!(model.evaluate(f32::INFINITY), 0.0);
        assert_eq!(model.evaluate(f32::NEG_INFINITY), 0.0);

        let mut prev = 1.0_f32;
        for step in 0..=300 {
            let d = step as f32 * 0.1;
            let g = model.evaluate(d);
            assert!(g.is_finite() && (0.0..=1.0).contains(&g));
            assert!(
                g <= prev + 1e-6,
                "attenuation model {model:?} must be monotonically non-increasing at d={d}"
            );
            prev = g;
        }
    }

    // Doppler physical direction & supersonic boundary clamping.
    let doppler_cfg = DopplerSolverConfig::default();
    let approaching = solve_doppler_ratio(
        Vec3::new(50.0, 0.0, 0.0),
        Vec3::new(-50.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        doppler_cfg,
    );
    assert!(approaching.pitch_ratio > 1.0);
    assert!(approaching.relative_radial_speed_mps > 0.0);
    assert!(!approaching.clamped);

    let receding = solve_doppler_ratio(
        Vec3::new(50.0, 0.0, 0.0),
        Vec3::new(50.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        doppler_cfg,
    );
    assert!(receding.pitch_ratio < 1.0);
    assert!(receding.relative_radial_speed_mps < 0.0);
    assert!(!receding.clamped);

    let perpendicular = solve_doppler_ratio(
        Vec3::new(50.0, 0.0, 0.0),
        Vec3::new(0.0, 120.0, 0.0),
        Vec3::ZERO,
        Vec3::ZERO,
        doppler_cfg,
    );
    assert!((perpendicular.pitch_ratio - 1.0).abs() < 1e-6);

    // Both moving at supersonic speeds towards each other -> safely clamped without NaN/Inf.
    let double_supersonic = solve_doppler_ratio(
        Vec3::new(20.0, 0.0, 0.0),
        Vec3::new(-1_000.0, 0.0, 0.0),
        Vec3::ZERO,
        Vec3::new(1_000.0, 0.0, 0.0),
        doppler_cfg,
    );
    assert!(double_supersonic.clamped);
    assert_eq!(double_supersonic.pitch_ratio, doppler_cfg.max_pitch_ratio);
    assert!(double_supersonic.pitch_ratio.is_finite());

    // Zero distance & extreme coordinates.
    let zero_distance = solve_doppler_ratio(
        Vec3::new(10.0, -5.0, 2.0),
        Vec3::new(900.0, 0.0, 0.0),
        Vec3::new(10.0, -5.0, 2.0),
        Vec3::new(-900.0, 0.0, 0.0),
        doppler_cfg,
    );
    assert_eq!(zero_distance.pitch_ratio, 1.0);

    // Occlusion -> gain & LPF cutoff monotonicity + direct Biquad/OnePole DSP bridge.
    let mapping = OcclusionDspMapping::default();
    let clear = mapping.evaluate(0.0);
    let muffled = mapping.evaluate(1.0);
    assert!((clear.gain_scale - 1.0).abs() < 1e-6);
    assert!((clear.lpf_cutoff_hz - DEFAULT_UNOCCLUDED_LPF_CUTOFF_HZ).abs() < 1e-2);
    assert!((muffled.gain_scale - mapping.min_gain).abs() < 1e-6);
    assert!((muffled.lpf_cutoff_hz - DEFAULT_OCCLUDED_LPF_CUTOFF_HZ).abs() < 1e-2);

    let mut prev_gain = clear.gain_scale;
    let mut prev_cutoff = clear.lpf_cutoff_hz;
    for step in 0..=100 {
        let target = mapping.evaluate(step as f32 / 100.0);
        assert!(target.gain_scale <= prev_gain + 1e-6);
        assert!(target.lpf_cutoff_hz <= prev_cutoff + 1e-3);
        assert!(target.lpf_cutoff_hz >= MIN_LPF_CUTOFF_HZ);
        prev_gain = target.gain_scale;
        prev_cutoff = target.lpf_cutoff_hz;
    }

    // Apply solved occlusion target directly to BiquadFilter and OnePoleLowPass and verify
    // high-frequency attenuation in a DSP chain.
    let solver = SpatialAcousticsSolver::new(
        DistanceAttenuationModel::inverse_clamped(2.0, 50.0, 1.0),
        doppler_cfg,
        mapping,
    );
    let sol = solver.solve(SpatialAcousticsInput {
        source_position: Vec3::new(8.0, 0.0, 0.0),
        source_velocity: Vec3::new(-30.0, 0.0, 0.0),
        listener_position: Vec3::ZERO,
        listener_velocity: Vec3::ZERO,
        occlusion_factor: 0.9,
    });
    assert!(!sol.culled);
    assert!(sol.lpf_cutoff_hz < 1_500.0);

    let sr = DEFAULT_DSP_SAMPLE_RATE_HZ;
    let mut biquad = BiquadFilter::low_pass(18_000.0, sr, DEFAULT_BIQUAD_Q);
    sol.apply_to_biquad(&mut biquad);
    assert!((biquad.cutoff_hz() - sol.lpf_cutoff_hz).abs() < 1e-2);

    let mut one_pole = OnePoleLowPass::new(18_000.0, sr);
    sol.apply_to_one_pole(&mut one_pole);
    assert!((one_pole.cutoff_hz() - sol.lpf_cutoff_hz).abs() < 1e-2);

    let mut chain = DspChain::<4>::new();
    let _ = chain.push_biquad(sol.to_biquad_low_pass(sr));
    let _ = chain.push_gain(sol.combined_gain);

    let mut low_peak = 0.0_f32;
    let mut high_peak = 0.0_f32;
    let mut low_chain = chain;
    let mut high_chain = chain;
    for i in 0..1_024 {
        let t = i as f32 / sr;
        let low_y = low_chain.process_sample((TAU * 150.0 * t).sin());
        let high_y = high_chain.process_sample((TAU * 8_000.0 * t).sin());
        if i >= 256 {
            low_peak = low_peak.max(low_y.abs());
            high_peak = high_peak.max(high_y.abs());
        }
    }
    assert!(low_peak > high_peak * 4.0);
}

#[test]
fn wf2_end_to_end_pipeline_is_bit_exact_across_repeated_runs() {
    struct PipelineRun {
        arbiter_hash: [u8; 32],
        dedup_hash: [u8; 32],
        solver_hash: [u8; 32],
        solution_hashes: Vec<[u8; 32]>,
        dsp_bits: Vec<u32>,
    }

    fn execute_deterministic_scenario() -> PipelineRun {
        let mut dedup = TriggerDeduplicator::new(
            TriggerThrottlePolicy::new(2, 30, 6)
                .with_coalesce_same_clock(true)
                .with_max_coalesce_gain_boost(1.1),
        );
        let mut arbiter = VoiceArbiter::new(
            VoiceArbiterConfig::new(8)
                .with_global_steal_policy(VoiceStealPolicy::StealQuietest)
                .with_default_fade_out_ms(15),
        );
        let grp_barrage = ConcurrencyGroupId::new(10);
        let grp_boss = ConcurrencyGroupId::new(20);
        arbiter.register_group(
            ConcurrencyGroupConfig::new(grp_barrage, 5)
                .with_steal_policy(VoiceStealPolicy::StealOldest)
                .with_default_priority(10),
        );
        arbiter.register_group(
            ConcurrencyGroupConfig::new(grp_boss, 3)
                .with_steal_policy(VoiceStealPolicy::StealLowestPriority)
                .with_default_priority(50),
        );

        let solver = SpatialAcousticsSolver::new(
            DistanceAttenuationModel::exponential_clamped(2.0, 45.0, 1.35),
            DopplerSolverConfig::default(),
            OcclusionDspMapping::default(),
        );

        let mut solution_hashes = Vec::new();
        let mut dsp_bits = Vec::new();
        let mut next_voice_id = 1_u64;

        for idx in 0..96_u64 {
            let tick = idx / 3;
            let is_boss = idx % 11 == 0;
            let key = if is_boss {
                TriggerKey::asset("boss_roar")
            } else {
                TriggerKey::scoped("barrage_impact", idx % 4)
            };

            let x = ((idx % 17) as f32) * 2.5 + 0.5;
            let vx = if idx % 5 == 0 {
                -420.0 // supersonic approach edge case
            } else {
                (idx % 9) as f32 * 12.0 - 48.0
            };
            let occlusion = match idx % 13 {
                0 => f32::NAN,
                1 => 1.5,
                _ => (idx % 10) as f32 / 10.0,
            };

            let sol = solver.solve(SpatialAcousticsInput {
                source_position: Vec3::new(x, 0.0, 0.0),
                source_velocity: Vec3::new(vx, 0.0, 0.0),
                listener_position: Vec3::ZERO,
                listener_velocity: Vec3::new(4.0, 0.0, 0.0),
                occlusion_factor: occlusion,
            });
            solution_hashes.push(sol.state_hash_blake3());

            if sol.culled {
                continue;
            }

            let throttle = dedup.evaluate(key, tick, sol.combined_gain);
            if let TriggerThrottleDecision::Allow { gain_scale, .. } = throttle {
                let vid = VoiceId::new(next_voice_id);
                next_voice_id += 1;
                let group = if is_boss { grp_boss } else { grp_barrage };
                let decision = arbiter.admit(
                    VoiceAdmissionRequest::new(vid, group)
                        .with_audibility(gain_scale)
                        .with_duration_ticks(12),
                    tick,
                );
                if decision.is_admitted() {
                    let mut filter = sol.to_biquad_low_pass(DEFAULT_DSP_SAMPLE_RATE_HZ);
                    for s in 0..8 {
                        let sample = ((s as f32) * 0.25).sin() * gain_scale;
                        let out = filter.process_sample(sample);
                        assert!(out.is_finite());
                        dsp_bits.push(out.to_bits());
                    }
                }
            }
        }

        PipelineRun {
            arbiter_hash: arbiter.state_hash_blake3(),
            dedup_hash: dedup.state_hash_blake3(),
            solver_hash: solver.state_hash_blake3(),
            solution_hashes,
            dsp_bits,
        }
    }

    let run_a = execute_deterministic_scenario();
    let run_b = execute_deterministic_scenario();

    assert_eq!(run_a.arbiter_hash, run_b.arbiter_hash);
    assert_eq!(run_a.dedup_hash, run_b.dedup_hash);
    assert_eq!(run_a.solver_hash, run_b.solver_hash);
    assert_eq!(run_a.solution_hashes, run_b.solution_hashes);
    assert_eq!(run_a.dsp_bits, run_b.dsp_bits);
    assert!(!run_a.dsp_bits.is_empty());
}

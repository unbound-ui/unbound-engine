//! Integration tests for deterministic Doppler pitch-shift and distance-attenuation
//! emitter modulation (`unbound_engine_audio::doppler_emitter`).

use unbound_engine_audio::doppler_emitter::{
    DopplerAttenuationCurve, DopplerConfig, DopplerEmitterError, DopplerEmitterId,
    DopplerEmitterRegistry, EmitterMotion, ListenerMotion, evaluate_attenuation_curve,
    evaluate_doppler_modulation,
};
use unbound_engine_core::{PieParticipant, Vec3};

#[test]
fn approaching_and_receding_pitch_shift_directions_and_kinematics() {
    let config = DopplerConfig {
        smoothing_secs: 0.0,
        ..DopplerConfig::default()
    };
    let mut reg = DopplerEmitterRegistry::try_new(config).expect("valid default config");
    reg.set_listener(ListenerMotion::new(Vec3::ZERO, Vec3::ZERO));

    let id_approach = DopplerEmitterId::new(1);
    let id_recede = DopplerEmitterId::new(2);
    let id_tangential = DopplerEmitterId::new(3);
    let id_comoving = DopplerEmitterId::new(4);

    // 1. Emitter approaching along -X from +20m
    reg.register_emitter(
        id_approach,
        EmitterMotion::new(Vec3::new(20.0, 0.0, 0.0), Vec3::new(-68.6, 0.0, 0.0)),
    );
    // 2. Emitter receding along +X from +20m
    reg.register_emitter(
        id_recede,
        EmitterMotion::new(Vec3::new(20.0, 0.0, 0.0), Vec3::new(68.6, 0.0, 0.0)),
    );
    // 3. Emitter moving purely tangentially along +Y => zero radial velocity => pitch == 1.0
    reg.register_emitter(
        id_tangential,
        EmitterMotion::new(Vec3::new(20.0, 0.0, 0.0), Vec3::new(0.0, 100.0, 0.0)),
    );

    reg.try_step(1.0 / 60.0).expect("valid dt");

    let m_up = reg.modulation(id_approach).expect("approaching emitter");
    let m_down = reg.modulation(id_recede).expect("receding emitter");
    let m_tan = reg.modulation(id_tangential).expect("tangential emitter");

    // c / (c - 0.2c) = 1.25; c / (c + 0.2c) = 1 / 1.2 = 0.833333...
    assert!(
        (m_up.pitch_ratio - 1.25).abs() < 1e-4,
        "got {}",
        m_up.pitch_ratio
    );
    assert!(m_up.radial_velocity_mps < 0.0);

    assert!(
        (m_down.pitch_ratio - (1.0 / 1.2)).abs() < 1e-4,
        "got {}",
        m_down.pitch_ratio
    );
    assert!(m_down.radial_velocity_mps > 0.0);

    assert!((m_tan.pitch_ratio - 1.0).abs() < 1e-6);
    assert!(m_tan.radial_velocity_mps.abs() < 1e-6);

    // 4. Listener and emitter moving at identical velocity => pitch == 1.0
    reg.set_listener(ListenerMotion::new(Vec3::ZERO, Vec3::new(50.0, 0.0, 0.0)));
    reg.register_emitter(
        id_comoving,
        EmitterMotion::new(Vec3::new(15.0, 0.0, 0.0), Vec3::new(50.0, 0.0, 0.0)),
    );
    reg.try_step(1.0 / 60.0).expect("valid dt");
    let m_co = reg.modulation(id_comoving).expect("comoving emitter");
    assert!((m_co.pitch_ratio - 1.0).abs() < 1e-6);
    assert!(m_co.radial_velocity_mps.abs() < 1e-6);

    // 5. Listener approaching stationary emitter => pitch > 1.0
    let listener_toward = ListenerMotion::new(Vec3::ZERO, Vec3::new(34.3, 0.0, 0.0));
    let stationary_emitter = EmitterMotion::new(Vec3::new(10.0, 0.0, 0.0), Vec3::ZERO);
    let m_listener_up = evaluate_doppler_modulation(&config, &listener_toward, &stationary_emitter);
    assert!((m_listener_up.pitch_ratio - 1.1).abs() < 1e-5);
}

#[test]
fn attenuation_curves_boundary_values_and_monotonicity() {
    let d_ref = 2.0;
    let d_max = 22.0;
    let rolloff = 1.0;

    for curve in [
        DopplerAttenuationCurve::Linear,
        DopplerAttenuationCurve::InverseClamped,
        DopplerAttenuationCurve::SmoothStep,
    ] {
        // Distance 0 and <= reference_distance always yield 1.0
        assert_eq!(
            evaluate_attenuation_curve(curve, 0.0, d_ref, d_max, rolloff),
            1.0
        );
        assert_eq!(
            evaluate_attenuation_curve(curve, d_ref, d_ref, d_max, rolloff),
            1.0
        );

        // Monotonically non-increasing across [0, d_max * 2]
        let mut prev = 1.0_f32;
        for step in 0..=40 {
            let d = step as f32 * 1.0;
            let g = evaluate_attenuation_curve(curve, d, d_ref, d_max, rolloff);
            assert!(g.is_finite() && (0.0..=1.0).contains(&g));
            assert!(
                g <= prev + 1e-6,
                "curve {curve:?} increased at d={d}: {g} > {prev}"
            );
            prev = g;
        }
    }

    // Beyond max_distance: Linear & SmoothStep reach 0.0; InverseClamped holds stable floor.
    assert_eq!(
        evaluate_attenuation_curve(
            DopplerAttenuationCurve::Linear,
            500.0,
            d_ref,
            d_max,
            rolloff
        ),
        0.0
    );
    assert_eq!(
        evaluate_attenuation_curve(
            DopplerAttenuationCurve::SmoothStep,
            500.0,
            d_ref,
            d_max,
            rolloff
        ),
        0.0
    );
    let inv_at_max = evaluate_attenuation_curve(
        DopplerAttenuationCurve::InverseClamped,
        d_max,
        d_ref,
        d_max,
        rolloff,
    );
    let inv_beyond = evaluate_attenuation_curve(
        DopplerAttenuationCurve::InverseClamped,
        500.0,
        d_ref,
        d_max,
        rolloff,
    );
    assert!((inv_at_max - (d_ref / d_max)).abs() < 1e-5);
    assert_eq!(inv_at_max, inv_beyond);

    // SmoothStep midpoint at t = 0.5 is 1 - (3*0.25 - 2*0.125) = 0.5
    let mid_d = 0.5 * (d_ref + d_max);
    let smooth_mid = evaluate_attenuation_curve(
        DopplerAttenuationCurve::SmoothStep,
        mid_d,
        d_ref,
        d_max,
        1.0,
    );
    assert!((smooth_mid - 0.5).abs() < 1e-6);
}

#[test]
fn supersonic_singularity_and_hostile_inputs_produce_zero_nan_or_panic() {
    // 1. Supersonic emitter approaching listener (v_s = -400 m/s, c = 343 m/s => den < 0)
    let config = DopplerConfig {
        speed_of_sound_mps: 343.0,
        min_pitch: 0.5,
        max_pitch: 2.0,
        smoothing_secs: 0.0,
        ..DopplerConfig::default()
    };
    let listener = ListenerMotion::new(Vec3::ZERO, Vec3::ZERO);

    let mach_emitter = EmitterMotion::new(Vec3::new(30.0, 0.0, 0.0), Vec3::new(-400.0, 0.0, 0.0));
    let m_mach = evaluate_doppler_modulation(&config, &listener, &mach_emitter);
    assert!(m_mach.clamped_singularity);
    assert!(m_mach.pitch_ratio.is_finite());
    assert_eq!(m_mach.pitch_ratio, config.max_pitch);

    // 2. Exact Mach 1.0 singularity (den == 0.0)
    let mach_one = EmitterMotion::new(Vec3::new(30.0, 0.0, 0.0), Vec3::new(-343.0, 0.0, 0.0));
    let m_one = evaluate_doppler_modulation(&config, &listener, &mach_one);
    assert!(m_one.clamped_singularity);
    assert_eq!(m_one.pitch_ratio, config.max_pitch);

    // 3. Listener receding supersonically (num <= 0.0)
    let supersonic_listener = ListenerMotion::new(Vec3::ZERO, Vec3::new(-500.0, 0.0, 0.0));
    let static_emitter = EmitterMotion::new(Vec3::new(30.0, 0.0, 0.0), Vec3::ZERO);
    let m_recede_mach = evaluate_doppler_modulation(&config, &supersonic_listener, &static_emitter);
    assert!(m_recede_mach.clamped_singularity);
    assert_eq!(m_recede_mach.pitch_ratio, config.min_pitch);

    // 4. Zero speed of sound, coincident positions, NaN/Inf positions & velocities, negative dt
    let zero_speed_cfg = DopplerConfig {
        speed_of_sound_mps: 0.0,
        ..DopplerConfig::default()
    };
    assert_eq!(
        DopplerEmitterRegistry::try_new(zero_speed_cfg).unwrap_err(),
        DopplerEmitterError::InvalidSpeedOfSound
    );

    let mut reg = DopplerEmitterRegistry::new(zero_speed_cfg);
    assert!(reg.config().speed_of_sound_mps >= 1.0);

    reg.set_listener(ListenerMotion::new(
        Vec3::new(f32::NAN, f32::INFINITY, 0.0),
        Vec3::new(f32::NEG_INFINITY, f32::NAN, 0.0),
    ));
    let id = DopplerEmitterId::new(7);
    reg.register_emitter(
        id,
        EmitterMotion::new(
            Vec3::new(f32::NAN, 0.0, f32::INFINITY),
            Vec3::new(f32::INFINITY, f32::NAN, -9999.0),
        )
        .with_distance_range(f32::NAN, f32::NEG_INFINITY)
        .with_rolloff(f32::NAN)
        .with_doppler_scale(f32::INFINITY),
    );

    assert_eq!(
        reg.try_step(-0.1),
        Err(DopplerEmitterError::InvalidDeltaTime)
    );
    assert_eq!(
        reg.try_step(f32::NAN),
        Err(DopplerEmitterError::InvalidDeltaTime)
    );
    assert_eq!(
        reg.try_step(f32::INFINITY),
        Err(DopplerEmitterError::InvalidDeltaTime)
    );

    reg.step(-0.1);
    reg.step(f32::NAN);
    reg.step(1.0 / 60.0);

    let m = reg.modulation(id).expect("sanitized emitter");
    assert!(m.pitch_ratio.is_finite());
    assert!(m.target_pitch_ratio.is_finite());
    assert!(m.gain.is_finite());
    assert!(m.target_gain.is_finite());
    assert!(m.distance.is_finite());
    assert!(m.radial_velocity_mps.is_finite());
}

#[test]
fn exponential_smoothing_converges_monotonically_to_target() {
    let config = DopplerConfig {
        smoothing_secs: 0.1,
        ..DopplerConfig::default()
    };
    let mut reg = DopplerEmitterRegistry::new(config);
    let id = DopplerEmitterId::new(10);

    // Start stationary at 10m => initial pitch = 1.0
    reg.register_emitter(
        id,
        EmitterMotion::new(Vec3::new(10.0, 0.0, 0.0), Vec3::ZERO),
    );
    assert!((reg.modulation(id).unwrap().pitch_ratio - 1.0).abs() < 1e-6);

    // Suddenly accelerate toward listener
    reg.update_emitter_motion(
        id,
        EmitterMotion::new(Vec3::new(10.0, 0.0, 0.0), Vec3::new(-100.0, 0.0, 0.0)),
    );

    let mut prev_pitch = 1.0_f32;
    for _ in 0..60 {
        reg.step(1.0 / 60.0);
        let m = reg.modulation(id).unwrap();
        assert!(m.pitch_ratio >= prev_pitch - 1e-6);
        assert!(m.pitch_ratio <= m.target_pitch_ratio + 1e-5);
        prev_pitch = m.pitch_ratio;
    }

    let final_m = reg.modulation(id).unwrap();
    assert!((final_m.pitch_ratio - final_m.target_pitch_ratio).abs() < 1e-3);
}

#[test]
fn deterministic_replay_and_insertion_order_independence() {
    type SimulationResult = (Vec<[u8; 32]>, Vec<(DopplerEmitterId, f32, f32)>);

    fn run_simulation(reverse_insert: bool) -> SimulationResult {
        let mut reg = DopplerEmitterRegistry::new(DopplerConfig {
            smoothing_secs: 0.04,
            attenuation_curve: DopplerAttenuationCurve::SmoothStep,
            ..DopplerConfig::default()
        });

        let mut specs = vec![
            (
                DopplerEmitterId::new(1),
                EmitterMotion::new(Vec3::new(30.0, 0.0, 0.0), Vec3::new(-25.0, 0.0, 0.0)),
            ),
            (
                DopplerEmitterId::new(2),
                EmitterMotion::new(Vec3::new(-15.0, 5.0, 0.0), Vec3::new(12.0, -3.0, 0.0))
                    .with_attenuation_curve(DopplerAttenuationCurve::Linear),
            ),
            (
                DopplerEmitterId::new(3),
                EmitterMotion::new(Vec3::new(0.0, 0.0, 40.0), Vec3::new(0.0, 0.0, 60.0))
                    .with_attenuation_curve(DopplerAttenuationCurve::InverseClamped)
                    .with_distance_range(2.0, 80.0),
            ),
        ];
        if reverse_insert {
            specs.reverse();
        }
        for (id, motion) in specs {
            reg.register_emitter(id, motion);
        }

        let dt = 1.0 / 60.0;
        let mut hashes = Vec::with_capacity(30);
        for tick in 0..30 {
            let t = tick as f32 * dt;
            reg.set_listener(ListenerMotion::new(
                Vec3::new(t * 2.0, 0.0, 0.0),
                Vec3::new(2.0, 0.0, 0.0),
            ));
            // Integrate emitter positions deterministically
            let updates: Vec<(DopplerEmitterId, EmitterMotion)> = [1, 2, 3]
                .into_iter()
                .map(|raw| {
                    let id = DopplerEmitterId::new(raw);
                    let mut m = reg.emitter_motion(id).unwrap();
                    m.position = Vec3::new(
                        m.position.x + m.velocity.x * dt,
                        m.position.y + m.velocity.y * dt,
                        m.position.z + m.velocity.z * dt,
                    );
                    (id, m)
                })
                .collect();
            for (id, m) in updates {
                reg.update_emitter_motion(id, m);
            }
            reg.step(dt);
            hashes.push(reg.state_hash());
        }

        let summary = reg
            .iter_modulations()
            .map(|(id, m)| (id, m.pitch_ratio, m.gain))
            .collect();
        (hashes, summary)
    }

    let (hashes_a, summary_a) = run_simulation(false);
    let (hashes_b, summary_b) = run_simulation(true);

    assert_eq!(hashes_a, hashes_b);
    assert_eq!(summary_a, summary_b);
    // Ascending BTreeMap order guaranteed
    let ids: Vec<u64> = summary_a.iter().map(|(id, _, _)| id.raw()).collect();
    assert_eq!(ids, vec![1, 2, 3]);
}

#[test]
fn pie_participant_zero_residue_reset_and_snapshot_restore() {
    let mut reg = DopplerEmitterRegistry::new(DopplerConfig {
        speed_of_sound_mps: 340.0,
        smoothing_secs: 0.05,
        ..DopplerConfig::default()
    });
    assert_eq!(reg.participant_name(), "doppler_emitter");

    // Pre-PIE editor state with one authored emitter and a non-zero listener baseline.
    reg.set_listener(ListenerMotion::new(Vec3::new(2.0, 1.0, 0.0), Vec3::ZERO));
    let authored_id = DopplerEmitterId::new(100);
    reg.register_emitter(
        authored_id,
        EmitterMotion::new(Vec3::new(12.0, 1.0, 0.0), Vec3::ZERO),
    );
    let pre_pie_hash = <DopplerEmitterRegistry as PieParticipant>::state_hash(&reg);

    // Capture PIE snapshot — snapshot storage must NOT perturb state_hash.
    reg.capture_pie_snapshot();
    assert_eq!(reg.state_hash(), pre_pie_hash);

    // Mutate heavily during PIE session: move listener, add runtime emitter, change config, step.
    reg.set_config(DopplerConfig {
        speed_of_sound_mps: 300.0,
        doppler_scale: 1.5,
        ..DopplerConfig::default()
    });
    reg.set_listener(ListenerMotion::new(
        Vec3::new(50.0, 0.0, 0.0),
        Vec3::new(15.0, 0.0, 0.0),
    ));
    reg.register_emitter(
        DopplerEmitterId::new(200),
        EmitterMotion::new(Vec3::new(60.0, 0.0, 0.0), Vec3::new(-80.0, 0.0, 0.0)),
    );
    reg.step(1.0 / 60.0);
    reg.step(1.0 / 60.0);
    assert_ne!(reg.state_hash(), pre_pie_hash);
    assert_eq!(reg.emitter_count(), 2);

    // Restore snapshot => exact bit-for-bit restoration of pre-PIE state & hash.
    reg.restore_pie_snapshot();
    assert_eq!(reg.state_hash(), pre_pie_hash);
    assert_eq!(reg.emitter_count(), 1);
    assert!(reg.modulation(authored_id).is_some());
    assert!(reg.modulation(DopplerEmitterId::new(200)).is_none());
    assert_eq!(reg.step_count(), 0);
    assert_eq!(reg.config().speed_of_sound_mps, 340.0);

    // Reset PIE state => clears all emitters and restores default zero listener baseline.
    let empty_baseline = DopplerEmitterRegistry::new(reg.config()).state_hash();
    reg.reset_pie_state();
    assert!(reg.is_empty());
    assert_eq!(reg.listener(), ListenerMotion::default());
    assert_eq!(reg.step_count(), 0);
    assert_eq!(reg.state_hash(), empty_baseline);

    // Restoring without a captured snapshot safely resets to zero-residue state.
    reg.register_emitter(
        DopplerEmitterId::new(300),
        EmitterMotion::new(Vec3::new(5.0, 0.0, 0.0), Vec3::new(-10.0, 0.0, 0.0)),
    );
    reg.step(1.0 / 60.0);
    assert_ne!(reg.state_hash(), empty_baseline);
    reg.restore_pie_snapshot();
    assert_eq!(reg.state_hash(), empty_baseline);
}

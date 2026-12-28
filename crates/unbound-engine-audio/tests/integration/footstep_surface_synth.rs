use std::collections::BTreeSet;

use unbound_engine_audio::{
    FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN, FootstepConfig, FootstepEmitterId,
    FootstepSurfaceScheduler, FootstepSynthError, FootstepTriggerRequest, FootstepVariantSet,
    SurfaceMaterialId,
};
use unbound_engine_core::PieParticipant;

fn make_variant_set(
    ids: Vec<u64>,
    base_gain: f32,
    min_pitch: f32,
    max_pitch: f32,
) -> FootstepVariantSet {
    match FootstepVariantSet::new(ids, base_gain, min_pitch, max_pitch) {
        Ok(set) => set,
        Err(err) => panic!("failed to construct valid FootstepVariantSet: {err}"),
    }
}

#[test]
fn shuffle_bag_guarantees_no_consecutive_repeats_and_full_coverage() {
    assert_eq!(
        FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN,
        b"unbound.audio.footstep_surface_synth.v1"
    );

    for variant_count in [2_u64, 3_u64, 5_u64] {
        let mut scheduler = FootstepSurfaceScheduler::new(FootstepConfig {
            seed: 0x2026_0796 + variant_count,
            emitter_cooldown_ticks: 0,
            max_concurrent_per_tick: 16,
            ..FootstepConfig::default()
        });
        let material = SurfaceMaterialId::new(10 + variant_count);
        let ids: Vec<u64> = (1..=variant_count)
            .map(|i| 1000 * variant_count + i)
            .collect();
        let expected_set: BTreeSet<u64> = ids.iter().copied().collect();
        assert!(
            scheduler
                .register_material(material, make_variant_set(ids, 0.85, 0.92, 1.08))
                .is_ok()
        );

        let emitter = FootstepEmitterId::new(1);
        let mut prev_variant: Option<u64> = None;
        let mut seen_in_cycle: BTreeSet<u64> = BTreeSet::new();
        let total_draws = (variant_count as usize) * 20;

        for tick in 0..total_draws {
            let outcome = scheduler.trigger(FootstepTriggerRequest::new(
                emitter,
                material,
                4.5,
                tick as u64,
            ));
            let cmd = match outcome {
                Ok(Some(cmd)) => cmd,
                other => panic!("expected dispatched command at tick {tick}, got {other:?}"),
            };

            if let Some(prev) = prev_variant {
                assert_ne!(
                    cmd.variant_id, prev,
                    "consecutive repeat detected for variant_count={variant_count} at tick={tick}"
                );
            }
            assert!(expected_set.contains(&cmd.variant_id));
            assert!((0.92..=1.08).contains(&cmd.pitch_ratio));
            assert!(cmd.gain.is_finite() && (0.0..=1.0).contains(&cmd.gain));

            seen_in_cycle.insert(cmd.variant_id);
            if (tick + 1) % (variant_count as usize) == 0 {
                assert_eq!(
                    seen_in_cycle, expected_set,
                    "shuffle bag cycle must cover every variant before refilling"
                );
                seen_in_cycle.clear();
            }
            prev_variant = Some(cmd.variant_id);
        }
    }
}

#[test]
fn emitter_cooldown_prevents_spam_and_recovers_on_exact_tick_boundary() {
    let mut scheduler = FootstepSurfaceScheduler::new(FootstepConfig {
        emitter_cooldown_ticks: 10,
        max_concurrent_per_tick: 8,
        ..FootstepConfig::default()
    });
    let gravel = SurfaceMaterialId::new(2);
    assert!(
        scheduler
            .register_material(gravel, make_variant_set(vec![11, 12, 13], 1.0, 0.95, 1.05))
            .is_ok()
    );

    let emitter = FootstepEmitterId::new(42);
    let first = scheduler.trigger(FootstepTriggerRequest::new(emitter, gravel, 5.0, 100));
    assert!(matches!(first, Ok(Some(_))));
    assert_eq!(scheduler.emitter_last_trigger_tick(emitter), Some(100));
    assert_eq!(scheduler.trigger_seq(), 1);

    // Ticks 101..=109 must be suppressed by cooldown without advancing trigger_seq.
    for tick in 101..110 {
        assert!(scheduler.is_emitter_on_cooldown(emitter, tick));
        assert_eq!(scheduler.cooldown_remaining(emitter, tick), 110 - tick);
        let suppressed = scheduler.trigger(FootstepTriggerRequest::new(emitter, gravel, 5.0, tick));
        assert_eq!(suppressed, Ok(None));

        let strict_err =
            scheduler.try_trigger_strict(FootstepTriggerRequest::new(emitter, gravel, 5.0, tick));
        assert_eq!(
            strict_err,
            Err(FootstepSynthError::CooldownActive {
                emitter_id: emitter,
                remaining_ticks: 110 - tick,
            })
        );
    }
    assert_eq!(scheduler.trigger_seq(), 1);

    // Tick 110 (100 + 10) must fire cleanly.
    assert!(!scheduler.is_emitter_on_cooldown(emitter, 110));
    let second = scheduler.trigger(FootstepTriggerRequest::new(emitter, gravel, 5.0, 110));
    assert!(matches!(second, Ok(Some(_))));
    assert_eq!(scheduler.emitter_last_trigger_tick(emitter), Some(110));
    assert_eq!(scheduler.trigger_seq(), 2);
}

#[test]
fn per_tick_concurrency_limit_arbitrates_by_ascending_emitter_id_regardless_of_input_order() {
    let config = FootstepConfig {
        seed: 777,
        emitter_cooldown_ticks: 5,
        max_concurrent_per_tick: 2,
        ..FootstepConfig::default()
    };
    let wood = SurfaceMaterialId::new(3);

    let mut sched_a = FootstepSurfaceScheduler::new(config);
    let mut sched_b = FootstepSurfaceScheduler::new(config);
    assert!(
        sched_a
            .register_material(wood, make_variant_set(vec![201, 202, 203], 0.9, 0.95, 1.05))
            .is_ok()
    );
    assert!(
        sched_b
            .register_material(wood, make_variant_set(vec![201, 202, 203], 0.9, 0.95, 1.05))
            .is_ok()
    );

    // Unsorted / reversed input with a duplicate emitter_id (50) and 4 distinct emitters.
    let batch_a = [
        FootstepTriggerRequest::new(FootstepEmitterId::new(50), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(10), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(30), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(20), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(50), wood, 4.0, 10),
    ];
    let batch_b = [
        FootstepTriggerRequest::new(FootstepEmitterId::new(20), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(30), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(50), wood, 4.0, 10),
        FootstepTriggerRequest::new(FootstepEmitterId::new(10), wood, 4.0, 10),
    ];

    let cmds_a = match sched_a.dispatch_tick(10, &batch_a) {
        Ok(cmds) => cmds,
        Err(err) => panic!("dispatch_tick A failed: {err}"),
    };
    let cmds_b = match sched_b.dispatch_tick(10, &batch_b) {
        Ok(cmds) => cmds,
        Err(err) => panic!("dispatch_tick B failed: {err}"),
    };

    assert_eq!(cmds_a, cmds_b);
    assert_eq!(cmds_a.len(), 2);
    assert_eq!(cmds_a[0].emitter_id, FootstepEmitterId::new(10));
    assert_eq!(cmds_a[1].emitter_id, FootstepEmitterId::new(20));
    assert_eq!(sched_a.state_hash(), sched_b.state_hash());

    // Throttled emitters (30, 50) must NOT be placed on cooldown and can fire at tick 11.
    assert!(!sched_a.is_emitter_on_cooldown(FootstepEmitterId::new(30), 11));
    assert!(!sched_a.is_emitter_on_cooldown(FootstepEmitterId::new(50), 11));
    assert!(sched_a.is_emitter_on_cooldown(FootstepEmitterId::new(10), 11));
    assert!(sched_a.is_emitter_on_cooldown(FootstepEmitterId::new(20), 11));

    let next_cmds = match sched_a.dispatch_tick(
        11,
        &[
            FootstepTriggerRequest::new(FootstepEmitterId::new(50), wood, 4.0, 11),
            FootstepTriggerRequest::new(FootstepEmitterId::new(30), wood, 4.0, 11),
            FootstepTriggerRequest::new(FootstepEmitterId::new(10), wood, 4.0, 11),
        ],
    ) {
        Ok(cmds) => cmds,
        Err(err) => panic!("dispatch_tick at tick 11 failed: {err}"),
    };
    assert_eq!(next_cmds.len(), 2);
    assert_eq!(next_cmds[0].emitter_id, FootstepEmitterId::new(30));
    assert_eq!(next_cmds[1].emitter_id, FootstepEmitterId::new(50));
}

#[test]
fn unknown_material_fallback_and_zero_panic_edge_cases() {
    let fallback_mat = SurfaceMaterialId::new(999);
    let unknown_mat = SurfaceMaterialId::new(404);

    // 1. Empty variant set & inverted pitch range rejected cleanly.
    assert_eq!(
        FootstepVariantSet::new(Vec::new(), 1.0, 0.9, 1.1),
        Err(FootstepSynthError::EmptyVariantSet)
    );
    assert_eq!(
        FootstepVariantSet::new(vec![1, 2], 1.0, 1.3, 0.8),
        Err(FootstepSynthError::InvalidPitchRange)
    );
    assert_eq!(
        FootstepVariantSet::new(vec![1], f32::NAN, 0.9, 1.1),
        Err(FootstepSynthError::InvalidBaseGain)
    );

    // 2. Sanitized variant set swaps inverted pitch range and clamps NaN gain.
    let sanitized_fallback =
        match FootstepVariantSet::new_sanitized(vec![7001], f32::NAN, 1.25, 0.85) {
            Ok(set) => set,
            Err(err) => panic!("expected sanitized single-variant set, got {err}"),
        };
    assert_eq!(sanitized_fallback.min_pitch(), 0.85);
    assert_eq!(sanitized_fallback.max_pitch(), 1.25);

    // 3. Unknown material without fallback returns explicit error without mutating state.
    let mut no_fallback_sched = FootstepSurfaceScheduler::default();
    let initial_hash = no_fallback_sched.state_hash();
    assert_eq!(
        no_fallback_sched.trigger(FootstepTriggerRequest::new(
            FootstepEmitterId::new(1),
            unknown_mat,
            3.0,
            1,
        )),
        Err(FootstepSynthError::UnknownMaterial(unknown_mat))
    );
    assert_eq!(no_fallback_sched.state_hash(), initial_hash);

    // 4. Unknown material with registered fallback resolves cleanly, even with NaN/Inf/negative/zero speeds.
    let mut sched = FootstepSurfaceScheduler::new(FootstepConfig {
        emitter_cooldown_ticks: 0,
        max_concurrent_per_tick: 16,
        fallback_material: Some(fallback_mat),
        reference_speed: 5.0,
        min_speed_gain_scale: 0.2,
        ..FootstepConfig::default()
    });
    assert!(
        sched
            .register_material(fallback_mat, sanitized_fallback)
            .is_ok()
    );

    let extreme_speeds = [0.0_f32, -10.0, f32::NAN, f32::INFINITY, f32::NEG_INFINITY];
    for (idx, &speed) in extreme_speeds.iter().enumerate() {
        let tick = (idx as u64) + 1;
        let cmd = match sched.trigger(FootstepTriggerRequest::new(
            FootstepEmitterId::new(1),
            unknown_mat,
            speed,
            tick,
        )) {
            Ok(Some(cmd)) => cmd,
            other => panic!("expected fallback dispatch for speed={speed:?}, got {other:?}"),
        };
        assert_eq!(cmd.material_id, fallback_mat);
        assert_eq!(cmd.variant_id, 7001);
        assert!(cmd.gain.is_finite() && (0.0..=1.0).contains(&cmd.gain));
        assert!(cmd.pitch_ratio.is_finite() && (0.85..=1.25).contains(&cmd.pitch_ratio));
    }

    // Strict API rejects non-finite / negative speed without mutating state.
    let before_strict = sched.state_hash();
    assert_eq!(
        sched.try_trigger_strict(FootstepTriggerRequest::new(
            FootstepEmitterId::new(1),
            unknown_mat,
            f32::NAN,
            10,
        )),
        Err(FootstepSynthError::InvalidSpeed)
    );
    assert_eq!(sched.state_hash(), before_strict);

    // Tick regression returns explicit TickRegression error and preserves state.
    let before_regress = sched.state_hash();
    assert_eq!(
        sched.trigger(FootstepTriggerRequest::new(
            FootstepEmitterId::new(1),
            unknown_mat,
            2.0,
            2,
        )),
        Err(FootstepSynthError::TickRegression {
            current: 5,
            requested: 2,
        })
    );
    assert_eq!(sched.state_hash(), before_regress);
}

#[test]
fn dual_run_state_hash_determinism_and_pie_zero_residue() {
    let grass = SurfaceMaterialId::new(1);
    let metal = SurfaceMaterialId::new(2);
    let config = FootstepConfig {
        seed: 0xCAFE_BABE,
        emitter_cooldown_ticks: 4,
        max_concurrent_per_tick: 3,
        fallback_material: Some(grass),
        reference_speed: 6.0,
        min_speed_gain_scale: 0.3,
    };

    // Build two schedulers registering materials in opposite order to verify BTreeMap invariance.
    let mut run_a = FootstepSurfaceScheduler::new(config);
    assert!(
        run_a
            .register_material(
                grass,
                make_variant_set(vec![10, 11, 12, 13], 0.8, 0.94, 1.06)
            )
            .is_ok()
    );
    assert!(
        run_a
            .register_material(metal, make_variant_set(vec![20, 21, 22], 1.0, 0.90, 1.10))
            .is_ok()
    );

    let mut run_b = FootstepSurfaceScheduler::new(config);
    assert!(
        run_b
            .register_material(metal, make_variant_set(vec![20, 21, 22], 1.0, 0.90, 1.10))
            .is_ok()
    );
    assert!(
        run_b
            .register_material(
                grass,
                make_variant_set(vec![10, 11, 12, 13], 0.8, 0.94, 1.06)
            )
            .is_ok()
    );

    let baseline_hash = run_a.state_hash();
    assert_eq!(baseline_hash, run_b.state_hash());
    assert_eq!(run_a.participant_name(), "footstep_surface_synth");

    // Capture PIE snapshot on run_a before running a noisy PIE session.
    run_a.capture_pie_snapshot();
    assert_eq!(run_a.state_hash(), baseline_hash);

    for tick in 0..20_u64 {
        let reqs = [
            FootstepTriggerRequest::new(FootstepEmitterId::new(1), grass, 5.0, tick),
            FootstepTriggerRequest::new(FootstepEmitterId::new(2), metal, 3.0, tick),
            FootstepTriggerRequest::new(
                FootstepEmitterId::new(3),
                SurfaceMaterialId::new(77),
                6.0,
                tick,
            ),
        ];
        assert!(run_a.dispatch_tick(tick, &reqs).is_ok());
    }
    assert_ne!(run_a.state_hash(), baseline_hash);

    // Restore PIE snapshot: state hash must return bit-for-bit to baseline.
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_a.trigger_seq(), 0);
    assert_eq!(run_a.last_tick(), None);

    // Now run identical deterministic workloads on restored run_a and fresh run_b:
    // every dispatch command and per-tick state_hash must match bit-for-bit (zero shuffle/cooldown residue).
    for tick in 0..30_u64 {
        let batch = [
            FootstepTriggerRequest::new(FootstepEmitterId::new(5), metal, 4.5, tick),
            FootstepTriggerRequest::new(FootstepEmitterId::new(2), grass, 2.5, tick),
            FootstepTriggerRequest::new(
                FootstepEmitterId::new(8),
                SurfaceMaterialId::new(404),
                7.0,
                tick,
            ),
            FootstepTriggerRequest::new(FootstepEmitterId::new(1), grass, 6.0, tick),
        ];
        let out_a = match run_a.dispatch_tick(tick, &batch) {
            Ok(cmds) => cmds,
            Err(err) => panic!("run_a dispatch failed at tick {tick}: {err}"),
        };
        let out_b = match run_b.dispatch_tick(tick, &batch) {
            Ok(cmds) => cmds,
            Err(err) => panic!("run_b dispatch failed at tick {tick}: {err}"),
        };
        assert_eq!(out_a, out_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    // Verify reset_pie_state() also eliminates all cooldown and shuffle-bag residue.
    run_a.reset_pie_state();
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_a.trigger_seq(), 0);
    assert_eq!(run_a.last_tick(), None);
}

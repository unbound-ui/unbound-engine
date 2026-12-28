use unbound_engine_core::{
    ActionId, ConsiderationId, ConsiderationSpec, CooldownTrigger, DeterministicHash,
    DeterministicRng, PieParticipant, ResponseCurve, ScoreAggregation, SignalId,
    UTILITY_SCORE_SCALE, UtilityActionSpec, UtilityScorer, UtilityScorerConfig, UtilityScorerError,
    UtilitySignalSet,
};

fn build_scorer_with_order(reverse_registration: bool) -> UtilityScorer {
    let mut scorer = UtilityScorer::with_config(UtilityScorerConfig {
        default_hysteresis_bonus_ppm: 75_000,
        history_capacity: 64,
    })
    .expect("valid config");

    let mut action_1 = UtilityActionSpec::new(ActionId::new(10))
        .with_base_priority_ppm(1_100_000)
        .with_aggregation(ScoreAggregation::GeometricMean)
        .with_cooldown_ticks(0)
        .with_min_score_ppm(100_000);
    let c1_specs = [
        ConsiderationSpec::new(
            ConsiderationId::new(100),
            SignalId::new(1),
            ResponseCurve::linear(),
        )
        .with_weight_ppm(1_000_000),
        ConsiderationSpec::new(
            ConsiderationId::new(200),
            SignalId::new(2),
            ResponseCurve::quadratic(false),
        )
        .with_weight_ppm(600_000),
    ];

    let mut action_2 = UtilityActionSpec::new(ActionId::new(20))
        .with_base_priority_ppm(1_250_000)
        .with_aggregation(ScoreAggregation::WeightedProduct)
        .with_cooldown_ticks(7)
        .with_cooldown_trigger(CooldownTrigger::OnSelect)
        .with_hysteresis_bonus_ppm(40_000);
    let c2_specs = [
        ConsiderationSpec::new(
            ConsiderationId::new(300),
            SignalId::new(2),
            ResponseCurve::logistic(12_000_000, 500_000, false),
        ),
        ConsiderationSpec::new(
            ConsiderationId::new(400),
            SignalId::new(3),
            ResponseCurve::step(300_000, 200_000, 950_000),
        )
        .with_weight_ppm(800_000),
    ];

    let mut action_3 = UtilityActionSpec::new(ActionId::new(30))
        .with_base_priority_ppm(1_000_000)
        .with_aggregation(ScoreAggregation::GeometricMean)
        .with_cooldown_ticks(4)
        .with_cooldown_trigger(CooldownTrigger::OnDeselect);
    let c3_specs = [
        ConsiderationSpec::new(
            ConsiderationId::new(500),
            SignalId::new(1),
            ResponseCurve::linear_inverted(),
        ),
        ConsiderationSpec::new(
            ConsiderationId::new(600),
            SignalId::new(4),
            ResponseCurve::logistic(8_000_000, 400_000, true),
        ),
    ];

    if reverse_registration {
        for spec in c1_specs.into_iter().rev() {
            action_1.add_consideration(spec).expect("add c1");
        }
        for spec in c2_specs.into_iter().rev() {
            action_2.add_consideration(spec).expect("add c2");
        }
        for spec in c3_specs.into_iter().rev() {
            action_3.add_consideration(spec).expect("add c3");
        }
        scorer.register_action(action_3).expect("reg 3");
        scorer.register_action(action_1).expect("reg 1");
        scorer.register_action(action_2).expect("reg 2");
    } else {
        for spec in c1_specs {
            action_1.add_consideration(spec).expect("add c1");
        }
        for spec in c2_specs {
            action_2.add_consideration(spec).expect("add c2");
        }
        for spec in c3_specs {
            action_3.add_consideration(spec).expect("add c3");
        }
        scorer.register_action(action_1).expect("reg 1");
        scorer.register_action(action_2).expect("reg 2");
        scorer.register_action(action_3).expect("reg 3");
    }

    scorer
}

fn generate_signal_tape(seed: u64, ticks: usize) -> Vec<UtilitySignalSet> {
    let mut rng = DeterministicRng::new(seed);
    let mut tape = Vec::with_capacity(ticks);
    for tick in 0..ticks {
        let mut signals = UtilitySignalSet::new();
        for ch in 1_u64..=4 {
            let v = (rng.next_u64() % u64::from(UTILITY_SCORE_SCALE + 1)) as u32;
            signals.set_ppm(SignalId::new(ch), v);
        }
        // Periodically inject adversarial non-finite and out-of-bounds float inputs.
        if tick % 97 == 0 {
            signals.set_f32(SignalId::new(1), f32::NAN);
            signals.set_f32(SignalId::new(2), f32::INFINITY);
            signals.set_f32(SignalId::new(3), f32::NEG_INFINITY);
            signals.set_range_f32(SignalId::new(4), 9999.0, 0.0, 100.0);
        }
        tape.push(signals);
    }
    tape
}

#[test]
fn utility_scorer_dual_run_500_ticks_and_out_of_order_registration_match_bit_for_bit() {
    let tape = generate_signal_tape(0x7150_2026_CAFE_BABE, 500);

    let mut scorer_a = build_scorer_with_order(false);
    let mut scorer_b = build_scorer_with_order(true);

    // Registration order must not change initial state hash.
    assert_eq!(scorer_a.state_hash(), scorer_b.state_hash());
    assert_eq!(
        scorer_a.deterministic_digest(),
        scorer_b.deterministic_digest()
    );

    let mut switch_count = 0_usize;
    for signals in &tape {
        let dec_a = scorer_a.step(signals);
        let dec_b = scorer_b.step(signals);

        assert_eq!(dec_a.tick, dec_b.tick);
        assert_eq!(dec_a.selected, dec_b.selected);
        assert_eq!(dec_a.winning_score_ppm, dec_b.winning_score_ppm);
        assert_eq!(dec_a.decision_hash, dec_b.decision_hash);
        assert_eq!(dec_a.evaluations, dec_b.evaluations);
        assert_eq!(scorer_a.state_hash(), scorer_b.state_hash());

        if dec_a.switched {
            switch_count += 1;
        }
    }

    assert_eq!(scorer_a.current_tick(), 500);
    assert_eq!(scorer_a.evaluation_count(), 500);
    assert_eq!(scorer_a.decision_history().len(), 64);
    assert!(
        switch_count > 10,
        "expected active arbitration transitions over 500 ticks, got {switch_count}"
    );
    assert_eq!(scorer_a.state_hash_hex().len(), 64);
}

#[test]
fn utility_scorer_hysteresis_suppresses_boundary_chatter_across_alternating_frames() {
    let sig_a = SignalId::new(1);
    let sig_b = SignalId::new(2);

    let mut scorer = UtilityScorer::with_config(UtilityScorerConfig {
        default_hysteresis_bonus_ppm: 80_000,
        history_capacity: 32,
    })
    .expect("config");

    let mut act_a = UtilityActionSpec::new(ActionId::new(1));
    act_a
        .add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_a,
            ResponseCurve::linear(),
        ))
        .expect("c");
    let mut act_b = UtilityActionSpec::new(ActionId::new(2));
    act_b
        .add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_b,
            ResponseCurve::linear(),
        ))
        .expect("c");

    scorer.register_action(act_a).expect("reg a");
    scorer.register_action(act_b).expect("reg b");

    // Initial selection locks onto action 1.
    let mut s = UtilitySignalSet::new();
    s.set_ppm(sig_a, 520_000).set_ppm(sig_b, 500_000);
    assert_eq!(scorer.step(&s).selected, Some(ActionId::new(1)));

    // Oscillate around the boundary by +/- 30_000 ppm (< 80_000 hysteresis bonus).
    for tick in 0..40 {
        if tick % 2 == 0 {
            s.set_ppm(sig_a, 490_000).set_ppm(sig_b, 530_000);
        } else {
            s.set_ppm(sig_a, 530_000).set_ppm(sig_b, 490_000);
        }
        let dec = scorer.step(&s);
        assert_eq!(
            dec.selected,
            Some(ActionId::new(1)),
            "hysteresis must suppress boundary oscillation on tick {}",
            dec.tick
        );
        assert!(!dec.switched);
    }

    // Decisive shift exceeding hysteresis bonus flips to action 2.
    s.set_ppm(sig_a, 450_000).set_ppm(sig_b, 600_000);
    let flip = scorer.step(&s);
    assert_eq!(flip.selected, Some(ActionId::new(2)));
    assert!(flip.switched);
}

#[test]
fn utility_scorer_enforces_deselect_cooldown_and_monotonic_tick_guard() {
    let sig_a = SignalId::new(1);
    let sig_b = SignalId::new(2);
    let mut scorer = UtilityScorer::with_config(UtilityScorerConfig {
        default_hysteresis_bonus_ppm: 0,
        history_capacity: 16,
    })
    .expect("config");

    let mut act_a = UtilityActionSpec::new(ActionId::new(1))
        .with_cooldown_ticks(4)
        .with_cooldown_trigger(CooldownTrigger::OnDeselect);
    act_a
        .add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_a,
            ResponseCurve::linear(),
        ))
        .expect("c");
    let mut act_b = UtilityActionSpec::new(ActionId::new(2));
    act_b
        .add_consideration(ConsiderationSpec::new(
            ConsiderationId::new(1),
            sig_b,
            ResponseCurve::linear(),
        ))
        .expect("c");

    scorer.register_action(act_a).expect("reg a");
    scorer.register_action(act_b).expect("reg b");

    let mut s = UtilitySignalSet::new();
    s.set_ppm(sig_a, 900_000).set_ppm(sig_b, 400_000);
    let d10 = scorer.evaluate_at_tick(10, &s).expect("tick 10");
    assert_eq!(d10.selected, Some(ActionId::new(1)));
    assert_eq!(scorer.cooldown_remaining(ActionId::new(1)), 0);

    // Non-monotonic tick must be rejected without mutating state.
    let err = scorer
        .evaluate_at_tick(9, &s)
        .expect_err("backward tick must fail");
    assert_eq!(
        err,
        UtilityScorerError::NonMonotonicTick {
            current: 10,
            provided: 9
        }
    );

    // Switch away from action 1 at tick 11 -> triggers OnDeselect cooldown until tick 15.
    s.set_ppm(sig_a, 200_000).set_ppm(sig_b, 800_000);
    let d11 = scorer.evaluate_at_tick(11, &s).expect("tick 11");
    assert_eq!(d11.selected, Some(ActionId::new(2)));
    assert_eq!(scorer.cooldown_remaining(ActionId::new(1)), 4);

    // Even with a higher score at tick 14, action 1 is still gated by cooldown.
    s.set_ppm(sig_a, 950_000).set_ppm(sig_b, 300_000);
    let d14 = scorer.evaluate_at_tick(14, &s).expect("tick 14");
    assert_eq!(d14.selected, Some(ActionId::new(2)));

    // At tick 15 cooldown expires and action 1 wins again.
    let d15 = scorer.evaluate_at_tick(15, &s).expect("tick 15");
    assert_eq!(d15.selected, Some(ActionId::new(1)));
}

#[test]
fn utility_scorer_pie_participant_dynamic_dispatch_restores_zero_residue() {
    let mut scorer = build_scorer_with_order(false);
    let tape = generate_signal_tape(0xABCD_1234, 40);

    // Warm up 5 ticks of authored pre-PIE state.
    for signals in &tape[..5] {
        let _ = scorer.step(signals);
    }

    let pre_pie_hash = scorer.state_hash();
    let pre_pie_tick = scorer.current_tick();
    let pre_pie_action = scorer.current_action();
    let pre_pie_history_len = scorer.decision_history().len();
    let pre_pie_cd20 = scorer.cooldown_remaining(ActionId::new(20));

    {
        let participant: &mut dyn PieParticipant = &mut scorer;
        assert_eq!(participant.participant_name(), "utility_scorer");
        participant.capture_pie_snapshot();
    }

    // Run 35 PIE simulation ticks and trigger an extra cooldown.
    for signals in &tape[5..] {
        let _ = scorer.step(signals);
    }
    scorer
        .trigger_cooldown(ActionId::new(10), 99)
        .expect("cooldown");
    assert_ne!(scorer.state_hash(), pre_pie_hash);
    assert_eq!(scorer.cooldown_remaining(ActionId::new(10)), 99);

    {
        let participant: &mut dyn PieParticipant = &mut scorer;
        participant.reset_pie_state();
        assert_ne!(participant.state_hash(), pre_pie_hash);
        participant.restore_pie_snapshot();
        assert_eq!(participant.state_hash(), pre_pie_hash);
    }

    assert_eq!(scorer.current_tick(), pre_pie_tick);
    assert_eq!(scorer.current_action(), pre_pie_action);
    assert_eq!(scorer.decision_history().len(), pre_pie_history_len);
    assert_eq!(scorer.cooldown_remaining(ActionId::new(10)), 0);
    assert_eq!(scorer.cooldown_remaining(ActionId::new(20)), pre_pie_cd20);
    assert_eq!(scorer.state_hash(), pre_pie_hash);
}

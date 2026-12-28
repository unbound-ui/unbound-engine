use unbound_engine_core::{
    COMBO_MULTIPLIER_BPS_BASE, ComboChainDecayConfig, ComboChainDecayError, ComboChainEventKind,
    ComboDecayPhase, ComboEntityId, ComboFreezeState, ComboResetReason, ComboTierId,
    ComboTierThreshold, DeterministicComboChainDecayLedger, PieParticipant, scale_combo_bps,
};

fn combat_tier_config() -> ComboChainDecayConfig {
    ComboChainDecayConfig {
        max_entities: 32,
        max_event_history: 256,
        default_multiplier_bps: COMBO_MULTIPLIER_BPS_BASE,
        default_decay_window_ticks: 20,
        default_grace_period_ticks: 5,
        default_step_down_interval_ticks: 5,
        default_step_down_combo_delta: 1,
        tiers: vec![
            ComboTierThreshold::new(ComboTierId(1), 5, 12_500, 30)
                .with_grace_and_step_down(10, 5, 2),
            ComboTierThreshold::new(ComboTierId(2), 15, 15_000, 25)
                .with_grace_and_step_down(8, 4, 3),
            ComboTierThreshold::new(ComboTierId(3), 30, 20_000, 15)
                .with_grace_and_step_down(0, 0, 0),
        ],
    }
}

#[test]
fn deterministic_combo_chain_decay_ledger_tier_promotion_decay_and_break_flow() {
    let mut ledger =
        DeterministicComboChainDecayLedger::try_new(combat_tier_config()).expect("valid config");
    let player = ComboEntityId(101);
    let rival = ComboEntityId(202);

    ledger.register_entity(player).expect("register player");
    ledger.register_entity(rival).expect("register rival");
    assert_eq!(ledger.entity_count(), 2);

    let o1 = ledger.record_hit(player, 4).expect("player 4 hits");
    assert_eq!(o1.current_combo, 4);
    assert_eq!(o1.current_tier, None);
    assert!(!o1.tier_promoted);

    let o2 = ledger.record_hit(player, 2).expect("player reaches tier 1");
    assert_eq!(o2.current_combo, 6);
    assert_eq!(o2.current_tier, Some(ComboTierId(1)));
    assert_eq!(o2.multiplier_bps, 12_500);
    assert!(o2.tier_promoted);
    assert_eq!(
        ledger.entity(player).expect("player").scale_value(800),
        1_000
    );

    let o3 = ledger.record_hit(rival, 30).expect("rival reaches tier 3");
    assert_eq!(o3.current_tier, Some(ComboTierId(3)));
    assert_eq!(o3.multiplier_bps, 20_000);
    assert_eq!(scale_combo_bps(500, o3.multiplier_bps), 1_000);

    let r1 = ledger.advance_ticks(15);
    assert_eq!(r1.entities_broken, 1);
    assert_eq!(ledger.entity(rival).expect("rival").combo_count, 0);
    assert_eq!(
        ledger.entity(rival).expect("rival").phase,
        ComboDecayPhase::Idle
    );
    assert!(r1.events.iter().any(|e| {
        e.entity_id == rival
            && matches!(
                e.kind,
                ComboChainEventKind::ComboBroken {
                    final_combo: 30,
                    peak_combo: 30,
                    reason: ComboResetReason::DecayTimeout,
                }
            )
    }));

    let r2 = ledger.advance_ticks(15);
    assert_eq!(r2.entities_broken, 0);
    assert_eq!(
        ledger.entity(player).expect("player").phase,
        ComboDecayPhase::Grace
    );
    assert_eq!(
        ledger.entity(player).expect("player").remaining_grace_ticks,
        10
    );

    let r3 = ledger.advance_ticks(15);
    assert_eq!(r3.entities_decayed, 1);
    assert_eq!(ledger.entity(player).expect("player").combo_count, 4);
    assert_eq!(ledger.entity(player).expect("player").current_tier, None);
    assert_eq!(
        ledger
            .entity(player)
            .expect("player")
            .current_multiplier_bps,
        COMBO_MULTIPLIER_BPS_BASE
    );

    let r4 = ledger.advance_ticks(20);
    assert_eq!(r4.entities_broken, 1);
    assert_eq!(ledger.entity(player).expect("player").combo_count, 0);
    assert_eq!(
        ledger.entity(player).expect("player").phase,
        ComboDecayPhase::Idle
    );
    assert!(r4.events.iter().any(|e| {
        e.entity_id == player
            && matches!(
                e.kind,
                ComboChainEventKind::ComboBroken {
                    final_combo: 4,
                    peak_combo: 6,
                    reason: ComboResetReason::StepDownExhausted,
                }
            )
    }));
}

#[test]
fn deterministic_combo_chain_decay_ledger_freeze_unfreeze_and_force_clear() {
    let mut ledger =
        DeterministicComboChainDecayLedger::try_new(combat_tier_config()).expect("valid config");
    let hero = ComboEntityId(303);
    ledger.register_entity(hero).expect("register hero");
    ledger.record_hit(hero, 15).expect("tier 2");

    assert!(ledger.freeze_entity(hero).expect("indefinite freeze"));
    assert!(!ledger.freeze_entity(hero).expect("idempotent freeze"));
    assert_eq!(ledger.frozen_entity_count(), 1);
    assert_eq!(
        ledger.entity(hero).expect("hero").freeze_state,
        ComboFreezeState::Indefinite
    );

    let r_frozen = ledger.advance_ticks(100);
    assert_eq!(r_frozen.entities_decayed, 0);
    assert_eq!(r_frozen.entities_broken, 0);
    assert_eq!(ledger.entity(hero).expect("hero").combo_count, 15);
    assert_eq!(
        ledger.entity(hero).expect("hero").remaining_window_ticks,
        25
    );

    assert!(ledger.unfreeze_entity(hero).expect("unfreeze"));
    assert!(!ledger.unfreeze_entity(hero).expect("idempotent unfreeze"));
    assert_eq!(ledger.frozen_entity_count(), 0);

    assert_eq!(
        ledger.freeze_entity_for_ticks(hero, 0),
        Err(ComboChainDecayError::InvalidFreezeDuration)
    );
    assert!(
        ledger
            .freeze_entity_for_ticks(hero, 12)
            .expect("timed freeze")
    );
    let r_partial = ledger.advance_ticks(17);
    assert_eq!(r_partial.entities_unfrozen, 1);
    assert_eq!(
        ledger.entity(hero).expect("hero").remaining_window_ticks,
        20
    );

    let cleared = ledger.force_clear_combo(hero).expect("force clear");
    assert_eq!(cleared, 15);
    assert_eq!(ledger.entity(hero).expect("hero").combo_count, 0);
    assert_eq!(ledger.entity(hero).expect("hero").current_tier, None);
    assert_eq!(
        ledger.entity(hero).expect("hero").phase,
        ComboDecayPhase::Idle
    );
    assert_eq!(ledger.force_clear_combo(hero).expect("clear again"), 0);
    assert_eq!(ledger.stats().total_forced_clears, 1);
}

#[test]
fn deterministic_combo_chain_decay_ledger_saturation_and_event_cap() {
    let cfg = ComboChainDecayConfig {
        max_entities: 4,
        max_event_history: 4,
        ..combat_tier_config()
    };
    let mut ledger = DeterministicComboChainDecayLedger::try_new(cfg).expect("valid config");
    let e = ComboEntityId(404);
    ledger.register_entity(e).expect("register");
    ledger.record_hit(e, u32::MAX).expect("max combo");

    let report = ledger.advance_ticks(u64::MAX);
    assert_eq!(report.to_tick, u64::MAX);
    assert_eq!(ledger.current_tick(), u64::MAX);
    assert_eq!(ledger.entity(e).expect("entity").combo_count, 0);
    assert_eq!(ledger.event_history().len(), 4);
    let seqs: Vec<u64> = ledger
        .event_history()
        .iter()
        .map(|ev| ev.sequence)
        .collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn deterministic_combo_chain_decay_ledger_pie_snapshot_reset_and_rollback_zero_leak() {
    let mut ledger =
        DeterministicComboChainDecayLedger::try_new(combat_tier_config()).expect("valid config");
    let e1 = ComboEntityId(501);
    let e2 = ComboEntityId(502);
    ledger.register_entity(e1).expect("reg e1");
    ledger.register_entity(e2).expect("reg e2");
    ledger.record_hit(e1, 16).expect("hit e1");
    ledger.record_hit(e2, 7).expect("hit e2");
    ledger.freeze_entity_for_ticks(e2, 10).expect("freeze e2");
    ledger.advance_ticks(5);

    let baseline_digest = ledger.state_digest();
    let baseline_e1 = *ledger.entity(e1).expect("e1");
    let baseline_e2 = *ledger.entity(e2).expect("e2");
    let baseline_stats = ledger.stats();

    PieParticipant::capture_pie_snapshot(&mut ledger);
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_digest);

    ledger.record_hit(e1, 20).expect("mutate e1 in pie");
    ledger.unfreeze_entity(e2).expect("unfreeze e2 in pie");
    ledger.force_clear_combo(e2).expect("clear e2 in pie");
    ledger.advance_ticks(40);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_digest);

    PieParticipant::reset_pie_state(&mut ledger);
    assert_eq!(ledger.entity_count(), 0);
    assert_eq!(ledger.frozen_entity_count(), 0);
    assert_eq!(ledger.current_tick(), 0);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_digest);

    PieParticipant::restore_pie_snapshot(&mut ledger);
    assert_eq!(
        PieParticipant::participant_name(&ledger),
        "deterministic_combo_chain_decay_ledger"
    );
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_digest);
    assert_eq!(ledger.state_digest(), baseline_digest);
    assert_eq!(ledger.entity(e1), Some(&baseline_e1));
    assert_eq!(ledger.entity(e2), Some(&baseline_e2));
    assert_eq!(ledger.stats(), baseline_stats);
    assert_eq!(ledger.current_tick(), 5);
}

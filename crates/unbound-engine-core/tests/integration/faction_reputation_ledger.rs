use unbound_engine_core::faction_reputation_ledger::{
    ActorId, FactionId, FactionRelationRule, FactionReputationConfig, FactionReputationLedger,
    StandingThresholds, StandingTier,
};
use unbound_engine_core::pie::PieParticipant;

fn pie_config() -> FactionReputationConfig {
    FactionReputationConfig {
        min_reputation: -42_000,
        max_reputation: 42_000,
        neutral_baseline: 0,
        decay_per_tick: 15,
        thresholds: StandingThresholds {
            hostile_min: -6_000,
            unfriendly_min: -3_000,
            neutral_min: 0,
            friendly_min: 3_000,
            honored_min: 9_000,
            exalted_min: 21_000,
            hysteresis_margin: 500,
        },
        max_actors: 16,
        max_factions: 8,
    }
}

#[test]
fn faction_reputation_ledger_pie_participant_rollback_restores_exact_hash() {
    let mut ledger = FactionReputationLedger::new(pie_config()).unwrap();
    ledger
        .register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: -5_000,
            },
        )
        .unwrap();

    let baseline_hash = ledger.state_hash();
    ledger.capture_pie_snapshot();

    let events = ledger.apply_delta(ActorId(7), FactionId(1), 4_000).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(
        ledger.standing_of(ActorId(7), FactionId(1)),
        (4_000, StandingTier::Friendly)
    );
    ledger.advance_ticks(10);
    assert_ne!(ledger.state_hash(), baseline_hash);

    ledger.reset_pie_state();
    assert_eq!(ledger.state_hash(), baseline_hash);

    ledger
        .apply_delta(ActorId(8), FactionId(2), -4_000)
        .unwrap();
    assert_ne!(ledger.state_hash(), baseline_hash);

    ledger.restore_pie_snapshot();
    assert_eq!(ledger.participant_name(), "faction_reputation_ledger");
    assert_eq!(ledger.state_hash(), baseline_hash);
}

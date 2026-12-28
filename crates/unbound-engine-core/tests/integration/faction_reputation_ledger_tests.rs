use unbound_engine_core::faction_reputation_ledger::{
    ActorId, FACTION_REPUTATION_LEDGER_HASH_DOMAIN, FactionId, FactionRelationRule,
    FactionReputationConfig, FactionReputationLedger, ReputationError, StandingThresholds,
    StandingTier,
};
use unbound_engine_core::pie::PieParticipant;

fn default_config() -> FactionReputationConfig {
    FactionReputationConfig {
        min_reputation: -42_000,
        max_reputation: 42_000,
        neutral_baseline: 0,
        decay_per_tick: 25,
        thresholds: StandingThresholds {
            hostile_min: -6_000,
            unfriendly_min: -3_000,
            neutral_min: 0,
            friendly_min: 3_000,
            honored_min: 9_000,
            exalted_min: 21_000,
            hysteresis_margin: 500,
        },
        max_actors: 32,
        max_factions: 16,
    }
}

#[test]
fn config_validation_rejects_all_illegal_combinations() {
    let mut cfg = default_config();
    cfg.min_reputation = -5_000; // > hostile_min (-6000)
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.thresholds.exalted_min = 43_000; // > max_reputation (42000)
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.thresholds.honored_min = cfg.thresholds.friendly_min;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.neutral_baseline = -50_000;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.thresholds.hysteresis_margin = -10;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.decay_per_tick = -1;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.max_actors = 0;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));

    let mut cfg = default_config();
    cfg.max_factions = 0;
    assert!(matches!(
        FactionReputationLedger::new(cfg),
        Err(ReputationError::InvalidConfig(_))
    ));
}

#[test]
fn relation_validation_and_capacity_guards() {
    let mut cfg = default_config();
    cfg.max_actors = 2;
    cfg.max_factions = 3;
    let mut ledger = FactionReputationLedger::new(cfg).unwrap();

    assert_eq!(
        ledger.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(1),
                spillover_bps: 1_000,
            }
        ),
        Err(ReputationError::SelfRelationNotAllowed)
    );

    assert_eq!(
        ledger.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: 10_001,
            }
        ),
        Err(ReputationError::SpilloverOutOfRange(10_001))
    );

    assert_eq!(
        ledger.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: -10_001,
            }
        ),
        Err(ReputationError::SpilloverOutOfRange(-10_001))
    );

    // Registering factions 1, 2, 3 fills max_factions = 3
    ledger
        .register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: 5_000,
            },
        )
        .unwrap();
    ledger
        .register_relation(
            FactionId(2),
            FactionRelationRule {
                target_faction: FactionId(3),
                spillover_bps: -2_500,
            },
        )
        .unwrap();

    // Adding a 4th faction fails with CapacityExceeded
    assert_eq!(
        ledger.register_relation(
            FactionId(3),
            FactionRelationRule {
                target_faction: FactionId(4),
                spillover_bps: 1_000,
            }
        ),
        Err(ReputationError::CapacityExceeded)
    );
    assert_eq!(
        ledger.apply_delta(ActorId(1), FactionId(4), 100),
        Err(ReputationError::CapacityExceeded)
    );

    // Fill max_actors = 2
    ledger.apply_delta(ActorId(1), FactionId(1), 100).unwrap();
    ledger.apply_delta(ActorId(2), FactionId(1), 100).unwrap();

    // Adding 3rd actor fails without mutating state
    let hash_before = ledger.state_hash();
    assert_eq!(
        ledger.apply_delta(ActorId(3), FactionId(1), 100),
        Err(ReputationError::CapacityExceeded)
    );
    assert_eq!(ledger.state_hash(), hash_before);
}

#[test]
fn multi_tier_hysteresis_and_hostile_band_stability() {
    let mut ledger = FactionReputationLedger::new(default_config()).unwrap();
    let actor = ActorId(100);
    let faction = FactionId(7);

    // Jump straight from Neutral to Exalted
    let ev = ledger.apply_delta(actor, faction, 25_000).unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].old_tier, StandingTier::Neutral);
    assert_eq!(ev[0].new_tier, StandingTier::Exalted);

    // Drop to exalted_min - hysteresis_margin (21_000 - 500 = 20_500): stays Exalted
    ledger.apply_delta(actor, faction, -4_500).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (20_500, StandingTier::Exalted)
    );

    // Drop 1 more to 20_499: downgrades to Honored
    ledger.apply_delta(actor, faction, -1).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (20_499, StandingTier::Honored)
    );

    // Crash all the way below hostile_min - hysteresis_margin (-6500) -> Hated
    ledger.apply_delta(actor, faction, -27_000).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (-6_501, StandingTier::Hated)
    );

    // Climb to hostile_min (-6000) -> Hostile
    ledger.apply_delta(actor, faction, 501).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (-6_000, StandingTier::Hostile)
    );

    // Fluctuate inside [-6500, -3001]: stays Hostile without chatter
    ledger.apply_delta(actor, faction, -500).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (-6_500, StandingTier::Hostile)
    );
    ledger.apply_delta(actor, faction, 3_499).unwrap();
    assert_eq!(
        ledger.standing_of(actor, faction),
        (-3_001, StandingTier::Hostile)
    );
}

#[test]
fn single_hop_spillover_anti_cycle_truncation_and_order_determinism() {
    let mut ledger_a = FactionReputationLedger::new(default_config()).unwrap();
    let mut ledger_b = FactionReputationLedger::new(default_config()).unwrap();

    let rules_a = [
        (FactionId(1), FactionId(3), -3_333),
        (FactionId(1), FactionId(2), 5_000),
        (FactionId(2), FactionId(3), 10_000),
        (FactionId(3), FactionId(1), -10_000),
    ];
    let rules_b = [
        (FactionId(3), FactionId(1), -10_000),
        (FactionId(2), FactionId(3), 10_000),
        (FactionId(1), FactionId(2), 5_000),
        (FactionId(1), FactionId(3), -3_333),
    ];

    for (src, dst, bps) in rules_a {
        ledger_a
            .register_relation(
                src,
                FactionRelationRule {
                    target_faction: dst,
                    spillover_bps: bps,
                },
            )
            .unwrap();
    }
    for (src, dst, bps) in rules_b {
        ledger_b
            .register_relation(
                src,
                FactionRelationRule {
                    target_faction: dst,
                    spillover_bps: bps,
                },
            )
            .unwrap();
    }

    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());

    // Apply delta = 100 to FactionId(1):
    // - FactionId(1): +100 (primary)
    // - FactionId(2): 100 * 5000 / 10000 = +50 (spillover, no second hop to 3!)
    // - FactionId(3): 100 * -3333 / 10000 = -33 (truncation toward zero, no second hop to 1!)
    let ev_a = ledger_a.apply_delta(ActorId(7), FactionId(1), 100).unwrap();
    let ev_b = ledger_b.apply_delta(ActorId(7), FactionId(1), 100).unwrap();

    assert_eq!(ev_a, ev_b);
    assert_eq!(ev_a.len(), 3);
    assert_eq!(
        (ev_a[0].is_spillover, ev_a[0].faction, ev_a[0].new_value),
        (false, FactionId(1), 100)
    );
    assert_eq!(
        (ev_a[1].is_spillover, ev_a[1].faction, ev_a[1].new_value),
        (true, FactionId(2), 50)
    );
    assert_eq!(
        (ev_a[2].is_spillover, ev_a[2].faction, ev_a[2].new_value),
        (true, FactionId(3), -33)
    );
    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());
}

#[test]
fn extreme_i64_deltas_and_decay_ticks_never_overflow_or_cross_baseline() {
    let mut cfg = default_config();
    cfg.min_reputation = i64::MIN;
    cfg.max_reputation = i64::MAX;
    cfg.neutral_baseline = 0;
    cfg.decay_per_tick = i64::MAX;
    cfg.thresholds.hysteresis_margin = i64::MAX;

    let mut ledger = FactionReputationLedger::new(cfg).unwrap();
    ledger
        .register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: -10_000,
            },
        )
        .unwrap();

    let ev = ledger
        .apply_delta(ActorId(1), FactionId(1), i64::MAX)
        .unwrap();
    assert_eq!(ev.len(), 2);
    assert_eq!(ledger.standing_of(ActorId(1), FactionId(1)).0, i64::MAX);
    assert_eq!(ledger.standing_of(ActorId(1), FactionId(2)).0, -i64::MAX);

    let decay_events = ledger.advance_ticks(u64::MAX);
    assert_eq!(decay_events.len(), 2);
    assert_eq!(ledger.standing_of(ActorId(1), FactionId(1)).0, 0);
    assert_eq!(ledger.standing_of(ActorId(1), FactionId(2)).0, 0);

    // Further ticks at baseline produce zero events
    assert!(ledger.advance_ticks(1_000).is_empty());
}

#[test]
fn decay_event_ordering_and_pie_participant_rollback_zero_residue() {
    assert_eq!(
        FACTION_REPUTATION_LEDGER_HASH_DOMAIN,
        b"unbound.core.faction_reputation_ledger.v1"
    );

    let mut ledger = FactionReputationLedger::new(default_config()).unwrap();
    ledger
        .register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: -5_000,
            },
        )
        .unwrap();
    let initial_hash = ledger.state_hash();

    ledger.capture_pie_snapshot();

    ledger.apply_delta(ActorId(20), FactionId(2), 100).unwrap();
    ledger.apply_delta(ActorId(10), FactionId(1), 100).unwrap();

    let decay_events = ledger.advance_ticks(2);
    assert_eq!(decay_events.len(), 3);
    // Ordered by (is_spillover=false, faction, actor)
    assert_eq!(
        (decay_events[0].faction, decay_events[0].actor),
        (FactionId(1), ActorId(10))
    );
    assert_eq!(
        (decay_events[1].faction, decay_events[1].actor),
        (FactionId(2), ActorId(10))
    );
    assert_eq!(
        (decay_events[2].faction, decay_events[2].actor),
        (FactionId(2), ActorId(20))
    );
    assert_ne!(ledger.state_hash(), initial_hash);

    // PIE reset restores exact post-registration baseline hash
    ledger.reset_pie_state();
    assert_eq!(ledger.state_hash(), initial_hash);

    // Mutate again including a new relation, then restore_pie_snapshot
    ledger
        .register_relation(
            FactionId(2),
            FactionRelationRule {
                target_faction: FactionId(3),
                spillover_bps: 2_500,
            },
        )
        .unwrap();
    ledger
        .apply_delta(ActorId(99), FactionId(2), 4_000)
        .unwrap();
    assert_ne!(ledger.state_hash(), initial_hash);

    ledger.restore_pie_snapshot();
    assert_eq!(ledger.participant_name(), "faction_reputation_ledger");
    assert_eq!(ledger.state_hash(), initial_hash);
}

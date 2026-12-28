use unbound_engine_core::{
    AttackInstanceId, COMBAT_HIT_WINDOW_LEDGER_HASH_DOMAIN, CombatEntityId, DefenseWindowKind,
    DeterministicCombatHitWindowLedger, HitArbitrationPolicy, HitCandidate, HitLedgerConfig,
    HitResolutionOutcome, HitWindowLedgerError, HitWindowPhase, HitboxWindowSpec, PieParticipant,
};

fn build_attack_spec(
    attacker: u64,
    action_id: u32,
    priority: u16,
    damage: u32,
    poise_damage: u32,
    (startup_ticks, active_ticks, recovery_ticks): (u32, u32, u32),
) -> HitboxWindowSpec {
    HitboxWindowSpec {
        attacker: CombatEntityId(attacker),
        action_id,
        priority,
        damage,
        poise_damage,
        startup_ticks,
        active_ticks,
        recovery_ticks,
        combo_stage: 1,
        max_hits_per_target: 1,
    }
}

#[test]
fn combat_hit_window_ledger_end_to_end_lifecycle_and_determinism() {
    let run_scenario = || {
        let mut ledger = DeterministicCombatHitWindowLedger::new(HitLedgerConfig::default());
        let player = CombatEntityId(1);
        let boss = CombatEntityId(2);
        let minion = CombatEntityId(3);

        // Player launches heavy cleave: startup 2, active 4, recovery 2
        let cleave = ledger
            .register_attack(build_attack_spec(player.0, 1001, 80, 140, 60, (2, 4, 2)))
            .expect("cleave registered");
        // Boss grants itself i-frames for ticks [2, 4) and super armor for [4, 7)
        let boss_iframe = ledger
            .grant_defense_window(boss, DefenseWindowKind::Invulnerable, 2, 2, 11)
            .expect("boss iframe");
        ledger
            .grant_defense_window(
                boss,
                DefenseWindowKind::SuperArmor {
                    poise_threshold: 50,
                },
                4,
                3,
                12,
            )
            .expect("boss super armor");

        // Tick 0: still in startup
        assert_eq!(
            ledger.evaluate_hit(cleave, minion).outcome,
            HitResolutionOutcome::NotActiveYet {
                phase: HitWindowPhase::Startup
            }
        );

        // Tick 2: active window begins; boss is invulnerable, minion takes hit
        ledger.advance_ticks(2);
        let tick2 = ledger.resolve_hit_batch(
            &[
                HitCandidate {
                    attack_id: cleave,
                    target: boss,
                },
                HitCandidate {
                    attack_id: cleave,
                    target: minion,
                },
            ],
            HitArbitrationPolicy::AllowAllByPriority,
        );
        assert_eq!(tick2.len(), 2);
        assert_eq!(
            tick2[0].outcome,
            HitResolutionOutcome::BlockedByInvulnerability {
                defense_window_id: boss_iframe
            }
        );
        assert!(matches!(
            tick2[1].outcome,
            HitResolutionOutcome::HitLanded {
                damage: 140,
                staggered: true,
                ..
            }
        ));

        // Tick 3: minion is deduplicated; boss still invulnerable
        ledger.advance_ticks(1);
        assert!(matches!(
            ledger.evaluate_hit(cleave, minion).outcome,
            HitResolutionOutcome::DuplicateHitIgnored {
                previous_hit_tick: 2,
                hits_recorded: 1
            }
        ));

        // Tick 4: boss i-frame expired, super armor (threshold 50) broken by poise_damage 60
        let cleanup = ledger.advance_ticks(1);
        assert_eq!(cleanup.expired_defense_windows, 1);
        let boss_hit = ledger.evaluate_hit(cleave, boss);
        assert_eq!(
            boss_hit.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 140,
                poise_damage: 60,
                staggered: true,
                super_armor_absorbed: false,
                super_armor_broken: true,
                combo_stage: 1,
                combo_generation: 0,
            }
        );

        // Multi-stage combo reset allows hitting boss and minion again on stage 2
        let generation = ledger
            .reset_combo_hit_dedup(cleave, 2, 2, Some(180))
            .expect("combo reset");
        assert_eq!(generation, 1);
        ledger.advance_ticks(1);
        let stage2_boss = ledger.evaluate_hit(cleave, boss);
        assert!(matches!(
            stage2_boss.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 180,
                combo_stage: 2,
                combo_generation: 1,
                ..
            }
        ));

        // Advance past recovery + defense end to verify complete auto-cleanup
        let final_cleanup = ledger.advance_ticks(10);
        assert_eq!(final_cleanup.expired_attacks, 1);
        assert_eq!(final_cleanup.expired_defense_windows, 1);
        assert_eq!(ledger.active_attack_count(), 0);
        assert_eq!(ledger.tracked_defender_count(), 0);
        assert!(!COMBAT_HIT_WINDOW_LEDGER_HASH_DOMAIN.is_empty());

        (ledger.state_hash(), ledger.stats())
    };

    let (hash_a, stats_a) = run_scenario();
    let (hash_b, stats_b) = run_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(stats_a, stats_b);
    assert_eq!(stats_a.total_hits_landed, 3);
    assert_eq!(stats_a.total_hits_blocked_invulnerable, 1);
    assert_eq!(stats_a.total_hits_deduplicated, 1);
    assert_eq!(stats_a.total_combo_resets, 1);
}

#[test]
fn combat_hit_window_ledger_priority_arbitration_is_order_independent() {
    let run_order = |reverse: bool| {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let target = CombatEntityId(88);
        let a_low = ledger
            .register_attack(build_attack_spec(1, 10, 30, 40, 10, (0, 3, 1)))
            .expect("low");
        let a_mid = ledger
            .register_attack(build_attack_spec(2, 20, 60, 75, 20, (0, 3, 1)))
            .expect("mid");
        let a_high = ledger
            .register_attack(build_attack_spec(3, 30, 95, 200, 90, (0, 3, 1)))
            .expect("high");

        let mut batch = vec![
            HitCandidate {
                attack_id: a_low,
                target,
            },
            HitCandidate {
                attack_id: a_mid,
                target,
            },
            HitCandidate {
                attack_id: a_high,
                target,
            },
        ];
        if reverse {
            batch.reverse();
        }
        let records =
            ledger.resolve_hit_batch(&batch, HitArbitrationPolicy::HighestPriorityPerTarget);
        (records, ledger.state_hash())
    };

    let (records_fwd, hash_fwd) = run_order(false);
    let (records_rev, hash_rev) = run_order(true);
    assert_eq!(records_fwd, records_rev);
    assert_eq!(hash_fwd, hash_rev);
    assert_eq!(records_fwd[0].attack_id, AttackInstanceId(3));
    assert!(matches!(
        records_fwd[0].outcome,
        HitResolutionOutcome::HitLanded { damage: 200, .. }
    ));
    assert!(matches!(
        records_fwd[1].outcome,
        HitResolutionOutcome::Outprioritized {
            winning_attack_id: AttackInstanceId(3),
            winning_priority: 95
        }
    ));
    assert!(matches!(
        records_fwd[2].outcome,
        HitResolutionOutcome::Outprioritized {
            winning_attack_id: AttackInstanceId(3),
            winning_priority: 95
        }
    ));
}

#[test]
fn combat_hit_window_ledger_pie_participant_rollback_has_zero_leak() {
    let mut ledger = DeterministicCombatHitWindowLedger::default();
    let attack_id = ledger
        .register_attack(build_attack_spec(10, 500, 70, 90, 25, (1, 4, 2)))
        .expect("baseline attack");
    ledger
        .grant_defense_window(CombatEntityId(20), DefenseWindowKind::Invulnerable, 0, 2, 1)
        .expect("baseline iframe");
    ledger.advance_ticks(1);

    let baseline_hash = ledger.state_hash();
    {
        let participant: &mut dyn PieParticipant = &mut ledger;
        assert_eq!(
            participant.participant_name(),
            "deterministic_combat_hit_window_ledger"
        );
        participant.capture_pie_snapshot();
        assert_eq!(participant.state_hash(), baseline_hash);
    }

    // Mutate heavily during PIE session
    let _ = ledger.evaluate_hit(attack_id, CombatEntityId(20));
    let _ = ledger.evaluate_hit(attack_id, CombatEntityId(21));
    let _ = ledger.reset_combo_hit_dedup(attack_id, 2, 3, Some(150));
    let _ = ledger.register_attack(build_attack_spec(30, 501, 99, 300, 100, (0, 2, 1)));
    ledger.advance_ticks(5);
    assert_ne!(ledger.state_hash(), baseline_hash);

    {
        let participant: &mut dyn PieParticipant = &mut ledger;
        participant.reset_pie_state();
        assert_ne!(participant.state_hash(), baseline_hash);
        participant.restore_pie_snapshot();
        assert_eq!(participant.state_hash(), baseline_hash);
    }

    assert_eq!(ledger.current_tick(), 1);
    assert_eq!(ledger.active_attack_count(), 1);
    assert_eq!(ledger.tracked_defender_count(), 1);
    assert_eq!(
        ledger.reset_combo_hit_dedup(AttackInstanceId(9999), 2, 0, None),
        Err(HitWindowLedgerError::UnknownAttack(AttackInstanceId(9999)))
    );
}

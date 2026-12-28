use unbound_engine_core::{
    DETERMINISTIC_STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN, DeterministicStatusEffectStackLedger,
    PieParticipant, StatusApplyOutcome, StatusAuditEvent, StatusDispelOrder, StatusDispelRequest,
    StatusEffectApplyRequest, StatusEffectDefinition, StatusEffectId, StatusEffectLedgerConfig,
    StatusEntityId, StatusStackPolicy, StatusStatChannel,
};

const TAG_POISON: u64 = 1 << 0;
const TAG_BURN: u64 = 1 << 1;
const TAG_BUFF: u64 = 1 << 2;
const DISPEL_MAGIC: u64 = 1 << 0;
const DISPEL_PURGE: u64 = 1 << 1;

const CHANNEL_ATTACK: StatusStatChannel = StatusStatChannel(1);
const CHANNEL_SPEED: StatusStatChannel = StatusStatChannel(2);

fn register_standard_defs(ledger: &mut DeterministicStatusEffectStackLedger) {
    ledger
        .register_definition(StatusEffectDefinition {
            effect_id: StatusEffectId(10),
            max_stacks: 4,
            base_duration_ticks: 10,
            stack_policy: StatusStackPolicy::RefreshDuration,
            tags_mask: TAG_POISON,
            dispellable_mask: DISPEL_MAGIC,
            priority: 20,
            stat_channel: CHANNEL_ATTACK,
            potency_bps_per_stack: -300,
        })
        .expect("register poison");
    ledger
        .register_definition(StatusEffectDefinition {
            effect_id: StatusEffectId(20),
            max_stacks: 3,
            base_duration_ticks: 6,
            stack_policy: StatusStackPolicy::ExtendDuration {
                max_total_duration_ticks: 16,
            },
            tags_mask: TAG_BUFF,
            dispellable_mask: DISPEL_PURGE,
            priority: 50,
            stat_channel: CHANNEL_SPEED,
            potency_bps_per_stack: 750,
        })
        .expect("register haste");
    ledger
        .register_definition(StatusEffectDefinition {
            effect_id: StatusEffectId(30),
            max_stacks: 2,
            base_duration_ticks: 8,
            stack_policy: StatusStackPolicy::IndependentInstances,
            tags_mask: TAG_BURN,
            dispellable_mask: DISPEL_MAGIC | DISPEL_PURGE,
            priority: 35,
            stat_channel: CHANNEL_ATTACK,
            potency_bps_per_stack: -500,
        })
        .expect("register burn");
}

#[test]
fn deterministic_status_effect_stack_ledger_end_to_end_replay_matches_hash() {
    let run_simulation = || {
        let mut ledger =
            DeterministicStatusEffectStackLedger::new(StatusEffectLedgerConfig::default());
        register_standard_defs(&mut ledger);

        let hero = StatusEntityId(100);
        let boss = StatusEntityId(200);

        // Apply poison (refresh), haste (extend), and two independent burns
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: boss,
                effect_id: StatusEffectId(10),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("poison 1");
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: hero,
                effect_id: StatusEffectId(20),
                stacks: 1,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("haste 1");
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: boss,
                effect_id: StatusEffectId(30),
                stacks: 1,
                duration_override_ticks: Some(5),
                potency_bps_override: None,
            })
            .expect("burn 1");
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: boss,
                effect_id: StatusEffectId(30),
                stacks: 1,
                duration_override_ticks: Some(12),
                potency_bps_override: None,
            })
            .expect("burn 2");

        // Verify aggregated modifiers across shared CHANNEL_ATTACK and separate CHANNEL_SPEED
        let summary = ledger.aggregate_entity_modifiers(hero);
        assert_eq!(
            summary.channel_potency_bps.get(&CHANNEL_ATTACK),
            Some(&-1600)
        );
        assert_eq!(summary.channel_potency_bps.get(&CHANNEL_SPEED), Some(&750));
        assert_eq!(summary.active_instance_count, 4);
        assert_eq!(summary.total_stacks, 5);

        // Advance 3 ticks, refresh poison, extend haste, and trigger independent burn eviction
        ledger.advance_ticks(3);
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: boss,
                effect_id: StatusEffectId(10),
                stacks: 3,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("poison refresh");
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: hero,
                effect_id: StatusEffectId(20),
                stacks: 2,
                duration_override_ticks: Some(10),
                potency_bps_override: None,
            })
            .expect("haste extend");
        let evicted = ledger
            .apply_effect(StatusEffectApplyRequest {
                target: hero,
                source: boss,
                effect_id: StatusEffectId(30),
                stacks: 1,
                duration_override_ticks: Some(9),
                potency_bps_override: None,
            })
            .expect("burn 3 evicts burn 1");
        assert!(matches!(
            evicted.outcome,
            StatusApplyOutcome::CreatedWithEviction { .. }
        ));

        // Dispel 1 magic effect (burn priority 35 > poison priority 20)
        let dispel = ledger.dispel_effects(StatusDispelRequest {
            target: hero,
            source: hero,
            dispel_mask: DISPEL_MAGIC,
            required_tags_mask: 0,
            max_dispels: 1,
            order: StatusDispelOrder::HighestPriorityFirst,
        });
        assert_eq!(dispel.removed_instances.len(), 1);
        assert_eq!(ledger.effective_stacks(hero, StatusEffectId(10)), 4);
        assert_eq!(ledger.effective_stacks(hero, StatusEffectId(30)), 1);

        // Advance until all remaining effects expire
        let tick_end = ledger.advance_ticks(20);
        assert_eq!(tick_end.expired_effects, 3);
        assert_eq!(ledger.tracked_entity_count(), 0);

        (ledger.state_hash(), ledger.state_hash_hex(), ledger.stats())
    };

    assert!(!DETERMINISTIC_STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN.is_empty());
    let (h1, hex1, stats1) = run_simulation();
    let (h2, hex2, stats2) = run_simulation();
    assert_eq!(h1, h2);
    assert_eq!(hex1, hex2);
    assert_eq!(stats1, stats2);
    assert_eq!(stats1.total_evicted_for_cap, 1);
    assert_eq!(stats1.total_dispelled_effects, 1);
    assert_eq!(stats1.total_expired_effects, 3);
}

#[test]
fn deterministic_status_effect_stack_ledger_immunity_and_targeted_tag_dispel() {
    let mut ledger = DeterministicStatusEffectStackLedger::default();
    register_standard_defs(&mut ledger);

    let guardian = StatusEntityId(501);
    let enemy = StatusEntityId(502);

    let imm = ledger
        .grant_immunity(guardian, TAG_POISON, Some(4))
        .expect("poison immunity");

    // Poison is blocked; burn is allowed
    let blocked = ledger
        .apply_effect(StatusEffectApplyRequest {
            target: guardian,
            source: enemy,
            effect_id: StatusEffectId(10),
            stacks: 2,
            duration_override_ticks: None,
            potency_bps_override: None,
        })
        .expect("blocked");
    assert_eq!(
        blocked.outcome,
        StatusApplyOutcome::BlockedByImmunity {
            blocked_mask: TAG_POISON
        }
    );

    ledger
        .apply_effect(StatusEffectApplyRequest {
            target: guardian,
            source: enemy,
            effect_id: StatusEffectId(30),
            stacks: 1,
            duration_override_ticks: Some(15),
            potency_bps_override: None,
        })
        .expect("burn allowed");
    ledger
        .apply_effect(StatusEffectApplyRequest {
            target: guardian,
            source: guardian,
            effect_id: StatusEffectId(20),
            stacks: 2,
            duration_override_ticks: Some(15),
            potency_bps_override: None,
        })
        .expect("haste allowed");

    // Dispel only TAG_BUFF via DISPEL_PURGE, leaving burn intact
    let dispel = ledger.dispel_effects(StatusDispelRequest {
        target: guardian,
        source: enemy,
        dispel_mask: DISPEL_PURGE,
        required_tags_mask: TAG_BUFF,
        max_dispels: 4,
        order: StatusDispelOrder::LowestPriorityFirst,
    });
    assert_eq!(dispel.removed_instances.len(), 1);
    assert_eq!(ledger.effective_stacks(guardian, StatusEffectId(20)), 0);
    assert_eq!(ledger.effective_stacks(guardian, StatusEffectId(30)), 1);

    // Revoke immunity early, then poison applies cleanly
    assert!(ledger.revoke_immunity(guardian, imm));
    let applied = ledger
        .apply_effect(StatusEffectApplyRequest {
            target: guardian,
            source: enemy,
            effect_id: StatusEffectId(10),
            stacks: 2,
            duration_override_ticks: None,
            potency_bps_override: None,
        })
        .expect("poison after revoke");
    assert!(matches!(
        applied.outcome,
        StatusApplyOutcome::Created { .. }
    ));
    assert!(ledger.audit_log().iter().any(|rec| matches!(
        rec.event,
        StatusAuditEvent::BlockedByImmunity { target, .. } if target == guardian
    )));
}

#[test]
fn deterministic_status_effect_stack_ledger_pie_rollback_restores_exact_state_and_hash() {
    let mut ledger = DeterministicStatusEffectStackLedger::default();
    register_standard_defs(&mut ledger);

    let player = StatusEntityId(700);
    let enemy = StatusEntityId(701);

    ledger
        .grant_immunity(player, TAG_BURN, Some(10))
        .expect("grant immunity");
    ledger
        .apply_effect(StatusEffectApplyRequest {
            target: player,
            source: enemy,
            effect_id: StatusEffectId(10),
            stacks: 2,
            duration_override_ticks: None,
            potency_bps_override: None,
        })
        .expect("apply poison");
    ledger.advance_ticks(2);

    let baseline_hash = ledger.state_hash();
    let baseline_snapshot = ledger.entity_snapshot(player);

    // Enter PIE: capture snapshot, mutate heavily, reset, and restore
    PieParticipant::capture_pie_snapshot(&mut ledger);
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_hash);

    ledger
        .apply_effect(StatusEffectApplyRequest {
            target: player,
            source: player,
            effect_id: StatusEffectId(20),
            stacks: 3,
            duration_override_ticks: None,
            potency_bps_override: None,
        })
        .expect("pie haste");
    ledger.dispel_effects(StatusDispelRequest {
        target: player,
        source: player,
        dispel_mask: DISPEL_MAGIC,
        required_tags_mask: 0,
        max_dispels: 1,
        order: StatusDispelOrder::HighestPriorityFirst,
    });
    ledger.advance_ticks(15);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_hash);

    PieParticipant::reset_pie_state(&mut ledger);
    assert_eq!(ledger.tracked_entity_count(), 0);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_hash);

    PieParticipant::restore_pie_snapshot(&mut ledger);
    assert_eq!(
        PieParticipant::participant_name(&ledger),
        "deterministic_status_effect_stack_ledger"
    );
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_hash);
    assert_eq!(ledger.entity_snapshot(player), baseline_snapshot);
    assert_eq!(ledger.current_tick(), 2);
}

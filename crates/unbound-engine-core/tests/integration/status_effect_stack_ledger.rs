use std::collections::BTreeSet;

use unbound_engine_core::{
    ApplyOutcome, EffectId, EffectSpec, EffectTagId, ExclusiveGroupId, LedgerConfig,
    PieParticipant, SourceEntityId, StackRefreshPolicy, StatusEffectStackLedger, StatusEvent,
    TargetEntityId,
};

fn tags(ids: &[u32]) -> BTreeSet<EffectTagId> {
    ids.iter().copied().map(EffectTagId).collect()
}

fn make_spec(
    effect_id: u32,
    max_stacks: u16,
    base_duration_ms: u32,
    refresh_policy: StackRefreshPolicy,
    exclusive_group: Option<u16>,
    priority: u16,
    tag_ids: &[u32],
) -> EffectSpec {
    EffectSpec {
        effect_id: EffectId(effect_id),
        max_stacks,
        base_duration_ms,
        refresh_policy,
        exclusive_group: exclusive_group.map(ExclusiveGroupId),
        priority,
        tags: tags(tag_ids),
        dispellable: true,
    }
}

#[test]
fn refresh_duration_policy_stacks_up_to_cap_and_refreshes_timer() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        10,
        3,
        1_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        5,
        &[1],
    )));

    let target = TargetEntityId(100);
    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(10), 2, None),
        ApplyOutcome::Applied { new_stacks: 2 }
    );
    let _ = ledger.tick(600);
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(10)),
        Some(400)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(10), 2, None),
        ApplyOutcome::Applied { new_stacks: 3 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(10)),
        Some(1_000)
    );

    let _ = ledger.tick(700);
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(10)),
        Some(300)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(3), EffectId(10), 1, Some(1_200)),
        ApplyOutcome::Refreshed { stacks: 3 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(10)),
        Some(1_200)
    );
    assert_eq!(ledger.active_stacks(target, EffectId(10)), 3);
}

#[test]
fn extend_duration_policy_accumulates_and_clamps_to_max_duration() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        20,
        5,
        1_000,
        StackRefreshPolicy::ExtendDuration {
            max_duration_ms: 2_500,
        },
        None,
        10,
        &[2],
    )));

    let target = TargetEntityId(7);
    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(20), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(20)),
        Some(1_000)
    );

    let _ = ledger.tick(200);
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(20)),
        Some(800)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(20), 2, Some(1_000)),
        ApplyOutcome::Applied { new_stacks: 3 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(20)),
        Some(1_800)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(20), 5, Some(1_500)),
        ApplyOutcome::Applied { new_stacks: 5 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(20)),
        Some(2_500)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(20), 1, Some(500)),
        ApplyOutcome::Refreshed { stacks: 5 }
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(20)),
        Some(2_500)
    );
}

#[test]
fn independent_instances_expire_individually_and_respect_max_stacks() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        30,
        3,
        1_000,
        StackRefreshPolicy::IndependentInstances,
        None,
        8,
        &[3],
    )));

    let target = TargetEntityId(55);
    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(30), 1, Some(500)),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(30), 1, Some(1_200)),
        ApplyOutcome::Applied { new_stacks: 2 }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(3), EffectId(30), 5, Some(2_000)),
        ApplyOutcome::Applied { new_stacks: 3 }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(4), EffectId(30), 1, Some(2_000)),
        ApplyOutcome::IgnoredAtCap
    );
    assert_eq!(ledger.active_stacks(target, EffectId(30)), 3);

    let events_500 = ledger.tick(500);
    assert_eq!(ledger.active_stacks(target, EffectId(30)), 2);
    assert!(events_500.iter().any(|ev| matches!(
        ev,
        StatusEvent::Expired {
            target: TargetEntityId(55),
            effect_id: EffectId(30),
            expired_stacks: 1,
            instance_seq: 1,
        }
    )));

    let events_700 = ledger.tick(700);
    assert_eq!(ledger.active_stacks(target, EffectId(30)), 1);
    assert!(events_700.iter().any(|ev| matches!(
        ev,
        StatusEvent::Expired {
            target: TargetEntityId(55),
            effect_id: EffectId(30),
            expired_stacks: 1,
            instance_seq: 2,
        }
    )));

    let events_800 = ledger.tick(800);
    assert_eq!(ledger.active_stacks(target, EffectId(30)), 0);
    assert!(events_800.iter().any(|ev| matches!(
        ev,
        StatusEvent::Expired {
            target: TargetEntityId(55),
            effect_id: EffectId(30),
            expired_stacks: 1,
            instance_seq: 3,
        }
    )));
}

#[test]
fn ignore_when_full_does_not_refresh_duration_at_cap() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        40,
        2,
        1_000,
        StackRefreshPolicy::IgnoreWhenFull,
        None,
        5,
        &[4],
    )));

    let target = TargetEntityId(9);
    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(40), 2, None),
        ApplyOutcome::Applied { new_stacks: 2 }
    );
    let _ = ledger.tick(400);
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(40)),
        Some(600)
    );

    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(40), 1, Some(5_000)),
        ApplyOutcome::IgnoredAtCap
    );
    assert_eq!(
        ledger.remaining_duration_ms(target, EffectId(40)),
        Some(600)
    );
    assert!(ledger.pending_events().is_empty());
}

#[test]
fn exclusive_group_arbitrates_strict_higher_priority_only() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        101,
        1,
        2_000,
        StackRefreshPolicy::RefreshDuration,
        Some(7),
        10,
        &[1],
    )));
    assert!(ledger.register_spec(make_spec(
        102,
        1,
        2_000,
        StackRefreshPolicy::RefreshDuration,
        Some(7),
        10,
        &[1],
    )));
    assert!(ledger.register_spec(make_spec(
        103,
        1,
        2_000,
        StackRefreshPolicy::RefreshDuration,
        Some(7),
        5,
        &[1],
    )));
    assert!(ledger.register_spec(make_spec(
        104,
        1,
        2_000,
        StackRefreshPolicy::RefreshDuration,
        Some(7),
        20,
        &[1],
    )));

    let target = TargetEntityId(1);
    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(101), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(102), 1, None),
        ApplyOutcome::BlockedByExclusiveGroup {
            existing_effect: EffectId(101)
        }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(3), EffectId(103), 1, None),
        ApplyOutcome::BlockedByExclusiveGroup {
            existing_effect: EffectId(101)
        }
    );
    assert_eq!(
        ledger.apply(target, SourceEntityId(4), EffectId(104), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(ledger.active_stacks(target, EffectId(101)), 0);
    assert_eq!(ledger.active_stacks(target, EffectId(104)), 1);

    let events = ledger.drain_events();
    assert!(events.iter().any(|ev| matches!(
        ev,
        StatusEvent::ReplacedExclusive {
            target: TargetEntityId(1),
            replaced_effect: EffectId(101),
            replacing_effect: EffectId(104),
            group_id: ExclusiveGroupId(7),
            ..
        }
    )));
}

#[test]
fn immunity_blocks_by_smallest_matching_tag_and_expires_on_tick() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        200,
        1,
        2_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        10,
        &[9, 3, 5],
    )));

    let target = TargetEntityId(42);
    ledger.grant_immunity(target, EffectTagId(9), 1_000);
    ledger.grant_immunity(target, EffectTagId(3), 500);
    assert!(ledger.has_immunity(target, EffectTagId(3)));
    assert_eq!(ledger.immunity_remaining_ms(target, EffectTagId(9)), 1_000);

    assert_eq!(
        ledger.apply(target, SourceEntityId(1), EffectId(200), 1, None),
        ApplyOutcome::BlockedByImmunity {
            tag: EffectTagId(3)
        }
    );

    let events_500 = ledger.tick(500);
    assert!(events_500.iter().any(|ev| matches!(
        ev,
        StatusEvent::ImmunityBlocked {
            target: TargetEntityId(42),
            source: SourceEntityId(1),
            effect_id: EffectId(200),
            tag: EffectTagId(3),
        }
    )));
    assert!(!ledger.has_immunity(target, EffectTagId(3)));
    assert!(ledger.has_immunity(target, EffectTagId(9)));

    assert_eq!(
        ledger.apply(target, SourceEntityId(2), EffectId(200), 1, None),
        ApplyOutcome::BlockedByImmunity {
            tag: EffectTagId(9)
        }
    );

    let _ = ledger.tick(500);
    assert!(!ledger.has_immunity(target, EffectTagId(9)));
    assert_eq!(
        ledger.apply(target, SourceEntityId(3), EffectId(200), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
}

#[test]
fn dispel_respects_dispellable_flag_and_deterministic_priority_order() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    let mut undispellable = make_spec(
        301,
        1,
        5_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        100,
        &[10],
    );
    undispellable.dispellable = false;
    assert!(ledger.register_spec(undispellable));
    assert!(ledger.register_spec(make_spec(
        302,
        1,
        5_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        50,
        &[10],
    )));
    assert!(ledger.register_spec(make_spec(
        303,
        1,
        5_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        50,
        &[10],
    )));
    assert!(ledger.register_spec(make_spec(
        304,
        1,
        5_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        80,
        &[10],
    )));

    let target = TargetEntityId(8);
    let _ = ledger.apply(target, SourceEntityId(1), EffectId(301), 1, None);
    let _ = ledger.apply(target, SourceEntityId(1), EffectId(303), 1, None);
    let _ = ledger.apply(target, SourceEntityId(1), EffectId(302), 1, None);
    let _ = ledger.apply(target, SourceEntityId(1), EffectId(304), 1, None);

    let removed = ledger.dispel_by_tag(target, EffectTagId(10), 2);
    assert_eq!(removed, vec![EffectId(304), EffectId(302)]);
    assert_eq!(ledger.active_stacks(target, EffectId(301)), 1);
    assert_eq!(ledger.active_stacks(target, EffectId(303)), 1);

    let removed_rest = ledger.dispel_by_tag(target, EffectTagId(10), 10);
    assert_eq!(removed_rest, vec![EffectId(303)]);
    assert_eq!(ledger.active_stacks(target, EffectId(301)), 1);
}

#[test]
fn same_tick_expiration_is_sorted_by_target_priority_effect_and_seq() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        1,
        4,
        1_000,
        StackRefreshPolicy::IndependentInstances,
        None,
        20,
        &[],
    )));
    assert!(ledger.register_spec(make_spec(
        2,
        4,
        1_000,
        StackRefreshPolicy::IndependentInstances,
        None,
        50,
        &[],
    )));
    assert!(ledger.register_spec(make_spec(
        3,
        4,
        1_000,
        StackRefreshPolicy::IndependentInstances,
        None,
        20,
        &[],
    )));

    let _ = ledger.apply(TargetEntityId(20), SourceEntityId(1), EffectId(3), 1, None);
    let _ = ledger.apply(TargetEntityId(20), SourceEntityId(1), EffectId(1), 1, None);
    let _ = ledger.apply(TargetEntityId(10), SourceEntityId(1), EffectId(1), 1, None);
    let _ = ledger.apply(TargetEntityId(10), SourceEntityId(1), EffectId(2), 1, None);
    let _ = ledger.apply(TargetEntityId(10), SourceEntityId(2), EffectId(1), 1, None);
    let _ = ledger.drain_events();

    let expired = ledger.tick(1_000);
    let keys: Vec<(u64, u32, u64)> = expired
        .into_iter()
        .map(|ev| match ev {
            StatusEvent::Expired {
                target,
                effect_id,
                instance_seq,
                ..
            } => (target.0, effect_id.0, instance_seq),
            other => panic!("unexpected event: {other:?}"),
        })
        .collect();

    assert_eq!(
        keys,
        vec![(10, 2, 4), (10, 1, 3), (10, 1, 5), (20, 1, 2), (20, 3, 1),]
    );
}

#[test]
fn capacity_limits_protect_entities_and_per_entity_instances() {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig {
        max_entities: 2,
        max_instances_per_entity: 2,
        max_registered_specs: 4,
        max_immunities_per_entity: 1,
    });
    assert!(ledger.register_spec(make_spec(
        1,
        4,
        1_000,
        StackRefreshPolicy::IndependentInstances,
        None,
        10,
        &[],
    )));

    assert_eq!(
        ledger.apply(TargetEntityId(1), SourceEntityId(1), EffectId(1), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(
        ledger.apply(TargetEntityId(1), SourceEntityId(1), EffectId(1), 1, None),
        ApplyOutcome::Applied { new_stacks: 2 }
    );
    assert_eq!(
        ledger.apply(TargetEntityId(1), SourceEntityId(1), EffectId(1), 1, None),
        ApplyOutcome::CapacityExceeded
    );

    assert_eq!(
        ledger.apply(TargetEntityId(2), SourceEntityId(1), EffectId(1), 1, None),
        ApplyOutcome::Applied { new_stacks: 1 }
    );
    assert_eq!(
        ledger.apply(TargetEntityId(3), SourceEntityId(1), EffectId(1), 1, None),
        ApplyOutcome::CapacityExceeded
    );
    assert_eq!(
        ledger.apply(TargetEntityId(1), SourceEntityId(1), EffectId(999), 1, None),
        ApplyOutcome::UnknownEffect
    );
    assert_eq!(ledger.tracked_entity_count(), 2);
}

fn run_deterministic_scenario() -> ([u8; 32], Vec<StatusEvent>) {
    let mut ledger = StatusEffectStackLedger::new(LedgerConfig::default());
    assert!(ledger.register_spec(make_spec(
        1,
        5,
        1_000,
        StackRefreshPolicy::RefreshDuration,
        Some(1),
        10,
        &[10, 20],
    )));
    assert!(ledger.register_spec(make_spec(
        2,
        3,
        1_500,
        StackRefreshPolicy::ExtendDuration {
            max_duration_ms: 4_000,
        },
        Some(1),
        25,
        &[20],
    )));
    assert!(ledger.register_spec(make_spec(
        3,
        4,
        800,
        StackRefreshPolicy::IndependentInstances,
        None,
        15,
        &[30],
    )));

    ledger.grant_immunity(TargetEntityId(2), EffectTagId(10), 600);
    let _ = ledger.apply(TargetEntityId(1), SourceEntityId(10), EffectId(1), 2, None);
    let _ = ledger.apply(TargetEntityId(2), SourceEntityId(10), EffectId(1), 1, None);
    let _ = ledger.apply(TargetEntityId(1), SourceEntityId(11), EffectId(2), 1, None);
    let _ = ledger.apply(TargetEntityId(3), SourceEntityId(12), EffectId(3), 1, None);
    let _ = ledger.apply(
        TargetEntityId(3),
        SourceEntityId(13),
        EffectId(3),
        1,
        Some(1_200),
    );

    let mut all_events = Vec::new();
    all_events.extend(ledger.tick(400));
    let _ = ledger.dispel_by_tag(TargetEntityId(1), EffectTagId(20), 1);
    all_events.extend(ledger.tick(500));
    all_events.extend(ledger.tick(400));
    (ledger.state_hash(), all_events)
}

#[test]
fn replay_determinism_and_pie_zero_leak_rollback() {
    let (hash_a, events_a) = run_deterministic_scenario();
    let (hash_b, events_b) = run_deterministic_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(events_a, events_b);

    let cfg = LedgerConfig::default();
    let fresh_hash = StatusEffectStackLedger::new(cfg).state_hash();

    let mut ledger = StatusEffectStackLedger::new(cfg);
    assert!(ledger.register_spec(make_spec(
        1,
        3,
        1_000,
        StackRefreshPolicy::RefreshDuration,
        None,
        10,
        &[1],
    )));
    let pre_pie_hash = ledger.state_hash();
    assert_ne!(pre_pie_hash, fresh_hash);

    ledger.capture_pie_snapshot();
    ledger.grant_immunity(TargetEntityId(5), EffectTagId(99), 5_000);
    let _ = ledger.apply(TargetEntityId(1), SourceEntityId(2), EffectId(1), 2, None);
    assert_ne!(ledger.state_hash(), pre_pie_hash);

    ledger.reset_pie_state();
    assert_eq!(ledger.state_hash(), fresh_hash);
    assert_eq!(ledger.tracked_entity_count(), 0);
    assert_eq!(ledger.registered_spec_count(), 0);
    assert!(ledger.pending_events().is_empty());

    ledger.restore_pie_snapshot();
    assert_eq!(ledger.participant_name(), "status_effect_stack_ledger");
    assert_eq!(ledger.state_hash(), pre_pie_hash);
    assert_eq!(ledger.state_hash_hex().len(), 64);

    ledger.reset_for_pie();
    assert_eq!(ledger.state_hash(), fresh_hash);
}

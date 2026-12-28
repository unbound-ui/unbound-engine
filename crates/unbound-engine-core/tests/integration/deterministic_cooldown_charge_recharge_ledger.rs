use unbound_engine_core::{
    CHARGE_LEDGER_HASTE_BPS_BASE, CHARGE_LEDGER_MAX_HASTE_BPS, ChargeAbilityId, ChargeEntityId,
    ChargeRechargeEventKind, ChargeRechargeLedgerConfig, ChargeRechargeLedgerError, ChargeSlotKey,
    ChargeSlotSpec, DeterministicCooldownChargeRechargeLedger, PieParticipant,
};

fn slot_key(entity: u64, ability: u32) -> ChargeSlotKey {
    ChargeSlotKey::new(ChargeEntityId(entity), ChargeAbilityId(ability))
}

#[test]
fn deterministic_cooldown_charge_recharge_ledger_multi_entity_haste_and_freeze_flow() {
    let mut ledger = DeterministicCooldownChargeRechargeLedger::default();
    let hero_dash = slot_key(100, 1);
    let hero_blink = slot_key(100, 2);
    let boss_slam = slot_key(200, 1);

    ledger
        .register_slot(
            hero_dash,
            ChargeSlotSpec {
                max_charges: 3,
                initial_charges: 3,
                recharge_ticks_per_charge: 10,
                haste_bps: CHARGE_LEDGER_HASTE_BPS_BASE,
                frozen: false,
            },
        )
        .expect("register hero_dash");
    ledger
        .register_slot(
            hero_blink,
            ChargeSlotSpec {
                max_charges: 2,
                initial_charges: 1,
                recharge_ticks_per_charge: 20,
                haste_bps: 20_000, // 2.0x haste
                frozen: false,
            },
        )
        .expect("register hero_blink");
    ledger
        .register_slot(
            boss_slam,
            ChargeSlotSpec {
                max_charges: 2,
                initial_charges: 0,
                recharge_ticks_per_charge: 15,
                haste_bps: 5_000, // 0.5x haste
                frozen: true,
            },
        )
        .expect("register boss_slam");

    assert_eq!(ledger.slot_count(), 3);
    assert_eq!(ledger.frozen_slot_count(), 1);
    assert_eq!(ledger.entity_slots(ChargeEntityId(100)).len(), 2);

    // Consume all hero_dash charges -> triggers ChargeDepleted
    let depleted = ledger.consume_charges(hero_dash, 3).expect("consume 3");
    assert!(depleted.depleted);
    assert_eq!(depleted.remaining_charges, 0);
    assert_eq!(
        ledger.consume_charges(hero_dash, 1),
        Err(ChargeRechargeLedgerError::InsufficientCharges {
            key: hero_dash,
            requested: 1,
            available: 0,
        })
    );

    // Advance 10 ticks:
    // - hero_dash gains 1 charge (10 ticks @ 1.0x)
    // - hero_blink gains 1 charge (10 ticks @ 2.0x = 20 base ticks -> full)
    // - boss_slam frozen -> 0 gain
    let report = ledger.advance_ticks(10);
    assert_eq!(report.from_tick, 0);
    assert_eq!(report.to_tick, 10);
    assert_eq!(report.slots_recharged, 2);
    assert_eq!(report.total_charges_gained, 2);
    assert_eq!(report.events.len(), 2);
    assert_eq!(report.events[0].key, hero_dash);
    assert_eq!(report.events[1].key, hero_blink);
    assert_eq!(ledger.slot(boss_slam).expect("boss").current_charges, 0);

    // Unfreeze boss_slam and boost haste to 1.5x
    assert!(ledger.unfreeze_slot(boss_slam).expect("unfreeze"));
    assert_eq!(ledger.frozen_slot_count(), 0);
    ledger
        .set_haste_bps(boss_slam, 15_000)
        .expect("set haste 1.5x");

    // Advance 10 ticks: boss_slam gets 10 * 1.5 = 15 base ticks -> 1 charge
    let report2 = ledger.advance_ticks(10);
    assert_eq!(ledger.slot(boss_slam).expect("boss").current_charges, 1);
    assert!(report2.events.iter().any(|e| {
        e.key == boss_slam
            && matches!(
                e.kind,
                ChargeRechargeEventKind::ChargeRecharged {
                    gained: 1,
                    current_charges: 1,
                    max_charges: 2,
                }
            )
    }));

    // Instant cooldown reduction and direct charge grant
    let cdr = ledger
        .reduce_cooldown_ticks(boss_slam, 20)
        .expect("instant cdr");
    assert_eq!(cdr.charges_gained, 1);
    assert_eq!(cdr.current_charges, 2);

    let granted = ledger.grant_charges(hero_dash, 5).expect("grant charges");
    assert_eq!(granted, 1);
    assert!(ledger.slot(hero_dash).expect("hero_dash").is_full());

    // Remove entity cleans up both hero slots
    let removed = ledger.remove_entity(ChargeEntityId(100));
    assert_eq!(removed, 2);
    assert_eq!(ledger.slot_count(), 1);
}

#[test]
fn deterministic_cooldown_charge_recharge_ledger_event_history_cap_and_saturation() {
    let mut ledger = DeterministicCooldownChargeRechargeLedger::new(ChargeRechargeLedgerConfig {
        max_slots: 4,
        max_event_history: 3,
    });
    let s = slot_key(7, 1);
    ledger
        .register_slot(
            s,
            ChargeSlotSpec {
                max_charges: 2,
                initial_charges: 0,
                recharge_ticks_per_charge: 1,
                haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS,
                frozen: false,
            },
        )
        .expect("register");

    for _ in 0..5 {
        ledger.advance_ticks(1);
        ledger.consume_charges(s, 2).expect("consume");
    }

    assert_eq!(ledger.event_history().len(), 3);
    let seqs: Vec<u64> = ledger.event_history().iter().map(|e| e.sequence).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));

    // Saturation check: advancing u64::MAX must not panic or overflow
    let _ = ledger.advance_ticks(u64::MAX);
    assert_eq!(ledger.current_tick(), u64::MAX);
    assert!(ledger.slot(s).expect("slot").is_full());
}

#[test]
fn deterministic_cooldown_charge_recharge_ledger_pie_rollback_restores_exact_state_and_digest() {
    let mut ledger = DeterministicCooldownChargeRechargeLedger::default();
    let k1 = slot_key(500, 1);
    let k2 = slot_key(500, 2);

    ledger
        .register_slot(
            k1,
            ChargeSlotSpec {
                max_charges: 3,
                initial_charges: 2,
                recharge_ticks_per_charge: 12,
                haste_bps: 12_500,
                frozen: false,
            },
        )
        .expect("register k1");
    ledger
        .register_slot(
            k2,
            ChargeSlotSpec {
                max_charges: 2,
                initial_charges: 1,
                recharge_ticks_per_charge: 8,
                haste_bps: 10_000,
                frozen: true,
            },
        )
        .expect("register k2");

    ledger.consume_charges(k1, 1).expect("consume k1");
    ledger.advance_ticks(5);

    let baseline_digest = ledger.state_digest();
    let baseline_k1 = *ledger.slot(k1).expect("k1");
    let baseline_k2 = *ledger.slot(k2).expect("k2");
    let baseline_stats = ledger.stats();

    // Enter PIE: capture snapshot, mutate heavily, reset, and restore
    PieParticipant::capture_pie_snapshot(&mut ledger);
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_digest);

    ledger.unfreeze_slot(k2).expect("unfreeze k2");
    ledger.consume_charges(k1, 1).expect("consume k1 in pie");
    ledger.reduce_cooldown_ticks(k2, 8).expect("cdr k2 in pie");
    ledger.advance_ticks(30);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_digest);

    PieParticipant::reset_pie_state(&mut ledger);
    assert_eq!(ledger.slot_count(), 0);
    assert_eq!(ledger.frozen_slot_count(), 0);
    assert_eq!(ledger.current_tick(), 0);
    assert_ne!(PieParticipant::state_hash(&ledger), baseline_digest);

    PieParticipant::restore_pie_snapshot(&mut ledger);
    assert_eq!(
        PieParticipant::participant_name(&ledger),
        "deterministic_cooldown_charge_recharge_ledger"
    );
    assert_eq!(PieParticipant::state_hash(&ledger), baseline_digest);
    assert_eq!(ledger.state_digest(), baseline_digest);
    assert_eq!(ledger.slot(k1), Some(&baseline_k1));
    assert_eq!(ledger.slot(k2), Some(&baseline_k2));
    assert_eq!(ledger.stats(), baseline_stats);
    assert_eq!(ledger.current_tick(), 5);
}

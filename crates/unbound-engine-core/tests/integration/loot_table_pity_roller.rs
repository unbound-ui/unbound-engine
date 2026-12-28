use std::collections::BTreeMap;

use unbound_engine_core::{
    LOOT_TABLE_PITY_ROLLER_HASH_DOMAIN, LootEntrySpec, LootItemId, LootRarityTier, LootRollError,
    LootTableId, LootTablePityRoller, PieParticipant, PityRuleConfig,
};

fn build_gacha_entries() -> Vec<LootEntrySpec> {
    vec![
        LootEntrySpec {
            item_id: LootItemId(100),
            rarity: LootRarityTier::Common,
            base_weight: 800,
            max_bag_stock: 3,
            min_qty: 1,
            max_qty: 5,
        },
        LootEntrySpec {
            item_id: LootItemId(200),
            rarity: LootRarityTier::Uncommon,
            base_weight: 150,
            max_bag_stock: 2,
            min_qty: 1,
            max_qty: 2,
        },
        LootEntrySpec {
            item_id: LootItemId(300),
            rarity: LootRarityTier::Epic,
            base_weight: 40,
            max_bag_stock: 1,
            min_qty: 1,
            max_qty: 1,
        },
        LootEntrySpec {
            item_id: LootItemId(400),
            rarity: LootRarityTier::Legendary,
            base_weight: 10,
            max_bag_stock: 1,
            min_qty: 1,
            max_qty: 1,
        },
    ]
}

#[test]
fn hard_pity_guarantees_target_rarity_and_resets_miss_streak() {
    let mut roller = LootTablePityRoller::new(0xA5A5_5A5A);
    let table = LootTableId(1);
    roller
        .register_table(
            table,
            vec![
                LootEntrySpec {
                    item_id: LootItemId(1),
                    rarity: LootRarityTier::Common,
                    base_weight: 1_000_000,
                    max_bag_stock: 100,
                    min_qty: 2,
                    max_qty: 2,
                },
                LootEntrySpec {
                    item_id: LootItemId(2),
                    rarity: LootRarityTier::Epic,
                    base_weight: 1,
                    max_bag_stock: 10,
                    min_qty: 1,
                    max_qty: 1,
                },
                LootEntrySpec {
                    item_id: LootItemId(3),
                    rarity: LootRarityTier::Legendary,
                    base_weight: 1,
                    max_bag_stock: 10,
                    min_qty: 1,
                    max_qty: 1,
                },
            ],
            PityRuleConfig {
                target_min_rarity: LootRarityTier::Epic,
                soft_pity_threshold: 2,
                hard_pity_threshold: 3,
                soft_pity_weight_bonus_per_miss: 0,
                use_knockout_bag: false,
            },
        )
        .expect("register hard pity table");

    let first = roller.roll_once(table).expect("roll 1");
    assert_eq!(first.roll_seq, 1);
    assert_eq!(first.rarity, LootRarityTier::Common);
    assert_eq!(first.quantity, 2);
    assert!(!first.triggered_hard_pity);
    assert_eq!(first.miss_streak_after, 1);
    assert_eq!(roller.miss_streak(table), Some(1));

    let second = roller.roll_once(table).expect("roll 2");
    assert_eq!(second.rarity, LootRarityTier::Common);
    assert!(!second.triggered_hard_pity);
    assert_eq!(second.miss_streak_after, 2);

    let third = roller.roll_once(table).expect("roll 3");
    assert_eq!(third.rarity, LootRarityTier::Common);
    assert!(!third.triggered_hard_pity);
    assert_eq!(third.miss_streak_after, 3);

    let fourth = roller.roll_once(table).expect("roll 4 triggers hard pity");
    assert_eq!(fourth.roll_seq, 4);
    assert!(fourth.triggered_hard_pity);
    assert!(fourth.rarity >= LootRarityTier::Epic);
    assert_eq!(fourth.miss_streak_after, 0);
    assert_eq!(roller.miss_streak(table), Some(0));
}

#[test]
fn soft_pity_increases_high_rarity_rate_deterministically() {
    let mut no_soft_pity = LootTablePityRoller::new(0xCAFE_BABE);
    let mut with_soft_pity = LootTablePityRoller::new(0xCAFE_BABE);
    let table = LootTableId(7);

    let entries = vec![
        LootEntrySpec {
            item_id: LootItemId(10),
            rarity: LootRarityTier::Common,
            base_weight: 950,
            max_bag_stock: 1,
            min_qty: 1,
            max_qty: 1,
        },
        LootEntrySpec {
            item_id: LootItemId(20),
            rarity: LootRarityTier::Legendary,
            base_weight: 10,
            max_bag_stock: 1,
            min_qty: 1,
            max_qty: 1,
        },
    ];

    no_soft_pity
        .register_table(
            table,
            entries.clone(),
            PityRuleConfig {
                target_min_rarity: LootRarityTier::Legendary,
                soft_pity_threshold: 2,
                hard_pity_threshold: 0,
                soft_pity_weight_bonus_per_miss: 0,
                use_knockout_bag: false,
            },
        )
        .expect("register baseline");

    with_soft_pity
        .register_table(
            table,
            entries,
            PityRuleConfig {
                target_min_rarity: LootRarityTier::Legendary,
                soft_pity_threshold: 2,
                hard_pity_threshold: 0,
                soft_pity_weight_bonus_per_miss: 500,
                use_knockout_bag: false,
            },
        )
        .expect("register soft pity");

    let base_hits = no_soft_pity
        .roll_batch(table, 400)
        .expect("baseline batch")
        .into_iter()
        .filter(|o| o.rarity == LootRarityTier::Legendary)
        .count();

    let soft_hits = with_soft_pity
        .roll_batch(table, 400)
        .expect("soft pity batch")
        .into_iter()
        .filter(|o| o.rarity == LootRarityTier::Legendary)
        .count();

    assert!(
        soft_hits > base_hits,
        "expected soft pity hits ({soft_hits}) > baseline hits ({base_hits})"
    );
}

#[test]
fn knockout_bag_exhausts_exact_stock_then_auto_refills_and_supports_manual_refill() {
    let mut roller = LootTablePityRoller::new(0x1357_2468);
    let table = LootTableId(2);
    roller
        .register_table(
            table,
            vec![
                LootEntrySpec {
                    item_id: LootItemId(1),
                    rarity: LootRarityTier::Common,
                    base_weight: 50,
                    max_bag_stock: 2,
                    min_qty: 1,
                    max_qty: 1,
                },
                LootEntrySpec {
                    item_id: LootItemId(2),
                    rarity: LootRarityTier::Uncommon,
                    base_weight: 50,
                    max_bag_stock: 1,
                    min_qty: 1,
                    max_qty: 1,
                },
                LootEntrySpec {
                    item_id: LootItemId(3),
                    rarity: LootRarityTier::Rare,
                    base_weight: 50,
                    max_bag_stock: 2,
                    min_qty: 1,
                    max_qty: 1,
                },
            ],
            PityRuleConfig {
                target_min_rarity: LootRarityTier::Rare,
                soft_pity_threshold: 0,
                hard_pity_threshold: 0,
                soft_pity_weight_bonus_per_miss: 0,
                use_knockout_bag: true,
            },
        )
        .expect("register bag table");

    let first_cycle = roller.roll_batch(table, 5).expect("full bag cycle");
    let mut counts: BTreeMap<LootItemId, u32> = BTreeMap::new();
    for outcome in &first_cycle {
        *counts.entry(outcome.item_id).or_insert(0) += 1;
    }
    assert_eq!(counts.get(&LootItemId(1)), Some(&2));
    assert_eq!(counts.get(&LootItemId(2)), Some(&1));
    assert_eq!(counts.get(&LootItemId(3)), Some(&2));
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(1)), Some(0));
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(2)), Some(0));
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(3)), Some(0));

    let next_after_empty = roller.roll_once(table).expect("auto refill on empty bag");
    let remaining_total: u32 = [LootItemId(1), LootItemId(2), LootItemId(3)]
        .into_iter()
        .filter_map(|id| roller.remaining_bag_stock(table, id))
        .sum();
    assert_eq!(remaining_total, 4);
    assert_eq!(next_after_empty.roll_seq, 6);

    roller.refill_bag(table).expect("manual refill");
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(1)), Some(2));
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(2)), Some(1));
    assert_eq!(roller.remaining_bag_stock(table, LootItemId(3)), Some(2));
}

#[test]
fn permutation_invariance_batch_equivalence_and_remove_table() {
    let entries_a = build_gacha_entries();
    let entries_b = vec![
        entries_a[3].clone(),
        entries_a[1].clone(),
        entries_a[0].clone(),
        entries_a[2].clone(),
    ];
    let pity = PityRuleConfig {
        target_min_rarity: LootRarityTier::Epic,
        soft_pity_threshold: 3,
        hard_pity_threshold: 6,
        soft_pity_weight_bonus_per_miss: 120,
        use_knockout_bag: true,
    };

    let mut roller_a = LootTablePityRoller::new(0xFACE_FEED);
    let mut roller_b = LootTablePityRoller::new(0xFACE_FEED);
    roller_a
        .register_table(LootTableId(11), entries_a, pity.clone())
        .expect("a");
    roller_b
        .register_table(LootTableId(11), entries_b, pity)
        .expect("b");

    assert_eq!(roller_a.state_hash(), roller_b.state_hash());

    let batch_a = roller_a.roll_batch(LootTableId(11), 50).expect("batch a");
    let mut single_b = Vec::with_capacity(50);
    for _ in 0..50 {
        single_b.push(roller_b.roll_once(LootTableId(11)).expect("single b"));
    }
    assert_eq!(batch_a, single_b);
    assert_eq!(roller_a.state_hash(), roller_b.state_hash());

    assert!(roller_a.remove_table(LootTableId(11)));
    assert!(!roller_a.remove_table(LootTableId(11)));
    assert_eq!(
        roller_a.roll_once(LootTableId(11)),
        Err(LootRollError::TableNotFound {
            table_id: LootTableId(11)
        })
    );
    assert_eq!(
        roller_a.refill_bag(LootTableId(11)),
        Err(LootRollError::TableNotFound {
            table_id: LootTableId(11)
        })
    );
}

#[test]
fn state_hash_domain_isolation_and_pie_zero_leak_roundtrip() {
    assert_eq!(
        LOOT_TABLE_PITY_ROLLER_HASH_DOMAIN,
        b"unbound.core.loot_table_pity_roller.v1"
    );

    const SEED: u64 = 0xDEAD_BEEF_1234_5678;
    let fresh = LootTablePityRoller::new(SEED);
    let fresh_hash = fresh.state_hash();
    assert_eq!(fresh.state_hash_hex().len(), 64);

    let mut roller = LootTablePityRoller::new(SEED);
    assert_eq!(roller.participant_name(), "loot_table_pity_roller");
    assert_eq!(roller.state_hash(), fresh_hash);

    let pity = PityRuleConfig {
        target_min_rarity: LootRarityTier::Epic,
        soft_pity_threshold: 2,
        hard_pity_threshold: 5,
        soft_pity_weight_bonus_per_miss: 80,
        use_knockout_bag: true,
    };
    roller
        .register_table(LootTableId(1), build_gacha_entries(), pity)
        .expect("register");
    let _ = roller.roll_batch(LootTableId(1), 7).expect("pre-pie rolls");

    let pre_pie_hash = roller.state_hash();
    assert_ne!(pre_pie_hash, fresh_hash);

    roller.capture_pie_snapshot();
    let _ = roller
        .roll_batch(LootTableId(1), 15)
        .expect("during-pie rolls");
    assert_ne!(roller.state_hash(), pre_pie_hash);

    roller.reset_pie_state();
    assert!(roller.is_empty());
    assert_eq!(roller.roll_seq(), 0);
    assert_eq!(roller.state_hash(), fresh_hash);

    roller.restore_pie_snapshot();
    assert_eq!(roller.table_count(), 1);
    assert_eq!(roller.roll_seq(), 7);
    assert_eq!(roller.state_hash(), pre_pie_hash);

    roller.reset_for_pie();
    assert!(roller.is_empty());
    assert_eq!(roller.roll_seq(), 0);
    assert_eq!(roller.state_hash(), fresh_hash);
}

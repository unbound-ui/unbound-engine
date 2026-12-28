use std::collections::BTreeMap;
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const LOOT_TABLE_PITY_ROLLER_HASH_DOMAIN: &[u8] = b"unbound.core.loot_table_pity_roller.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LootTableId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LootItemId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LootRarityTier {
    Common,
    Uncommon,
    Rare,
    Epic,
    Legendary,
}

impl LootRarityTier {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Common => 0,
            Self::Uncommon => 1,
            Self::Rare => 2,
            Self::Epic => 3,
            Self::Legendary => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LootEntrySpec {
    pub item_id: LootItemId,
    pub rarity: LootRarityTier,
    pub base_weight: u32,
    pub max_bag_stock: u32,
    pub min_qty: u32,
    pub max_qty: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PityRuleConfig {
    pub target_min_rarity: LootRarityTier,
    pub soft_pity_threshold: u32,
    pub hard_pity_threshold: u32,
    pub soft_pity_weight_bonus_per_miss: u32,
    pub use_knockout_bag: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LootRollOutcome {
    pub table_id: LootTableId,
    pub roll_seq: u64,
    pub item_id: LootItemId,
    pub rarity: LootRarityTier,
    pub quantity: u32,
    pub triggered_hard_pity: bool,
    pub miss_streak_after: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LootRollError {
    TableNotFound {
        table_id: LootTableId,
    },
    EmptyTable {
        table_id: LootTableId,
    },
    DuplicateItemId {
        table_id: LootTableId,
        item_id: LootItemId,
    },
    InvalidQuantityRange {
        item_id: LootItemId,
        min_qty: u32,
        max_qty: u32,
    },
    InvalidPityConfig {
        soft_pity_threshold: u32,
        hard_pity_threshold: u32,
    },
    NoPityTargetEntries {
        table_id: LootTableId,
        target_min_rarity: LootRarityTier,
    },
    EmptyWeightPool {
        table_id: LootTableId,
    },
}

impl fmt::Display for LootRollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TableNotFound { table_id } => {
                write!(f, "loot table {} not found", table_id.0)
            }
            Self::EmptyTable { table_id } => {
                write!(f, "loot table {} cannot be empty", table_id.0)
            }
            Self::DuplicateItemId { table_id, item_id } => {
                write!(
                    f,
                    "duplicate loot item {} in table {}",
                    item_id.0, table_id.0
                )
            }
            Self::InvalidQuantityRange {
                item_id,
                min_qty,
                max_qty,
            } => {
                write!(
                    f,
                    "invalid quantity range for item {}: min_qty ({min_qty}) > max_qty ({max_qty})",
                    item_id.0
                )
            }
            Self::InvalidPityConfig {
                soft_pity_threshold,
                hard_pity_threshold,
            } => {
                write!(
                    f,
                    "invalid pity config: soft_pity_threshold ({soft_pity_threshold}) > hard_pity_threshold ({hard_pity_threshold})"
                )
            }
            Self::NoPityTargetEntries {
                table_id,
                target_min_rarity,
            } => {
                write!(
                    f,
                    "loot table {} has hard pity enabled but no entries at or above {:?}",
                    table_id.0, target_min_rarity
                )
            }
            Self::EmptyWeightPool { table_id } => {
                write!(
                    f,
                    "loot table {} has zero total candidate weight",
                    table_id.0
                )
            }
        }
    }
}

impl std::error::Error for LootRollError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LootEntryRuntime {
    spec: LootEntrySpec,
    remaining_stock: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LootTableRuntime {
    pity: PityRuleConfig,
    entries: BTreeMap<LootItemId, LootEntryRuntime>,
    miss_streak: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LootRollerPieSnapshot {
    prng_state: u64,
    roll_seq: u64,
    tables: BTreeMap<LootTableId, LootTableRuntime>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LootTablePityRoller {
    initial_seed: u64,
    prng_state: u64,
    roll_seq: u64,
    tables: BTreeMap<LootTableId, LootTableRuntime>,
    pie_snapshot: Option<LootRollerPieSnapshot>,
}

fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn next_u128(state: &mut u64) -> u128 {
    let hi = u128::from(splitmix64_next(state));
    let lo = u128::from(splitmix64_next(state));
    (hi << 64) | lo
}

fn effective_entry_weight(
    entry: &LootEntryRuntime,
    pity: &PityRuleConfig,
    miss_streak: u32,
    hard_pity_only: bool,
) -> u128 {
    if hard_pity_only && entry.spec.rarity < pity.target_min_rarity {
        return 0;
    }
    if pity.use_knockout_bag && entry.remaining_stock == 0 {
        return 0;
    }

    let base = u128::from(entry.spec.base_weight);
    if entry.spec.rarity < pity.target_min_rarity || pity.soft_pity_weight_bonus_per_miss == 0 {
        return base;
    }

    let bonus_steps = if pity.soft_pity_threshold == 0 {
        u128::from(miss_streak)
    } else if miss_streak >= pity.soft_pity_threshold {
        u128::from(miss_streak.saturating_sub(pity.soft_pity_threshold)).saturating_add(1)
    } else {
        0
    };

    let bonus = bonus_steps.saturating_mul(u128::from(pity.soft_pity_weight_bonus_per_miss));
    base.saturating_add(bonus)
}

fn collect_candidates(
    table: &LootTableRuntime,
    hard_pity_only: bool,
) -> (Vec<(LootItemId, u128)>, u128) {
    let mut candidates = Vec::with_capacity(table.entries.len());
    let mut total_weight = 0_u128;

    for (&item_id, entry) in &table.entries {
        let weight = effective_entry_weight(entry, &table.pity, table.miss_streak, hard_pity_only);
        if weight > 0 {
            candidates.push((item_id, weight));
            total_weight = total_weight.saturating_add(weight);
        }
    }

    (candidates, total_weight)
}

fn refill_table_bag(table: &mut LootTableRuntime) {
    for entry in table.entries.values_mut() {
        entry.remaining_stock = entry.spec.max_bag_stock;
    }
}

impl LootTablePityRoller {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            initial_seed: seed,
            prng_state: seed,
            roll_seq: 0,
            tables: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn register_table(
        &mut self,
        table_id: LootTableId,
        entries: Vec<LootEntrySpec>,
        pity: PityRuleConfig,
    ) -> Result<(), LootRollError> {
        if entries.is_empty() {
            return Err(LootRollError::EmptyTable { table_id });
        }

        if pity.hard_pity_threshold > 0 && pity.soft_pity_threshold > pity.hard_pity_threshold {
            return Err(LootRollError::InvalidPityConfig {
                soft_pity_threshold: pity.soft_pity_threshold,
                hard_pity_threshold: pity.hard_pity_threshold,
            });
        }

        let mut normalized = BTreeMap::new();
        let mut has_pity_target = false;

        for spec in entries {
            if spec.min_qty > spec.max_qty {
                return Err(LootRollError::InvalidQuantityRange {
                    item_id: spec.item_id,
                    min_qty: spec.min_qty,
                    max_qty: spec.max_qty,
                });
            }
            if normalized.contains_key(&spec.item_id) {
                return Err(LootRollError::DuplicateItemId {
                    table_id,
                    item_id: spec.item_id,
                });
            }
            if spec.rarity >= pity.target_min_rarity {
                has_pity_target = true;
            }
            let remaining_stock = spec.max_bag_stock;
            normalized.insert(
                spec.item_id,
                LootEntryRuntime {
                    spec,
                    remaining_stock,
                },
            );
        }

        if pity.hard_pity_threshold > 0 && !has_pity_target {
            return Err(LootRollError::NoPityTargetEntries {
                table_id,
                target_min_rarity: pity.target_min_rarity,
            });
        }

        self.tables.insert(
            table_id,
            LootTableRuntime {
                pity,
                entries: normalized,
                miss_streak: 0,
            },
        );
        Ok(())
    }

    pub fn remove_table(&mut self, table_id: LootTableId) -> bool {
        self.tables.remove(&table_id).is_some()
    }

    pub fn roll_once(&mut self, table_id: LootTableId) -> Result<LootRollOutcome, LootRollError> {
        let table = self
            .tables
            .get_mut(&table_id)
            .ok_or(LootRollError::TableNotFound { table_id })?;

        let triggered_hard_pity = table.pity.hard_pity_threshold > 0
            && table.miss_streak >= table.pity.hard_pity_threshold;

        let (mut candidates, mut total_weight) = collect_candidates(table, triggered_hard_pity);
        if total_weight == 0 && table.pity.use_knockout_bag {
            refill_table_bag(table);
            (candidates, total_weight) = collect_candidates(table, triggered_hard_pity);
        }

        if total_weight == 0 || candidates.is_empty() {
            return Err(LootRollError::EmptyWeightPool { table_id });
        }

        let draw = next_u128(&mut self.prng_state) % total_weight;
        let mut selected_item_id = candidates[0].0;
        let mut cumulative = 0_u128;
        for &(item_id, weight) in &candidates {
            cumulative = cumulative.saturating_add(weight);
            if draw < cumulative {
                selected_item_id = item_id;
                break;
            }
        }

        let selected_entry = table
            .entries
            .get_mut(&selected_item_id)
            .ok_or(LootRollError::EmptyWeightPool { table_id })?;

        if table.pity.use_knockout_bag {
            selected_entry.remaining_stock = selected_entry.remaining_stock.saturating_sub(1);
        }

        let rarity = selected_entry.spec.rarity;
        let min_qty = selected_entry.spec.min_qty;
        let max_qty = selected_entry.spec.max_qty;

        let quantity = if min_qty == max_qty {
            min_qty
        } else {
            let span = u64::from(max_qty - min_qty) + 1;
            let offset = (splitmix64_next(&mut self.prng_state) % span) as u32;
            min_qty.saturating_add(offset)
        };

        if rarity >= table.pity.target_min_rarity {
            table.miss_streak = 0;
        } else {
            table.miss_streak = table.miss_streak.saturating_add(1);
        }

        self.roll_seq = self.roll_seq.saturating_add(1);

        Ok(LootRollOutcome {
            table_id,
            roll_seq: self.roll_seq,
            item_id: selected_item_id,
            rarity,
            quantity,
            triggered_hard_pity,
            miss_streak_after: table.miss_streak,
        })
    }

    pub fn roll_batch(
        &mut self,
        table_id: LootTableId,
        count: u32,
    ) -> Result<Vec<LootRollOutcome>, LootRollError> {
        if !self.tables.contains_key(&table_id) {
            return Err(LootRollError::TableNotFound { table_id });
        }
        let mut outcomes = Vec::with_capacity(count as usize);
        for _ in 0..count {
            outcomes.push(self.roll_once(table_id)?);
        }
        Ok(outcomes)
    }

    pub fn refill_bag(&mut self, table_id: LootTableId) -> Result<(), LootRollError> {
        let table = self
            .tables
            .get_mut(&table_id)
            .ok_or(LootRollError::TableNotFound { table_id })?;
        refill_table_bag(table);
        Ok(())
    }

    #[must_use]
    pub fn miss_streak(&self, table_id: LootTableId) -> Option<u32> {
        self.tables.get(&table_id).map(|table| table.miss_streak)
    }

    #[must_use]
    pub fn remaining_bag_stock(&self, table_id: LootTableId, item_id: LootItemId) -> Option<u32> {
        self.tables
            .get(&table_id)
            .and_then(|table| table.entries.get(&item_id))
            .map(|entry| entry.remaining_stock)
    }

    #[must_use]
    pub const fn seed(&self) -> u64 {
        self.initial_seed
    }

    #[must_use]
    pub const fn roll_seq(&self) -> u64 {
        self.roll_seq
    }

    #[must_use]
    pub fn table_count(&self) -> usize {
        self.tables.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    pub fn reset_for_pie(&mut self) {
        self.tables.clear();
        self.prng_state = self.initial_seed;
        self.roll_seq = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(LOOT_TABLE_PITY_ROLLER_HASH_DOMAIN);
        hasher.write_u64(self.initial_seed);
        hasher.write_u64(self.prng_state);
        hasher.write_u64(self.roll_seq);
        hasher.write_u64(self.tables.len() as u64);

        for (&table_id, table) in &self.tables {
            hasher.write_u64(table_id.0);
            hasher.write_bytes(&[table.pity.target_min_rarity.as_u8()]);
            hasher.write_u32(table.pity.soft_pity_threshold);
            hasher.write_u32(table.pity.hard_pity_threshold);
            hasher.write_u32(table.pity.soft_pity_weight_bonus_per_miss);
            hasher.write_bool(table.pity.use_knockout_bag);
            hasher.write_u32(table.miss_streak);
            hasher.write_u64(table.entries.len() as u64);

            for (&item_id, entry) in &table.entries {
                hasher.write_u64(item_id.0);
                hasher.write_bytes(&[entry.spec.rarity.as_u8()]);
                hasher.write_u32(entry.spec.base_weight);
                hasher.write_u32(entry.spec.max_bag_stock);
                hasher.write_u32(entry.spec.min_qty);
                hasher.write_u32(entry.spec.max_qty);
                hasher.write_u32(entry.remaining_stock);
            }
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for LootTablePityRoller {
    fn participant_name(&self) -> &'static str {
        "loot_table_pity_roller"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(LootRollerPieSnapshot {
            prng_state: self.prng_state,
            roll_seq: self.roll_seq,
            tables: self.tables.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.prng_state = saved.prng_state;
            self.roll_seq = saved.roll_seq;
            self.tables = saved.tables;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries() -> Vec<LootEntrySpec> {
        vec![
            LootEntrySpec {
                item_id: LootItemId(10),
                rarity: LootRarityTier::Common,
                base_weight: 700,
                max_bag_stock: 4,
                min_qty: 1,
                max_qty: 3,
            },
            LootEntrySpec {
                item_id: LootItemId(20),
                rarity: LootRarityTier::Rare,
                base_weight: 250,
                max_bag_stock: 2,
                min_qty: 1,
                max_qty: 2,
            },
            LootEntrySpec {
                item_id: LootItemId(30),
                rarity: LootRarityTier::Legendary,
                base_weight: 50,
                max_bag_stock: 1,
                min_qty: 1,
                max_qty: 1,
            },
        ]
    }

    fn default_pity() -> PityRuleConfig {
        PityRuleConfig {
            target_min_rarity: LootRarityTier::Rare,
            soft_pity_threshold: 2,
            hard_pity_threshold: 4,
            soft_pity_weight_bonus_per_miss: 200,
            use_knockout_bag: false,
        }
    }

    #[test]
    fn register_table_rejects_invalid_inputs() {
        let mut roller = LootTablePityRoller::new(42);
        let table = LootTableId(1);

        assert_eq!(
            roller.register_table(table, Vec::new(), default_pity()),
            Err(LootRollError::EmptyTable { table_id: table })
        );

        assert_eq!(
            roller.register_table(
                table,
                sample_entries(),
                PityRuleConfig {
                    target_min_rarity: LootRarityTier::Rare,
                    soft_pity_threshold: 6,
                    hard_pity_threshold: 4,
                    soft_pity_weight_bonus_per_miss: 100,
                    use_knockout_bag: false,
                }
            ),
            Err(LootRollError::InvalidPityConfig {
                soft_pity_threshold: 6,
                hard_pity_threshold: 4,
            })
        );

        assert_eq!(
            roller.register_table(
                table,
                vec![LootEntrySpec {
                    item_id: LootItemId(9),
                    rarity: LootRarityTier::Rare,
                    base_weight: 10,
                    max_bag_stock: 1,
                    min_qty: 5,
                    max_qty: 2,
                }],
                default_pity()
            ),
            Err(LootRollError::InvalidQuantityRange {
                item_id: LootItemId(9),
                min_qty: 5,
                max_qty: 2,
            })
        );

        assert_eq!(
            roller.register_table(
                table,
                vec![
                    LootEntrySpec {
                        item_id: LootItemId(7),
                        rarity: LootRarityTier::Rare,
                        base_weight: 10,
                        max_bag_stock: 1,
                        min_qty: 1,
                        max_qty: 1,
                    },
                    LootEntrySpec {
                        item_id: LootItemId(7),
                        rarity: LootRarityTier::Epic,
                        base_weight: 5,
                        max_bag_stock: 1,
                        min_qty: 1,
                        max_qty: 1,
                    },
                ],
                default_pity()
            ),
            Err(LootRollError::DuplicateItemId {
                table_id: table,
                item_id: LootItemId(7),
            })
        );

        assert_eq!(
            roller.register_table(
                table,
                vec![LootEntrySpec {
                    item_id: LootItemId(1),
                    rarity: LootRarityTier::Common,
                    base_weight: 100,
                    max_bag_stock: 1,
                    min_qty: 1,
                    max_qty: 1,
                }],
                default_pity()
            ),
            Err(LootRollError::NoPityTargetEntries {
                table_id: table,
                target_min_rarity: LootRarityTier::Rare,
            })
        );
    }

    #[test]
    fn entry_registration_order_does_not_affect_rolls_or_hash() {
        let entries_a = sample_entries();
        let mut entries_b = sample_entries();
        entries_b.reverse();

        let mut a = LootTablePityRoller::new(0x1234_5678);
        let mut b = LootTablePityRoller::new(0x1234_5678);
        a.register_table(LootTableId(1), entries_a, default_pity())
            .expect("register a");
        b.register_table(LootTableId(1), entries_b, default_pity())
            .expect("register b");

        assert_eq!(a.state_hash(), b.state_hash());

        let out_a = a.roll_batch(LootTableId(1), 64).expect("roll a");
        let out_b = b.roll_batch(LootTableId(1), 64).expect("roll b");
        assert_eq!(out_a, out_b);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn roll_batch_is_bit_equivalent_to_repeated_roll_once() {
        let mut a = LootTablePityRoller::new(999);
        let mut b = LootTablePityRoller::new(999);
        let pity = PityRuleConfig {
            use_knockout_bag: true,
            ..default_pity()
        };

        a.register_table(LootTableId(5), sample_entries(), pity.clone())
            .expect("register a");
        b.register_table(LootTableId(5), sample_entries(), pity)
            .expect("register b");

        let batch = a.roll_batch(LootTableId(5), 32).expect("batch");
        let mut singles = Vec::with_capacity(32);
        for _ in 0..32 {
            singles.push(b.roll_once(LootTableId(5)).expect("single"));
        }

        assert_eq!(batch, singles);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn zero_weight_pool_returns_error_without_panic_or_state_drift() {
        let mut roller = LootTablePityRoller::new(0);
        roller
            .register_table(
                LootTableId(9),
                vec![LootEntrySpec {
                    item_id: LootItemId(1),
                    rarity: LootRarityTier::Common,
                    base_weight: 0,
                    max_bag_stock: 0,
                    min_qty: 1,
                    max_qty: 1,
                }],
                PityRuleConfig {
                    target_min_rarity: LootRarityTier::Rare,
                    soft_pity_threshold: 0,
                    hard_pity_threshold: 0,
                    soft_pity_weight_bonus_per_miss: 0,
                    use_knockout_bag: true,
                },
            )
            .expect("register zero weight table");

        let before = roller.state_hash();
        assert_eq!(
            roller.roll_once(LootTableId(9)),
            Err(LootRollError::EmptyWeightPool {
                table_id: LootTableId(9)
            })
        );
        assert_eq!(roller.roll_seq(), 0);
        assert_eq!(roller.state_hash(), before);
    }

    #[test]
    fn extreme_weights_and_bonuses_saturate_without_overflow() {
        let mut roller = LootTablePityRoller::new(u64::MAX);
        roller
            .register_table(
                LootTableId(1),
                vec![
                    LootEntrySpec {
                        item_id: LootItemId(1),
                        rarity: LootRarityTier::Common,
                        base_weight: u32::MAX,
                        max_bag_stock: u32::MAX,
                        min_qty: u32::MAX - 2,
                        max_qty: u32::MAX,
                    },
                    LootEntrySpec {
                        item_id: LootItemId(2),
                        rarity: LootRarityTier::Legendary,
                        base_weight: u32::MAX,
                        max_bag_stock: u32::MAX,
                        min_qty: 0,
                        max_qty: u32::MAX,
                    },
                ],
                PityRuleConfig {
                    target_min_rarity: LootRarityTier::Legendary,
                    soft_pity_threshold: 1,
                    hard_pity_threshold: 3,
                    soft_pity_weight_bonus_per_miss: u32::MAX,
                    use_knockout_bag: true,
                },
            )
            .expect("register extreme");

        let results = roller
            .roll_batch(LootTableId(1), 16)
            .expect("extreme rolls");
        assert_eq!(results.len(), 16);
        assert_eq!(roller.roll_seq(), 16);
    }
}

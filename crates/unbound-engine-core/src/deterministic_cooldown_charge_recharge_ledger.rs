use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const DETERMINISTIC_COOLDOWN_CHARGE_RECHARGE_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.deterministic_cooldown_charge_recharge_ledger.v1";
pub const CHARGE_LEDGER_HASTE_BPS_BASE: u32 = 10_000;
pub const CHARGE_LEDGER_MAX_HASTE_BPS: u32 = 100_000;
pub const DEFAULT_MAX_CHARGE_LEDGER_SLOTS: usize = 4_096;
pub const DEFAULT_MAX_CHARGE_LEDGER_EVENTS: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChargeEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChargeAbilityId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChargeSlotKey {
    pub entity_id: ChargeEntityId,
    pub ability_id: ChargeAbilityId,
}

impl ChargeSlotKey {
    #[must_use]
    pub const fn new(entity_id: ChargeEntityId, ability_id: ChargeAbilityId) -> Self {
        Self {
            entity_id,
            ability_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeRechargeLedgerConfig {
    pub max_slots: usize,
    pub max_event_history: usize,
}

impl Default for ChargeRechargeLedgerConfig {
    fn default() -> Self {
        Self {
            max_slots: DEFAULT_MAX_CHARGE_LEDGER_SLOTS,
            max_event_history: DEFAULT_MAX_CHARGE_LEDGER_EVENTS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeSlotSpec {
    pub max_charges: u32,
    pub initial_charges: u32,
    pub recharge_ticks_per_charge: u64,
    pub haste_bps: u32,
    pub frozen: bool,
}

impl ChargeSlotSpec {
    #[must_use]
    pub const fn new(max_charges: u32, recharge_ticks_per_charge: u64) -> Self {
        Self {
            max_charges,
            initial_charges: max_charges,
            recharge_ticks_per_charge,
            haste_bps: CHARGE_LEDGER_HASTE_BPS_BASE,
            frozen: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeSlotState {
    pub key: ChargeSlotKey,
    pub max_charges: u32,
    pub current_charges: u32,
    pub recharge_ticks_per_charge: u64,
    pub recharge_progress_bps_ticks: u128,
    pub haste_bps: u32,
    pub frozen: bool,
    pub last_updated_tick: u64,
}

impl ChargeSlotState {
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.current_charges >= self.max_charges
    }

    #[must_use]
    pub const fn is_depleted(&self) -> bool {
        self.current_charges == 0
    }

    #[must_use]
    pub fn recharge_target_units(&self) -> u128 {
        u128::from(self.recharge_ticks_per_charge)
            .saturating_mul(u128::from(CHARGE_LEDGER_HASTE_BPS_BASE))
    }

    #[must_use]
    pub fn remaining_recharge_units(&self) -> u128 {
        if self.is_full() {
            return 0;
        }
        self.recharge_target_units()
            .saturating_sub(self.recharge_progress_bps_ticks)
    }

    #[must_use]
    pub fn estimated_remaining_ticks(&self) -> Option<u64> {
        if self.is_full() {
            return Some(0);
        }
        if self.frozen || self.haste_bps == 0 {
            return None;
        }
        let remaining = self.remaining_recharge_units();
        let rate = u128::from(self.haste_bps);
        let ticks = remaining.div_ceil(rate);
        Some(u64::try_from(ticks).unwrap_or(u64::MAX))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeConsumeOutcome {
    pub key: ChargeSlotKey,
    pub consumed: u32,
    pub remaining_charges: u32,
    pub depleted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooldownReductionOutcome {
    pub key: ChargeSlotKey,
    pub applied_ticks: u64,
    pub charges_gained: u32,
    pub current_charges: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeRechargeEventKind {
    ChargeRecharged {
        gained: u32,
        current_charges: u32,
        max_charges: u32,
    },
    ChargeDepleted {
        consumed: u32,
    },
    CooldownReduced {
        reduced_ticks: u64,
        gained: u32,
        current_charges: u32,
    },
    FreezeStateChanged {
        frozen: bool,
    },
}

impl ChargeRechargeEventKind {
    const fn discriminant(self) -> u8 {
        match self {
            Self::ChargeRecharged { .. } => 1,
            Self::ChargeDepleted { .. } => 2,
            Self::CooldownReduced { .. } => 3,
            Self::FreezeStateChanged { .. } => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChargeRechargeEvent {
    pub sequence: u64,
    pub tick: u64,
    pub key: ChargeSlotKey,
    pub kind: ChargeRechargeEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeRechargeTickReport {
    pub from_tick: u64,
    pub to_tick: u64,
    pub ticks_advanced: u64,
    pub slots_recharged: usize,
    pub total_charges_gained: u64,
    pub events: Vec<ChargeRechargeEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChargeRechargeLedgerStats {
    pub total_registrations: u64,
    pub total_consumptions: u64,
    pub total_charges_consumed: u64,
    pub total_charges_recharged: u64,
    pub total_depletions: u64,
    pub total_cooldown_reductions: u64,
    pub total_ticks_advanced: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChargeRechargeLedgerError {
    InvalidMaxCharges,
    InitialChargesExceedMax {
        initial: u32,
        max: u32,
    },
    InvalidRechargeTicks,
    InvalidHasteBps {
        haste_bps: u32,
        max_haste_bps: u32,
    },
    SlotAlreadyRegistered(ChargeSlotKey),
    SlotNotFound(ChargeSlotKey),
    SlotCapacityReached {
        max_slots: usize,
    },
    InvalidConsumeCount,
    InsufficientCharges {
        key: ChargeSlotKey,
        requested: u32,
        available: u32,
    },
}

impl fmt::Display for ChargeRechargeLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxCharges => write!(f, "max_charges must be at least 1"),
            Self::InitialChargesExceedMax { initial, max } => {
                write!(f, "initial_charges ({initial}) exceeds max_charges ({max})")
            }
            Self::InvalidRechargeTicks => {
                write!(f, "recharge_ticks_per_charge must be at least 1")
            }
            Self::InvalidHasteBps {
                haste_bps,
                max_haste_bps,
            } => write!(
                f,
                "haste_bps ({haste_bps}) exceeds max allowed ({max_haste_bps})"
            ),
            Self::SlotAlreadyRegistered(key) => write!(
                f,
                "charge slot already registered: entity={} ability={}",
                key.entity_id.0, key.ability_id.0
            ),
            Self::SlotNotFound(key) => write!(
                f,
                "charge slot not found: entity={} ability={}",
                key.entity_id.0, key.ability_id.0
            ),
            Self::SlotCapacityReached { max_slots } => {
                write!(f, "charge slot capacity reached (max_slots={max_slots})")
            }
            Self::InvalidConsumeCount => write!(f, "consume count must be at least 1"),
            Self::InsufficientCharges {
                key,
                requested,
                available,
            } => write!(
                f,
                "insufficient charges for entity={} ability={}: requested={requested}, available={available}",
                key.entity_id.0, key.ability_id.0
            ),
        }
    }
}

impl std::error::Error for ChargeRechargeLedgerError {}

#[derive(Debug, Clone)]
struct ChargeRechargeLedgerPieSnapshot {
    current_tick: u64,
    next_event_sequence: u64,
    slots: BTreeMap<ChargeSlotKey, ChargeSlotState>,
    frozen_slots: BTreeSet<ChargeSlotKey>,
    event_history: Vec<ChargeRechargeEvent>,
    stats: ChargeRechargeLedgerStats,
}

#[derive(Debug, Clone)]
pub struct DeterministicCooldownChargeRechargeLedger {
    config: ChargeRechargeLedgerConfig,
    current_tick: u64,
    next_event_sequence: u64,
    slots: BTreeMap<ChargeSlotKey, ChargeSlotState>,
    frozen_slots: BTreeSet<ChargeSlotKey>,
    event_history: Vec<ChargeRechargeEvent>,
    stats: ChargeRechargeLedgerStats,
    pie_snapshot: Option<ChargeRechargeLedgerPieSnapshot>,
}

impl Default for DeterministicCooldownChargeRechargeLedger {
    fn default() -> Self {
        Self::new(ChargeRechargeLedgerConfig::default())
    }
}

impl DeterministicCooldownChargeRechargeLedger {
    #[must_use]
    pub const fn new(config: ChargeRechargeLedgerConfig) -> Self {
        Self {
            config,
            current_tick: 0,
            next_event_sequence: 1,
            slots: BTreeMap::new(),
            frozen_slots: BTreeSet::new(),
            event_history: Vec::new(),
            stats: ChargeRechargeLedgerStats {
                total_registrations: 0,
                total_consumptions: 0,
                total_charges_consumed: 0,
                total_charges_recharged: 0,
                total_depletions: 0,
                total_cooldown_reductions: 0,
                total_ticks_advanced: 0,
            },
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> ChargeRechargeLedgerConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn frozen_slot_count(&self) -> usize {
        self.frozen_slots.len()
    }

    #[must_use]
    pub const fn frozen_slots(&self) -> &BTreeSet<ChargeSlotKey> {
        &self.frozen_slots
    }

    #[must_use]
    pub const fn stats(&self) -> ChargeRechargeLedgerStats {
        self.stats
    }

    #[must_use]
    pub fn event_history(&self) -> &[ChargeRechargeEvent] {
        &self.event_history
    }

    #[must_use]
    pub fn slot(&self, key: ChargeSlotKey) -> Option<&ChargeSlotState> {
        self.slots.get(&key)
    }

    #[must_use]
    pub fn entity_slots(&self, entity_id: ChargeEntityId) -> Vec<ChargeSlotState> {
        let start = ChargeSlotKey::new(entity_id, ChargeAbilityId(0));
        let end = ChargeSlotKey::new(entity_id, ChargeAbilityId(u32::MAX));
        self.slots
            .range(start..=end)
            .map(|(_, state)| *state)
            .collect()
    }

    pub fn register_slot(
        &mut self,
        key: ChargeSlotKey,
        spec: ChargeSlotSpec,
    ) -> Result<&ChargeSlotState, ChargeRechargeLedgerError> {
        if spec.max_charges == 0 {
            return Err(ChargeRechargeLedgerError::InvalidMaxCharges);
        }
        if spec.initial_charges > spec.max_charges {
            return Err(ChargeRechargeLedgerError::InitialChargesExceedMax {
                initial: spec.initial_charges,
                max: spec.max_charges,
            });
        }
        if spec.recharge_ticks_per_charge == 0 {
            return Err(ChargeRechargeLedgerError::InvalidRechargeTicks);
        }
        if spec.haste_bps > CHARGE_LEDGER_MAX_HASTE_BPS {
            return Err(ChargeRechargeLedgerError::InvalidHasteBps {
                haste_bps: spec.haste_bps,
                max_haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS,
            });
        }
        if self.slots.contains_key(&key) {
            return Err(ChargeRechargeLedgerError::SlotAlreadyRegistered(key));
        }
        if self.slots.len() >= self.config.max_slots {
            return Err(ChargeRechargeLedgerError::SlotCapacityReached {
                max_slots: self.config.max_slots,
            });
        }

        let state = ChargeSlotState {
            key,
            max_charges: spec.max_charges,
            current_charges: spec.initial_charges,
            recharge_ticks_per_charge: spec.recharge_ticks_per_charge,
            recharge_progress_bps_ticks: 0,
            haste_bps: spec.haste_bps,
            frozen: spec.frozen,
            last_updated_tick: self.current_tick,
        };
        if spec.frozen {
            self.frozen_slots.insert(key);
        }
        self.slots.insert(key, state);
        self.stats.total_registrations = self.stats.total_registrations.saturating_add(1);
        Ok(self.slots.get(&key).expect("slot just inserted must exist"))
    }

    pub fn unregister_slot(&mut self, key: ChargeSlotKey) -> Option<ChargeSlotState> {
        self.frozen_slots.remove(&key);
        self.slots.remove(&key)
    }

    pub fn remove_entity(&mut self, entity_id: ChargeEntityId) -> usize {
        let start = ChargeSlotKey::new(entity_id, ChargeAbilityId(0));
        let end = ChargeSlotKey::new(entity_id, ChargeAbilityId(u32::MAX));
        let keys: Vec<ChargeSlotKey> = self.slots.range(start..=end).map(|(&key, _)| key).collect();
        for key in &keys {
            self.slots.remove(key);
            self.frozen_slots.remove(key);
        }
        keys.len()
    }

    pub fn set_haste_bps(
        &mut self,
        key: ChargeSlotKey,
        haste_bps: u32,
    ) -> Result<(), ChargeRechargeLedgerError> {
        if haste_bps > CHARGE_LEDGER_MAX_HASTE_BPS {
            return Err(ChargeRechargeLedgerError::InvalidHasteBps {
                haste_bps,
                max_haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS,
            });
        }
        let slot = self
            .slots
            .get_mut(&key)
            .ok_or(ChargeRechargeLedgerError::SlotNotFound(key))?;
        slot.haste_bps = haste_bps;
        slot.last_updated_tick = self.current_tick;
        Ok(())
    }

    pub fn set_frozen(
        &mut self,
        key: ChargeSlotKey,
        frozen: bool,
    ) -> Result<bool, ChargeRechargeLedgerError> {
        let slot = self
            .slots
            .get_mut(&key)
            .ok_or(ChargeRechargeLedgerError::SlotNotFound(key))?;
        if slot.frozen == frozen {
            return Ok(false);
        }
        slot.frozen = frozen;
        slot.last_updated_tick = self.current_tick;
        if frozen {
            self.frozen_slots.insert(key);
        } else {
            self.frozen_slots.remove(&key);
        }
        self.push_event(key, ChargeRechargeEventKind::FreezeStateChanged { frozen });
        Ok(true)
    }

    pub fn freeze_slot(&mut self, key: ChargeSlotKey) -> Result<bool, ChargeRechargeLedgerError> {
        self.set_frozen(key, true)
    }

    pub fn unfreeze_slot(&mut self, key: ChargeSlotKey) -> Result<bool, ChargeRechargeLedgerError> {
        self.set_frozen(key, false)
    }

    pub fn consume_charges(
        &mut self,
        key: ChargeSlotKey,
        count: u32,
    ) -> Result<ChargeConsumeOutcome, ChargeRechargeLedgerError> {
        if count == 0 {
            return Err(ChargeRechargeLedgerError::InvalidConsumeCount);
        }
        let slot = self
            .slots
            .get_mut(&key)
            .ok_or(ChargeRechargeLedgerError::SlotNotFound(key))?;
        if slot.current_charges < count {
            return Err(ChargeRechargeLedgerError::InsufficientCharges {
                key,
                requested: count,
                available: slot.current_charges,
            });
        }

        let was_full = slot.is_full();
        slot.current_charges = slot.current_charges.saturating_sub(count);
        if was_full {
            slot.recharge_progress_bps_ticks = 0;
        }
        slot.last_updated_tick = self.current_tick;
        let remaining_charges = slot.current_charges;
        let depleted = remaining_charges == 0;

        self.stats.total_consumptions = self.stats.total_consumptions.saturating_add(1);
        self.stats.total_charges_consumed = self
            .stats
            .total_charges_consumed
            .saturating_add(u64::from(count));

        if depleted {
            self.stats.total_depletions = self.stats.total_depletions.saturating_add(1);
            self.push_event(
                key,
                ChargeRechargeEventKind::ChargeDepleted { consumed: count },
            );
        }

        Ok(ChargeConsumeOutcome {
            key,
            consumed: count,
            remaining_charges,
            depleted,
        })
    }

    pub fn reduce_cooldown_ticks(
        &mut self,
        key: ChargeSlotKey,
        ticks: u64,
    ) -> Result<CooldownReductionOutcome, ChargeRechargeLedgerError> {
        let slot = self
            .slots
            .get_mut(&key)
            .ok_or(ChargeRechargeLedgerError::SlotNotFound(key))?;
        if ticks == 0 || slot.is_full() {
            return Ok(CooldownReductionOutcome {
                key,
                applied_ticks: 0,
                charges_gained: 0,
                current_charges: slot.current_charges,
            });
        }

        let delta_units =
            u128::from(ticks).saturating_mul(u128::from(CHARGE_LEDGER_HASTE_BPS_BASE));
        let gained = apply_recharge_units(slot, delta_units);
        slot.last_updated_tick = self.current_tick;
        let current_charges = slot.current_charges;
        let max_charges = slot.max_charges;

        self.stats.total_cooldown_reductions =
            self.stats.total_cooldown_reductions.saturating_add(1);
        if gained > 0 {
            self.stats.total_charges_recharged = self
                .stats
                .total_charges_recharged
                .saturating_add(u64::from(gained));
        }

        self.push_event(
            key,
            ChargeRechargeEventKind::CooldownReduced {
                reduced_ticks: ticks,
                gained,
                current_charges,
            },
        );
        if gained > 0 {
            self.push_event(
                key,
                ChargeRechargeEventKind::ChargeRecharged {
                    gained,
                    current_charges,
                    max_charges,
                },
            );
        }

        Ok(CooldownReductionOutcome {
            key,
            applied_ticks: ticks,
            charges_gained: gained,
            current_charges,
        })
    }

    pub fn grant_charges(
        &mut self,
        key: ChargeSlotKey,
        count: u32,
    ) -> Result<u32, ChargeRechargeLedgerError> {
        let slot = self
            .slots
            .get_mut(&key)
            .ok_or(ChargeRechargeLedgerError::SlotNotFound(key))?;
        if count == 0 || slot.is_full() {
            return Ok(0);
        }
        let missing = slot.max_charges.saturating_sub(slot.current_charges);
        let gained = count.min(missing);
        slot.current_charges = slot.current_charges.saturating_add(gained);
        if slot.is_full() {
            slot.recharge_progress_bps_ticks = 0;
        }
        slot.last_updated_tick = self.current_tick;
        let current_charges = slot.current_charges;
        let max_charges = slot.max_charges;

        self.stats.total_charges_recharged = self
            .stats
            .total_charges_recharged
            .saturating_add(u64::from(gained));
        self.push_event(
            key,
            ChargeRechargeEventKind::ChargeRecharged {
                gained,
                current_charges,
                max_charges,
            },
        );
        Ok(gained)
    }

    pub fn advance_ticks(&mut self, ticks: u64) -> ChargeRechargeTickReport {
        let from_tick = self.current_tick;
        if ticks == 0 {
            return ChargeRechargeTickReport {
                from_tick,
                to_tick: from_tick,
                ticks_advanced: 0,
                slots_recharged: 0,
                total_charges_gained: 0,
                events: Vec::new(),
            };
        }

        self.current_tick = self.current_tick.saturating_add(ticks);
        self.stats.total_ticks_advanced = self.stats.total_ticks_advanced.saturating_add(ticks);

        let mut pending_recharges: Vec<(ChargeSlotKey, u32, u32, u32)> = Vec::new();
        for (&key, slot) in &mut self.slots {
            if slot.frozen || slot.is_full() || slot.haste_bps == 0 {
                continue;
            }
            let delta_units = u128::from(ticks).saturating_mul(u128::from(slot.haste_bps));
            let gained = apply_recharge_units(slot, delta_units);
            slot.last_updated_tick = self.current_tick;
            if gained > 0 {
                pending_recharges.push((key, gained, slot.current_charges, slot.max_charges));
            }
        }

        let slots_recharged = pending_recharges.len();
        let mut total_charges_gained = 0_u64;
        let mut tick_events = Vec::with_capacity(slots_recharged);
        for (key, gained, current_charges, max_charges) in pending_recharges {
            total_charges_gained = total_charges_gained.saturating_add(u64::from(gained));
            self.stats.total_charges_recharged = self
                .stats
                .total_charges_recharged
                .saturating_add(u64::from(gained));
            let event = self.push_event(
                key,
                ChargeRechargeEventKind::ChargeRecharged {
                    gained,
                    current_charges,
                    max_charges,
                },
            );
            tick_events.push(event);
        }

        ChargeRechargeTickReport {
            from_tick,
            to_tick: self.current_tick,
            ticks_advanced: ticks,
            slots_recharged,
            total_charges_gained,
            events: tick_events,
        }
    }

    pub fn clear_runtime_state(&mut self) {
        self.current_tick = 0;
        self.next_event_sequence = 1;
        self.slots.clear();
        self.frozen_slots.clear();
        self.event_history.clear();
        self.stats = ChargeRechargeLedgerStats::default();
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DETERMINISTIC_COOLDOWN_CHARGE_RECHARGE_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_slots as u64);
        hasher.write_u64(self.config.max_event_history as u64);
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_event_sequence);

        hasher.write_u64(self.slots.len() as u64);
        for (&key, slot) in &self.slots {
            hasher.write_u64(key.entity_id.0);
            hasher.write_u32(key.ability_id.0);
            hasher.write_u32(slot.max_charges);
            hasher.write_u32(slot.current_charges);
            hasher.write_u64(slot.recharge_ticks_per_charge);
            hasher.write_bytes(&slot.recharge_progress_bps_ticks.to_le_bytes());
            hasher.write_u32(slot.haste_bps);
            hasher.write_bool(slot.frozen);
            hasher.write_u64(slot.last_updated_tick);
        }

        hasher.write_u64(self.frozen_slots.len() as u64);
        for &key in &self.frozen_slots {
            hasher.write_u64(key.entity_id.0);
            hasher.write_u32(key.ability_id.0);
        }

        hasher.write_u64(self.event_history.len() as u64);
        for event in &self.event_history {
            hasher.write_u64(event.sequence);
            hasher.write_u64(event.tick);
            hasher.write_u64(event.key.entity_id.0);
            hasher.write_u32(event.key.ability_id.0);
            hasher.write_bytes(&[event.kind.discriminant()]);
            match event.kind {
                ChargeRechargeEventKind::ChargeRecharged {
                    gained,
                    current_charges,
                    max_charges,
                } => {
                    hasher.write_u32(gained);
                    hasher.write_u32(current_charges);
                    hasher.write_u32(max_charges);
                }
                ChargeRechargeEventKind::ChargeDepleted { consumed } => {
                    hasher.write_u32(consumed);
                }
                ChargeRechargeEventKind::CooldownReduced {
                    reduced_ticks,
                    gained,
                    current_charges,
                } => {
                    hasher.write_u64(reduced_ticks);
                    hasher.write_u32(gained);
                    hasher.write_u32(current_charges);
                }
                ChargeRechargeEventKind::FreezeStateChanged { frozen } => {
                    hasher.write_bool(frozen);
                }
            }
        }

        hasher.write_u64(self.stats.total_registrations);
        hasher.write_u64(self.stats.total_consumptions);
        hasher.write_u64(self.stats.total_charges_consumed);
        hasher.write_u64(self.stats.total_charges_recharged);
        hasher.write_u64(self.stats.total_depletions);
        hasher.write_u64(self.stats.total_cooldown_reductions);
        hasher.write_u64(self.stats.total_ticks_advanced);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn push_event(
        &mut self,
        key: ChargeSlotKey,
        kind: ChargeRechargeEventKind,
    ) -> ChargeRechargeEvent {
        let sequence = self.next_event_sequence;
        self.next_event_sequence = self.next_event_sequence.saturating_add(1);
        let event = ChargeRechargeEvent {
            sequence,
            tick: self.current_tick,
            key,
            kind,
        };
        if self.config.max_event_history > 0 {
            if self.event_history.len() >= self.config.max_event_history {
                let overflow = self.event_history.len() + 1 - self.config.max_event_history;
                self.event_history.drain(0..overflow);
            }
            self.event_history.push(event);
        }
        event
    }
}

impl PieParticipant for DeterministicCooldownChargeRechargeLedger {
    fn participant_name(&self) -> &'static str {
        "deterministic_cooldown_charge_recharge_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ChargeRechargeLedgerPieSnapshot {
            current_tick: self.current_tick,
            next_event_sequence: self.next_event_sequence,
            slots: self.slots.clone(),
            frozen_slots: self.frozen_slots.clone(),
            event_history: self.event_history.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.next_event_sequence = saved.next_event_sequence;
            self.slots = saved.slots;
            self.frozen_slots = saved.frozen_slots;
            self.event_history = saved.event_history;
            self.stats = saved.stats;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn apply_recharge_units(slot: &mut ChargeSlotState, delta_units: u128) -> u32 {
    if slot.is_full() || delta_units == 0 {
        return 0;
    }
    let unit_per_charge = slot.recharge_target_units();
    if unit_per_charge == 0 {
        return 0;
    }

    let total_progress = slot.recharge_progress_bps_ticks.saturating_add(delta_units);
    let raw_gained = total_progress / unit_per_charge;
    let remainder = total_progress % unit_per_charge;
    let missing = u128::from(slot.max_charges.saturating_sub(slot.current_charges));

    if raw_gained >= missing {
        let gained = slot.max_charges.saturating_sub(slot.current_charges);
        slot.current_charges = slot.max_charges;
        slot.recharge_progress_bps_ticks = 0;
        gained
    } else {
        let gained = u32::try_from(raw_gained).unwrap_or(u32::MAX);
        slot.current_charges = slot.current_charges.saturating_add(gained);
        slot.recharge_progress_bps_ticks = remainder;
        gained
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(entity: u64, ability: u32) -> ChargeSlotKey {
        ChargeSlotKey::new(ChargeEntityId(entity), ChargeAbilityId(ability))
    }

    #[test]
    fn register_validation_and_capacity() {
        let mut ledger =
            DeterministicCooldownChargeRechargeLedger::new(ChargeRechargeLedgerConfig {
                max_slots: 1,
                max_event_history: 16,
            });
        let k1 = key(1, 1);
        let k2 = key(1, 2);

        assert_eq!(
            ledger.register_slot(
                k1,
                ChargeSlotSpec {
                    max_charges: 0,
                    ..ChargeSlotSpec::new(1, 10)
                }
            ),
            Err(ChargeRechargeLedgerError::InvalidMaxCharges)
        );
        assert_eq!(
            ledger.register_slot(
                k1,
                ChargeSlotSpec {
                    initial_charges: 3,
                    ..ChargeSlotSpec::new(2, 10)
                }
            ),
            Err(ChargeRechargeLedgerError::InitialChargesExceedMax { initial: 3, max: 2 })
        );
        assert_eq!(
            ledger.register_slot(k1, ChargeSlotSpec::new(2, 0)),
            Err(ChargeRechargeLedgerError::InvalidRechargeTicks)
        );
        assert_eq!(
            ledger.register_slot(
                k1,
                ChargeSlotSpec {
                    haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS + 1,
                    ..ChargeSlotSpec::new(2, 10)
                }
            ),
            Err(ChargeRechargeLedgerError::InvalidHasteBps {
                haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS + 1,
                max_haste_bps: CHARGE_LEDGER_MAX_HASTE_BPS,
            })
        );

        ledger
            .register_slot(k1, ChargeSlotSpec::new(2, 10))
            .expect("register k1");
        assert_eq!(
            ledger.register_slot(k1, ChargeSlotSpec::new(2, 10)),
            Err(ChargeRechargeLedgerError::SlotAlreadyRegistered(k1))
        );
        assert_eq!(
            ledger.register_slot(k2, ChargeSlotSpec::new(2, 10)),
            Err(ChargeRechargeLedgerError::SlotCapacityReached { max_slots: 1 })
        );
    }

    #[test]
    fn fixed_point_haste_recharge_and_carryover() {
        let mut ledger = DeterministicCooldownChargeRechargeLedger::default();
        let dash = key(10, 1);
        ledger
            .register_slot(
                dash,
                ChargeSlotSpec {
                    max_charges: 3,
                    initial_charges: 3,
                    recharge_ticks_per_charge: 10,
                    haste_bps: 15_000, // 1.5x
                    frozen: false,
                },
            )
            .expect("register dash");

        let outcome = ledger.consume_charges(dash, 3).expect("consume 3");
        assert!(outcome.depleted);
        assert_eq!(outcome.remaining_charges, 0);

        // 7 ticks at 1.5x = 10.5 base ticks -> 1 charge gained + 0.5 charge carryover
        let r1 = ledger.advance_ticks(7);
        assert_eq!(r1.total_charges_gained, 1);
        let state = ledger.slot(dash).expect("slot");
        assert_eq!(state.current_charges, 1);
        assert_eq!(state.recharge_progress_bps_ticks, 5_000);
        assert_eq!(state.estimated_remaining_ticks(), Some(7));

        // 13 ticks at 1.5x = 19.5 base ticks + 0.5 carryover = 20.0 -> 2 charges gained, capped at max
        let r2 = ledger.advance_ticks(13);
        assert_eq!(r2.total_charges_gained, 2);
        let state = ledger.slot(dash).expect("slot");
        assert_eq!(state.current_charges, 3);
        assert_eq!(state.recharge_progress_bps_ticks, 0);
        assert_eq!(state.estimated_remaining_ticks(), Some(0));
    }

    #[test]
    fn freeze_unfreeze_and_instant_cooldown_reduction() {
        let mut ledger = DeterministicCooldownChargeRechargeLedger::default();
        let blink = key(20, 2);
        ledger
            .register_slot(blink, ChargeSlotSpec::new(2, 10))
            .expect("register blink");

        ledger.consume_charges(blink, 2).expect("consume 2");
        assert!(ledger.freeze_slot(blink).expect("freeze"));
        assert!(!ledger.freeze_slot(blink).expect("freeze idempotent"));
        assert_eq!(ledger.frozen_slot_count(), 1);
        assert_eq!(
            ledger
                .slot(blink)
                .expect("slot")
                .estimated_remaining_ticks(),
            None
        );

        let frozen_report = ledger.advance_ticks(50);
        assert_eq!(frozen_report.total_charges_gained, 0);
        assert_eq!(ledger.slot(blink).expect("slot").current_charges, 0);

        // Instant reduction reduces 12 ticks -> gains 1 charge + 2 ticks progress
        let cdr = ledger
            .reduce_cooldown_ticks(blink, 12)
            .expect("reduce cooldown");
        assert_eq!(cdr.charges_gained, 1);
        assert_eq!(cdr.current_charges, 1);

        assert!(ledger.unfreeze_slot(blink).expect("unfreeze"));
        assert_eq!(ledger.frozen_slot_count(), 0);

        // Remaining 8 ticks completes second charge
        let r = ledger.advance_ticks(8);
        assert_eq!(r.total_charges_gained, 1);
        assert_eq!(ledger.slot(blink).expect("slot").current_charges, 2);
    }

    #[test]
    fn deterministic_ordering_and_digest_match_across_insertion_orders() {
        let mut a = DeterministicCooldownChargeRechargeLedger::default();
        let mut b = DeterministicCooldownChargeRechargeLedger::default();

        let keys_a = [key(3, 1), key(1, 2), key(1, 1), key(2, 5)];
        let keys_b = [key(1, 1), key(2, 5), key(3, 1), key(1, 2)];

        for k in keys_a {
            a.register_slot(k, ChargeSlotSpec::new(2, 5))
                .expect("reg a");
        }
        for k in keys_b {
            b.register_slot(k, ChargeSlotSpec::new(2, 5))
                .expect("reg b");
        }

        // Consume in canonical order on both
        for k in [key(1, 1), key(1, 2), key(2, 5), key(3, 1)] {
            a.consume_charges(k, 1).expect("consume a");
            b.consume_charges(k, 1).expect("consume b");
        }

        let ra = a.advance_ticks(5);
        let rb = b.advance_ticks(5);
        let order_a: Vec<ChargeSlotKey> = ra.events.iter().map(|e| e.key).collect();
        let order_b: Vec<ChargeSlotKey> = rb.events.iter().map(|e| e.key).collect();
        assert_eq!(order_a, vec![key(1, 1), key(1, 2), key(2, 5), key(3, 1)]);
        assert_eq!(order_a, order_b);
        assert_eq!(a.state_digest(), b.state_digest());
        assert_eq!(a.state_digest_hex(), b.state_digest_hex());
    }
}

use std::collections::BTreeMap;
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const COOLDOWN_CHARGE_TRACKER_HASH_DOMAIN: &[u8] = b"unbound.core.cooldown_charge_tracker.v1";
pub const MAX_TRACKED_SLOTS: usize = 2048;
pub const HASTE_BPS_BASE: u32 = 10_000;
pub const MAX_HASTE_BPS: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CooldownSlotSpec {
    pub ability_id: u32,
    pub max_charges: u16,
    pub recharge_duration_us: u64,
    pub shared_group_id: Option<u32>,
    pub shared_lock_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CooldownSlotState {
    pub current_charges: u16,
    pub recharge_elapsed_us: u64,
    pub paused: bool,
    pub haste_bps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SharedGroupState {
    pub remaining_lock_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TriggerOutcome {
    Consumed { remaining_charges: u16 },
    BlockedNoCharge { next_charge_in_us: u64 },
    BlockedSharedGroup { group_id: u32, remaining_us: u64 },
    UnknownSlot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CooldownTrackerError {
    SlotCapacityExceeded { max_slots: usize },
    SlotNotFound { owner_id: u64, ability_id: u32 },
    InvalidHasteBps { haste_bps: u32, max_haste_bps: u32 },
}

impl fmt::Display for CooldownTrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::SlotCapacityExceeded { max_slots } => {
                write!(f, "cooldown slot capacity exceeded (max {max_slots})")
            }
            Self::SlotNotFound {
                owner_id,
                ability_id,
            } => {
                write!(
                    f,
                    "cooldown slot not found for owner {owner_id}, ability {ability_id}"
                )
            }
            Self::InvalidHasteBps {
                haste_bps,
                max_haste_bps,
            } => {
                write!(
                    f,
                    "invalid haste_bps {haste_bps}: must be in 0..={max_haste_bps}"
                )
            }
        }
    }
}

impl std::error::Error for CooldownTrackerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrackedSlot {
    spec: CooldownSlotSpec,
    state: CooldownSlotState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CooldownPieSnapshot {
    slots: BTreeMap<(u64, u32), TrackedSlot>,
    shared_groups: BTreeMap<(u64, u32), SharedGroupState>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CooldownChargeTracker {
    slots: BTreeMap<(u64, u32), TrackedSlot>,
    shared_groups: BTreeMap<(u64, u32), SharedGroupState>,
    pie_snapshot: Option<CooldownPieSnapshot>,
}

fn apply_recharge_progress(state: &mut CooldownSlotState, spec: CooldownSlotSpec, delta_us: u64) {
    if spec.max_charges == 0 || state.current_charges >= spec.max_charges {
        state.current_charges = spec.max_charges;
        state.recharge_elapsed_us = 0;
        return;
    }
    if delta_us == 0 {
        return;
    }
    if spec.recharge_duration_us == 0 {
        state.current_charges = spec.max_charges;
        state.recharge_elapsed_us = 0;
        return;
    }

    let total_elapsed = u128::from(state.recharge_elapsed_us) + u128::from(delta_us);
    let duration = u128::from(spec.recharge_duration_us);
    let gained = total_elapsed / duration;
    let remainder = (total_elapsed % duration) as u64;
    let missing = u128::from(spec.max_charges - state.current_charges);

    if gained >= missing {
        state.current_charges = spec.max_charges;
        state.recharge_elapsed_us = 0;
    } else {
        state.current_charges += gained as u16;
        state.recharge_elapsed_us = remainder;
    }
}

fn compute_next_charge_in_us(spec: CooldownSlotSpec, state: CooldownSlotState) -> u64 {
    if spec.max_charges == 0 {
        return u64::MAX;
    }
    if state.current_charges >= spec.max_charges {
        return 0;
    }
    if spec.recharge_duration_us == 0 {
        return 0;
    }
    if state.paused || state.haste_bps == 0 {
        return u64::MAX;
    }

    let needed = spec
        .recharge_duration_us
        .saturating_sub(state.recharge_elapsed_us);
    if needed == 0 {
        return 0;
    }
    let haste = u128::from(state.haste_bps);
    let numerator = u128::from(needed) * u128::from(HASTE_BPS_BASE) + (haste - 1);
    let required_real_us = numerator / haste;
    u64::try_from(required_real_us).unwrap_or(u64::MAX)
}

impl CooldownChargeTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_slot(
        &mut self,
        owner_id: u64,
        spec: CooldownSlotSpec,
    ) -> Result<(), CooldownTrackerError> {
        self.register_slot_with_charges(owner_id, spec, spec.max_charges)
    }

    pub fn register_slot_with_charges(
        &mut self,
        owner_id: u64,
        spec: CooldownSlotSpec,
        initial_charges: u16,
    ) -> Result<(), CooldownTrackerError> {
        let key = (owner_id, spec.ability_id);
        if !self.slots.contains_key(&key) && self.slots.len() >= MAX_TRACKED_SLOTS {
            return Err(CooldownTrackerError::SlotCapacityExceeded {
                max_slots: MAX_TRACKED_SLOTS,
            });
        }

        let clamped_charges = initial_charges.min(spec.max_charges);
        self.slots.insert(
            key,
            TrackedSlot {
                spec,
                state: CooldownSlotState {
                    current_charges: clamped_charges,
                    recharge_elapsed_us: 0,
                    paused: false,
                    haste_bps: HASTE_BPS_BASE,
                },
            },
        );
        Ok(())
    }

    pub fn unregister_slot(&mut self, owner_id: u64, ability_id: u32) -> bool {
        self.slots.remove(&(owner_id, ability_id)).is_some()
    }

    pub fn remove_owner(&mut self, owner_id: u64) -> usize {
        let before = self.slots.len();
        self.slots.retain(|&(owner, _), _| owner != owner_id);
        self.shared_groups
            .retain(|&(owner, _), _| owner != owner_id);
        before - self.slots.len()
    }

    pub fn set_paused(
        &mut self,
        owner_id: u64,
        ability_id: u32,
        paused: bool,
    ) -> Result<(), CooldownTrackerError> {
        let slot = self.slots.get_mut(&(owner_id, ability_id)).ok_or(
            CooldownTrackerError::SlotNotFound {
                owner_id,
                ability_id,
            },
        )?;
        slot.state.paused = paused;
        Ok(())
    }

    pub fn set_haste_bps(
        &mut self,
        owner_id: u64,
        ability_id: u32,
        haste_bps: u32,
    ) -> Result<(), CooldownTrackerError> {
        if haste_bps > MAX_HASTE_BPS {
            return Err(CooldownTrackerError::InvalidHasteBps {
                haste_bps,
                max_haste_bps: MAX_HASTE_BPS,
            });
        }
        let slot = self.slots.get_mut(&(owner_id, ability_id)).ok_or(
            CooldownTrackerError::SlotNotFound {
                owner_id,
                ability_id,
            },
        )?;
        slot.state.haste_bps = haste_bps;
        Ok(())
    }

    pub fn grant_charges(
        &mut self,
        owner_id: u64,
        ability_id: u32,
        charges: u16,
    ) -> Result<u16, CooldownTrackerError> {
        let slot = self.slots.get_mut(&(owner_id, ability_id)).ok_or(
            CooldownTrackerError::SlotNotFound {
                owner_id,
                ability_id,
            },
        )?;
        let updated = slot
            .state
            .current_charges
            .saturating_add(charges)
            .min(slot.spec.max_charges);
        slot.state.current_charges = updated;
        if updated >= slot.spec.max_charges {
            slot.state.recharge_elapsed_us = 0;
        }
        Ok(updated)
    }

    pub fn reduce_cooldown_us(
        &mut self,
        owner_id: u64,
        ability_id: u32,
        reduction_us: u64,
    ) -> Result<u16, CooldownTrackerError> {
        let slot = self.slots.get_mut(&(owner_id, ability_id)).ok_or(
            CooldownTrackerError::SlotNotFound {
                owner_id,
                ability_id,
            },
        )?;
        apply_recharge_progress(&mut slot.state, slot.spec, reduction_us);
        Ok(slot.state.current_charges)
    }

    pub fn reduce_shared_group_us(
        &mut self,
        owner_id: u64,
        group_id: u32,
        reduction_us: u64,
    ) -> u64 {
        let key = (owner_id, group_id);
        let Some(state) = self.shared_groups.get_mut(&key) else {
            return 0;
        };
        state.remaining_lock_us = state.remaining_lock_us.saturating_sub(reduction_us);
        let remaining = state.remaining_lock_us;
        if remaining == 0 {
            self.shared_groups.remove(&key);
        }
        remaining
    }

    pub fn trigger(&mut self, owner_id: u64, ability_id: u32) -> TriggerOutcome {
        let Some(slot) = self.slots.get(&(owner_id, ability_id)).copied() else {
            return TriggerOutcome::UnknownSlot;
        };

        if let Some(group_id) = slot.spec.shared_group_id
            && let Some(group_state) = self.shared_groups.get(&(owner_id, group_id))
            && group_state.remaining_lock_us > 0
        {
            return TriggerOutcome::BlockedSharedGroup {
                group_id,
                remaining_us: group_state.remaining_lock_us,
            };
        }

        if slot.state.current_charges == 0 {
            let next_charge_in_us = compute_next_charge_in_us(slot.spec, slot.state);
            return TriggerOutcome::BlockedNoCharge { next_charge_in_us };
        }

        let Some(slot_mut) = self.slots.get_mut(&(owner_id, ability_id)) else {
            return TriggerOutcome::UnknownSlot;
        };
        slot_mut.state.current_charges -= 1;
        let remaining_charges = slot_mut.state.current_charges;

        if let Some(group_id) = slot_mut.spec.shared_group_id
            && slot_mut.spec.shared_lock_us > 0
        {
            let lock_us = slot_mut.spec.shared_lock_us;
            let entry =
                self.shared_groups
                    .entry((owner_id, group_id))
                    .or_insert(SharedGroupState {
                        remaining_lock_us: 0,
                    });
            entry.remaining_lock_us = entry.remaining_lock_us.max(lock_us);
        }

        TriggerOutcome::Consumed { remaining_charges }
    }

    pub fn advance(&mut self, dt_us: u64) {
        if dt_us == 0 {
            return;
        }

        self.shared_groups.retain(|_, group| {
            group.remaining_lock_us = group.remaining_lock_us.saturating_sub(dt_us);
            group.remaining_lock_us > 0
        });

        for slot in self.slots.values_mut() {
            if slot.spec.max_charges == 0 || slot.state.current_charges >= slot.spec.max_charges {
                slot.state.current_charges = slot.spec.max_charges;
                slot.state.recharge_elapsed_us = 0;
                continue;
            }
            if slot.state.paused || slot.state.haste_bps == 0 {
                continue;
            }
            let scaled =
                (u128::from(dt_us) * u128::from(slot.state.haste_bps)) / u128::from(HASTE_BPS_BASE);
            let effective_dt = u64::try_from(scaled).unwrap_or(u64::MAX);
            apply_recharge_progress(&mut slot.state, slot.spec, effective_dt);
        }
    }

    #[must_use]
    pub fn slot_spec(&self, owner_id: u64, ability_id: u32) -> Option<CooldownSlotSpec> {
        self.slots
            .get(&(owner_id, ability_id))
            .map(|slot| slot.spec)
    }

    #[must_use]
    pub fn slot_state(&self, owner_id: u64, ability_id: u32) -> Option<CooldownSlotState> {
        self.slots
            .get(&(owner_id, ability_id))
            .map(|slot| slot.state)
    }

    #[must_use]
    pub fn shared_group_state(&self, owner_id: u64, group_id: u32) -> Option<SharedGroupState> {
        self.shared_groups.get(&(owner_id, group_id)).copied()
    }

    #[must_use]
    pub fn shared_group_remaining_us(&self, owner_id: u64, group_id: u32) -> u64 {
        self.shared_groups
            .get(&(owner_id, group_id))
            .map_or(0, |group| group.remaining_lock_us)
    }

    #[must_use]
    pub fn next_charge_in_us(&self, owner_id: u64, ability_id: u32) -> Option<u64> {
        self.slots
            .get(&(owner_id, ability_id))
            .map(|slot| compute_next_charge_in_us(slot.spec, slot.state))
    }

    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn shared_group_count(&self) -> usize {
        self.shared_groups.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty() && self.shared_groups.is_empty()
    }

    pub fn reset_for_pie(&mut self) {
        self.slots.clear();
        self.shared_groups.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(COOLDOWN_CHARGE_TRACKER_HASH_DOMAIN);

        hasher.write_u64(self.slots.len() as u64);
        for (&(owner_id, ability_id), slot) in &self.slots {
            hasher.write_u64(owner_id);
            hasher.write_u32(ability_id);
            hasher.write_u32(slot.spec.ability_id);
            hasher.write_u32(u32::from(slot.spec.max_charges));
            hasher.write_u64(slot.spec.recharge_duration_us);
            match slot.spec.shared_group_id {
                Some(group_id) => {
                    hasher.write_bool(true);
                    hasher.write_u32(group_id);
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u64(slot.spec.shared_lock_us);

            hasher.write_u32(u32::from(slot.state.current_charges));
            hasher.write_u64(slot.state.recharge_elapsed_us);
            hasher.write_bool(slot.state.paused);
            hasher.write_u32(slot.state.haste_bps);
        }

        hasher.write_u64(self.shared_groups.len() as u64);
        for (&(owner_id, group_id), group) in &self.shared_groups {
            hasher.write_u64(owner_id);
            hasher.write_u32(group_id);
            hasher.write_u64(group.remaining_lock_us);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for CooldownChargeTracker {
    fn participant_name(&self) -> &'static str {
        "cooldown_charge_tracker"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CooldownPieSnapshot {
            slots: self.slots.clone(),
            shared_groups: self.shared_groups.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.slots = saved.slots;
            self.shared_groups = saved.shared_groups;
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

    #[test]
    fn multi_charge_advance_preserves_remainder_and_clears_at_max() {
        let mut tracker = CooldownChargeTracker::new();
        let spec = CooldownSlotSpec {
            ability_id: 10,
            max_charges: 3,
            recharge_duration_us: 1_000_000,
            shared_group_id: None,
            shared_lock_us: 0,
        };
        tracker
            .register_slot_with_charges(1, spec, 0)
            .expect("register slot");

        tracker.advance(2_350_000);
        let state = tracker.slot_state(1, 10).expect("slot state");
        assert_eq!(state.current_charges, 2);
        assert_eq!(state.recharge_elapsed_us, 350_000);

        tracker.advance(900_000);
        let state_full = tracker.slot_state(1, 10).expect("slot state");
        assert_eq!(state_full.current_charges, 3);
        assert_eq!(state_full.recharge_elapsed_us, 0);
    }

    #[test]
    fn boundary_values_never_panic_or_overflow() {
        let mut tracker = CooldownChargeTracker::new();
        tracker
            .register_slot(
                1,
                CooldownSlotSpec {
                    ability_id: 1,
                    max_charges: 0,
                    recharge_duration_us: 0,
                    shared_group_id: None,
                    shared_lock_us: 0,
                },
            )
            .expect("zero max_charges");
        tracker
            .register_slot_with_charges(
                1,
                CooldownSlotSpec {
                    ability_id: 2,
                    max_charges: 2,
                    recharge_duration_us: 0,
                    shared_group_id: None,
                    shared_lock_us: 0,
                },
                0,
            )
            .expect("zero recharge_duration");
        tracker
            .register_slot_with_charges(
                1,
                CooldownSlotSpec {
                    ability_id: 3,
                    max_charges: 5,
                    recharge_duration_us: 100,
                    shared_group_id: Some(7),
                    shared_lock_us: 500,
                },
                1,
            )
            .expect("normal slot");
        tracker
            .set_haste_bps(1, 3, MAX_HASTE_BPS)
            .expect("max haste");

        assert_eq!(
            tracker.trigger(1, 1),
            TriggerOutcome::BlockedNoCharge {
                next_charge_in_us: u64::MAX
            }
        );
        assert_eq!(
            tracker.trigger(1, 3),
            TriggerOutcome::Consumed {
                remaining_charges: 0
            }
        );

        tracker.advance(u64::MAX);

        assert_eq!(tracker.slot_state(1, 1).expect("s1").current_charges, 0);
        assert_eq!(tracker.slot_state(1, 2).expect("s2").current_charges, 2);
        assert_eq!(tracker.slot_state(1, 3).expect("s3").current_charges, 5);
        assert_eq!(tracker.slot_state(1, 3).expect("s3").recharge_elapsed_us, 0);
        assert_eq!(tracker.shared_group_remaining_us(1, 7), 0);
    }

    #[test]
    fn duplicate_registration_updates_without_consuming_extra_capacity() {
        let mut tracker = CooldownChargeTracker::new();
        for i in 0..MAX_TRACKED_SLOTS {
            tracker
                .register_slot(
                    i as u64,
                    CooldownSlotSpec {
                        ability_id: 1,
                        max_charges: 1,
                        recharge_duration_us: 1_000,
                        shared_group_id: None,
                        shared_lock_us: 0,
                    },
                )
                .expect("within capacity");
        }
        assert_eq!(tracker.slot_count(), MAX_TRACKED_SLOTS);

        let err = tracker.register_slot(
            MAX_TRACKED_SLOTS as u64,
            CooldownSlotSpec {
                ability_id: 1,
                max_charges: 1,
                recharge_duration_us: 1_000,
                shared_group_id: None,
                shared_lock_us: 0,
            },
        );
        assert_eq!(
            err,
            Err(CooldownTrackerError::SlotCapacityExceeded {
                max_slots: MAX_TRACKED_SLOTS
            })
        );

        tracker
            .register_slot(
                0,
                CooldownSlotSpec {
                    ability_id: 1,
                    max_charges: 4,
                    recharge_duration_us: 2_000,
                    shared_group_id: None,
                    shared_lock_us: 0,
                },
            )
            .expect("duplicate key update must succeed at capacity");
        assert_eq!(tracker.slot_count(), MAX_TRACKED_SLOTS);
        assert_eq!(
            tracker.slot_state(0, 1).expect("updated").current_charges,
            4
        );
    }
}

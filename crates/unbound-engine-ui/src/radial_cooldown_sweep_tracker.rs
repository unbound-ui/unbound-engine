use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const RADIAL_COOLDOWN_SWEEP_TRACKER_HASH_DOMAIN: &[u8] =
    b"unbound.ui.radial_cooldown_sweep_tracker.v1";
pub const RADIAL_COOLDOWN_SWEEP_PIE_PARTICIPANT_NAME: &str = "ui::radial_cooldown_sweep_tracker";
pub const SWEEP_PROGRESS_MAX_BPS: u16 = 10_000;
pub const SWEEP_ANGLE_MAX_MDEG: u32 = 360_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooldownSlotConfig {
    pub slot_id: u32,
    pub gcd_group_id: u16,
    pub max_charges: u8,
    pub ready_pulse_duration_ms: u32,
    pub subsecond_threshold_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepSource {
    None,
    SlotCooldown,
    GlobalCooldown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CooldownDisplayLabel {
    Hidden,
    Seconds(u32),
    Tenths { whole_sec: u32, tenth: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadialSweepSnapshot {
    pub slot_id: u32,
    pub active_source: SweepSource,
    pub remaining_ms: u32,
    pub total_ms: u32,
    pub sweep_progress_bps: u16,
    pub sweep_angle_mdeg: u32,
    pub ready_pulse_bps: u16,
    pub charges_available: u8,
    pub display_label: CooldownDisplayLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotCooldownState {
    config: CooldownSlotConfig,
    remaining_ms: u32,
    total_ms: u32,
    charges_available: u8,
    ready_pulse_remaining_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GcdState {
    remaining_ms: u32,
    total_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RadialCooldownSweepPieSnapshot {
    slots: BTreeMap<u32, SlotCooldownState>,
    gcds: BTreeMap<u16, GcdState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RadialCooldownSweepTracker {
    slots: BTreeMap<u32, SlotCooldownState>,
    gcds: BTreeMap<u16, GcdState>,
    pie_snapshot: Option<RadialCooldownSweepPieSnapshot>,
}

impl RadialCooldownSweepTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_slot(&mut self, config: CooldownSlotConfig) {
        let normalized_config = CooldownSlotConfig {
            max_charges: config.max_charges.max(1),
            ..config
        };
        if let Some(existing) = self.slots.get_mut(&normalized_config.slot_id) {
            existing.config = normalized_config;
            existing.charges_available = existing
                .charges_available
                .min(normalized_config.max_charges);
            existing.ready_pulse_remaining_ms = existing
                .ready_pulse_remaining_ms
                .min(normalized_config.ready_pulse_duration_ms);
            if existing.charges_available >= normalized_config.max_charges {
                existing.remaining_ms = 0;
                existing.total_ms = 0;
            }
        } else {
            self.slots.insert(
                normalized_config.slot_id,
                SlotCooldownState {
                    config: normalized_config,
                    remaining_ms: 0,
                    total_ms: 0,
                    charges_available: normalized_config.max_charges,
                    ready_pulse_remaining_ms: 0,
                },
            );
        }
    }

    pub fn remove_slot(&mut self, slot_id: u32) -> bool {
        self.slots.remove(&slot_id).is_some()
    }

    pub fn sync_slot_cooldown(
        &mut self,
        slot_id: u32,
        remaining_ms: u32,
        total_ms: u32,
        charges_available: u8,
    ) {
        let Some(slot) = self.slots.get_mut(&slot_id) else {
            return;
        };
        let gcd_rem = if slot.config.gcd_group_id != 0 {
            self.gcds
                .get(&slot.config.gcd_group_id)
                .map_or(0, |g| g.remaining_ms)
        } else {
            0
        };
        let was_unavailable = slot.charges_available == 0 || gcd_rem > 0;
        let clamped_charges = charges_available.min(slot.config.max_charges);
        slot.charges_available = clamped_charges;
        if remaining_ms == 0 {
            slot.remaining_ms = 0;
            slot.total_ms = 0;
        } else {
            slot.remaining_ms = remaining_ms;
            slot.total_ms = total_ms;
        }
        let is_available_now = slot.charges_available > 0 && gcd_rem == 0;
        if !is_available_now {
            slot.ready_pulse_remaining_ms = 0;
        } else if was_unavailable && slot.config.ready_pulse_duration_ms > 0 {
            slot.ready_pulse_remaining_ms = slot.config.ready_pulse_duration_ms;
        }
    }

    pub fn trigger_gcd(&mut self, gcd_group_id: u16, duration_ms: u32) {
        if gcd_group_id == 0 {
            return;
        }
        if duration_ms == 0 {
            self.gcds.remove(&gcd_group_id);
            return;
        }
        self.gcds.insert(
            gcd_group_id,
            GcdState {
                remaining_ms: duration_ms,
                total_ms: duration_ms,
            },
        );
        for slot in self.slots.values_mut() {
            if slot.config.gcd_group_id == gcd_group_id {
                slot.ready_pulse_remaining_ms = 0;
            }
        }
    }

    pub fn clear_gcd(&mut self, gcd_group_id: u16) {
        self.gcds.remove(&gcd_group_id);
    }

    pub fn advance_ms(&mut self, delta_ms: u32) {
        if delta_ms == 0 {
            return;
        }
        let gcds_before = self.gcds.clone();
        self.gcds.retain(|_, gcd| {
            gcd.remaining_ms = gcd.remaining_ms.saturating_sub(delta_ms);
            gcd.remaining_ms > 0
        });
        for slot in self.slots.values_mut() {
            let gcd_before = if slot.config.gcd_group_id != 0 {
                gcds_before
                    .get(&slot.config.gcd_group_id)
                    .map_or(0, |g| g.remaining_ms)
            } else {
                0
            };
            let was_unavailable = slot.charges_available == 0 || gcd_before > 0;
            let time_to_charge = if slot.charges_available == 0 {
                slot.remaining_ms
            } else {
                0
            };
            let time_to_available = time_to_charge.max(gcd_before);

            slot.ready_pulse_remaining_ms = slot.ready_pulse_remaining_ms.saturating_sub(delta_ms);

            if slot.remaining_ms > 0 {
                if delta_ms < slot.remaining_ms {
                    slot.remaining_ms -= delta_ms;
                } else {
                    let leftover = u64::from(delta_ms - slot.remaining_ms);
                    slot.charges_available = slot
                        .charges_available
                        .saturating_add(1)
                        .min(slot.config.max_charges);
                    if slot.charges_available < slot.config.max_charges && slot.total_ms > 0 {
                        let missing = u64::from(slot.config.max_charges - slot.charges_available);
                        let cycle = u64::from(slot.total_ms);
                        let extra_charges = (leftover / cycle).min(missing);
                        slot.charges_available =
                            slot.charges_available.saturating_add(extra_charges as u8);
                        if slot.charges_available >= slot.config.max_charges {
                            slot.remaining_ms = 0;
                            slot.total_ms = 0;
                        } else {
                            let rem_in_cycle = (leftover % cycle) as u32;
                            slot.remaining_ms = slot.total_ms.saturating_sub(rem_in_cycle);
                        }
                    } else {
                        slot.remaining_ms = 0;
                        slot.total_ms = 0;
                    }
                }
            }

            let gcd_after = if slot.config.gcd_group_id != 0 {
                self.gcds
                    .get(&slot.config.gcd_group_id)
                    .map_or(0, |g| g.remaining_ms)
            } else {
                0
            };
            let is_available_now = slot.charges_available > 0 && gcd_after == 0;
            if was_unavailable && is_available_now && slot.config.ready_pulse_duration_ms > 0 {
                let overshoot = delta_ms.saturating_sub(time_to_available);
                slot.ready_pulse_remaining_ms = slot
                    .config
                    .ready_pulse_duration_ms
                    .saturating_sub(overshoot);
            }
        }
    }

    pub fn snapshot_slot(&self, slot_id: u32) -> Option<RadialSweepSnapshot> {
        let slot = self.slots.get(&slot_id)?;
        Some(self.build_snapshot(slot))
    }

    pub fn all_snapshots(&self) -> Vec<RadialSweepSnapshot> {
        self.slots
            .values()
            .map(|slot| self.build_snapshot(slot))
            .collect()
    }

    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(RADIAL_COOLDOWN_SWEEP_TRACKER_HASH_DOMAIN);
        hasher.write_u32(self.slots.len() as u32);
        for (&slot_id, slot) in &self.slots {
            hasher.write_u32(slot_id);
            hasher.write_u32(u32::from(slot.config.gcd_group_id));
            hasher.write_u32(u32::from(slot.config.max_charges));
            hasher.write_u32(slot.config.ready_pulse_duration_ms);
            hasher.write_u32(slot.config.subsecond_threshold_ms);
            hasher.write_u32(slot.remaining_ms);
            hasher.write_u32(slot.total_ms);
            hasher.write_u32(u32::from(slot.charges_available));
            hasher.write_u32(slot.ready_pulse_remaining_ms);
        }
        hasher.write_u32(self.gcds.len() as u32);
        for (&group_id, gcd) in &self.gcds {
            hasher.write_u32(u32::from(group_id));
            hasher.write_u32(gcd.remaining_ms);
            hasher.write_u32(gcd.total_ms);
        }
        hasher.finalize()
    }

    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        self.slots.clear();
        self.gcds.clear();
    }

    fn build_snapshot(&self, slot: &SlotCooldownState) -> RadialSweepSnapshot {
        let slot_rem = slot.remaining_ms;
        let slot_total = slot.total_ms;
        let (gcd_rem, gcd_total) = if slot.config.gcd_group_id != 0 {
            self.gcds
                .get(&slot.config.gcd_group_id)
                .map_or((0, 0), |g| (g.remaining_ms, g.total_ms))
        } else {
            (0, 0)
        };
        let (active_source, remaining_ms, total_ms) = if slot_rem == 0 && gcd_rem == 0 {
            (SweepSource::None, 0, 0)
        } else if slot_rem >= gcd_rem {
            (SweepSource::SlotCooldown, slot_rem, slot_total)
        } else {
            (SweepSource::GlobalCooldown, gcd_rem, gcd_total)
        };
        let sweep_progress_bps = compute_sweep_progress_bps(remaining_ms, total_ms);
        let sweep_angle_mdeg = compute_sweep_angle_mdeg(remaining_ms, total_ms);
        let ready_pulse_bps = compute_sweep_progress_bps(
            slot.ready_pulse_remaining_ms,
            slot.config.ready_pulse_duration_ms,
        );
        let display_label = compute_display_label(remaining_ms, slot.config.subsecond_threshold_ms);
        RadialSweepSnapshot {
            slot_id: slot.config.slot_id,
            active_source,
            remaining_ms,
            total_ms,
            sweep_progress_bps,
            sweep_angle_mdeg,
            ready_pulse_bps,
            charges_available: slot.charges_available,
            display_label,
        }
    }
}

impl PieParticipant for RadialCooldownSweepTracker {
    fn participant_name(&self) -> &'static str {
        RADIAL_COOLDOWN_SWEEP_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RadialCooldownSweepPieSnapshot {
            slots: self.slots.clone(),
            gcds: self.gcds.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.slots = snapshot.slots;
            self.gcds = snapshot.gcds;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn compute_sweep_progress_bps(remaining_ms: u32, total_ms: u32) -> u16 {
    if remaining_ms == 0 {
        return 0;
    }
    if total_ms == 0 || remaining_ms >= total_ms {
        return SWEEP_PROGRESS_MAX_BPS;
    }
    let num = u128::from(remaining_ms) * u128::from(SWEEP_PROGRESS_MAX_BPS);
    let den = u128::from(total_ms);
    let bps = (num + den / 2) / den;
    bps.min(u128::from(SWEEP_PROGRESS_MAX_BPS)) as u16
}

fn compute_sweep_angle_mdeg(remaining_ms: u32, total_ms: u32) -> u32 {
    if remaining_ms == 0 {
        return 0;
    }
    if total_ms == 0 || remaining_ms >= total_ms {
        return SWEEP_ANGLE_MAX_MDEG;
    }
    let num = u128::from(remaining_ms) * u128::from(SWEEP_ANGLE_MAX_MDEG);
    let den = u128::from(total_ms);
    let mdeg = (num + den / 2) / den;
    mdeg.min(u128::from(SWEEP_ANGLE_MAX_MDEG)) as u32
}

fn compute_display_label(remaining_ms: u32, subsecond_threshold_ms: u32) -> CooldownDisplayLabel {
    if remaining_ms == 0 {
        return CooldownDisplayLabel::Hidden;
    }
    if remaining_ms < subsecond_threshold_ms {
        let total_tenths = remaining_ms.div_ceil(100);
        let whole_sec = total_tenths / 10;
        let tenth = (total_tenths % 10) as u8;
        CooldownDisplayLabel::Tenths { whole_sec, tenth }
    } else {
        CooldownDisplayLabel::Seconds(remaining_ms.div_ceil(1000))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config(slot_id: u32) -> CooldownSlotConfig {
        CooldownSlotConfig {
            slot_id,
            gcd_group_id: 1,
            max_charges: 1,
            ready_pulse_duration_ms: 400,
            subsecond_threshold_ms: 1_000,
        }
    }

    #[test]
    fn unit_sweep_math_clamps_overflow_and_zero_total() {
        assert_eq!(compute_sweep_progress_bps(0, 0), 0);
        assert_eq!(compute_sweep_progress_bps(0, 5_000), 0);
        assert_eq!(compute_sweep_progress_bps(500, 0), SWEEP_PROGRESS_MAX_BPS);
        assert_eq!(
            compute_sweep_progress_bps(9_000, 4_000),
            SWEEP_PROGRESS_MAX_BPS
        );
        assert_eq!(compute_sweep_progress_bps(2_500, 10_000), 2_500);
        assert_eq!(compute_sweep_progress_bps(u32::MAX, u32::MAX), 10_000);

        assert_eq!(compute_sweep_angle_mdeg(0, 0), 0);
        assert_eq!(compute_sweep_angle_mdeg(500, 0), SWEEP_ANGLE_MAX_MDEG);
        assert_eq!(compute_sweep_angle_mdeg(9_000, 4_000), SWEEP_ANGLE_MAX_MDEG);
        assert_eq!(compute_sweep_angle_mdeg(2_500, 10_000), 90_000);
        assert_eq!(compute_sweep_angle_mdeg(u32::MAX, u32::MAX), 360_000);
    }

    #[test]
    fn unit_display_label_thresholds() {
        assert_eq!(
            compute_display_label(0, 1_000),
            CooldownDisplayLabel::Hidden
        );
        assert_eq!(
            compute_display_label(1, 1_000),
            CooldownDisplayLabel::Tenths {
                whole_sec: 0,
                tenth: 1
            }
        );
        assert_eq!(
            compute_display_label(900, 1_000),
            CooldownDisplayLabel::Tenths {
                whole_sec: 0,
                tenth: 9
            }
        );
        assert_eq!(
            compute_display_label(1_000, 1_000),
            CooldownDisplayLabel::Seconds(1)
        );
        assert_eq!(
            compute_display_label(1_001, 1_000),
            CooldownDisplayLabel::Seconds(2)
        );
        assert_eq!(
            compute_display_label(500, 0),
            CooldownDisplayLabel::Seconds(1)
        );
    }

    #[test]
    fn unit_register_duplicate_and_missing_slot_are_safe() {
        let mut tracker = RadialCooldownSweepTracker::new();
        tracker.sync_slot_cooldown(999, 1_000, 2_000, 0);
        assert!(!tracker.remove_slot(999));
        assert!(tracker.snapshot_slot(999).is_none());

        tracker.register_slot(CooldownSlotConfig {
            slot_id: 7,
            gcd_group_id: 0,
            max_charges: 0,
            ready_pulse_duration_ms: 0,
            subsecond_threshold_ms: 1_000,
        });
        let snap = tracker.snapshot_slot(7).expect("slot 7 must exist");
        assert_eq!(snap.charges_available, 1);

        tracker.register_slot(sample_config(7));
        tracker.advance_ms(0);
        assert!(tracker.remove_slot(7));
        assert!(tracker.snapshot_slot(7).is_none());
    }

    #[test]
    fn unit_pie_restore_without_capture_is_noop() {
        let mut tracker = RadialCooldownSweepTracker::new();
        tracker.register_slot(sample_config(1));
        let before = tracker.state_hash();
        tracker.restore_pie_snapshot();
        assert_eq!(tracker.state_hash(), before);
    }
}

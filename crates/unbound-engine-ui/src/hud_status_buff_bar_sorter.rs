use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for [`HudStatusBuffBarSorter::state_hash`].
pub const HUD_STATUS_BUFF_BAR_SORTER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.hud_status_buff_bar_sorter.v1";

/// PIE participant identifier for [`HudStatusBuffBarSorter`].
pub const HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME: &str = "ui_hud_status_buff_bar_sorter";

/// Default maximum number of visible status icon slots before folding into overflow.
pub const DEFAULT_MAX_VISIBLE_BUFF_SLOTS: usize = 8;

/// Default remaining-tick threshold at or below which a finite status icon blinks.
pub const DEFAULT_EXPIRING_BLINK_THRESHOLD_TICKS: u64 = 180;

/// Default half-period (in ticks) for deterministic blink phase toggling.
pub const DEFAULT_BLINK_HALF_PERIOD_TICKS: u64 = 15;

/// Deterministic identifier for an active HUD status effect entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusBuffId(pub u64);

/// Category of a HUD status effect icon.
///
/// Default deterministic sort precedence places urgent negative effects first:
/// `Debuff` > `Buff` > `Passive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusBuffCategory {
    Debuff,
    Buff,
    Passive,
}

impl StatusBuffCategory {
    /// Deterministic rank value (smaller value sorts earlier).
    #[must_use]
    pub const fn sort_rank(self) -> u8 {
        match self {
            Self::Debuff => 0,
            Self::Buff => 1,
            Self::Passive => 2,
        }
    }

    #[must_use]
    const fn hash_tag(self) -> u8 {
        self.sort_rank()
    }
}

/// Configuration for [`HudStatusBuffBarSorter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HudStatusBuffBarConfig {
    /// Maximum number of visible status slots; entries beyond this limit are folded.
    pub max_visible_slots: usize,
    /// Finite remaining-tick threshold at or below which an entry is marked expiring-blink.
    pub expiring_blink_threshold_ticks: u64,
    /// Half-period in ticks for toggling the deterministic blink phase (`0` = always on while expiring).
    pub blink_half_period_ticks: u64,
}

impl Default for HudStatusBuffBarConfig {
    fn default() -> Self {
        Self {
            max_visible_slots: DEFAULT_MAX_VISIBLE_BUFF_SLOTS,
            expiring_blink_threshold_ticks: DEFAULT_EXPIRING_BLINK_THRESHOLD_TICKS,
            blink_half_period_ticks: DEFAULT_BLINK_HALF_PERIOD_TICKS,
        }
    }
}

/// Active status effect entry tracked by [`HudStatusBuffBarSorter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusBuffEntry {
    pub buff_id: StatusBuffId,
    pub category: StatusBuffCategory,
    /// Higher value sorts earlier within the same pin/category tier.
    pub priority: u16,
    /// Remaining duration in simulation ticks; `None` represents a permanent/indefinite effect.
    pub remaining_ticks: Option<u64>,
    /// Stack count (must be >= 1).
    pub stacks: u16,
    /// Whether the status icon is pinned to the front of the bar.
    pub pinned: bool,
}

impl StatusBuffEntry {
    /// Constructs a new status buff entry.
    #[must_use]
    pub const fn new(
        buff_id: StatusBuffId,
        category: StatusBuffCategory,
        priority: u16,
        remaining_ticks: Option<u64>,
        stacks: u16,
        pinned: bool,
    ) -> Self {
        Self {
            buff_id,
            category,
            priority,
            remaining_ticks,
            stacks,
            pinned,
        }
    }

    /// Returns true if the entry has a finite remaining duration at or below `threshold_ticks`.
    #[must_use]
    pub const fn is_expiring(self, threshold_ticks: u64) -> bool {
        match self.remaining_ticks {
            Some(ticks) => ticks > 0 && ticks <= threshold_ticks,
            None => false,
        }
    }
}

/// Error returned when validating or mutating status entries in [`HudStatusBuffBarSorter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusBuffBarError {
    /// Stack count must be at least 1.
    ZeroStacks(StatusBuffId),
    /// A finite remaining duration must be at least 1 tick when inserted/updated.
    ZeroRemainingTicks(StatusBuffId),
}

impl fmt::Display for StatusBuffBarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroStacks(id) => {
                write!(f, "status buff {} must have stacks >= 1", id.0)
            }
            Self::ZeroRemainingTicks(id) => {
                write!(
                    f,
                    "status buff {} with finite duration must have remaining_ticks >= 1",
                    id.0
                )
            }
        }
    }
}

impl std::error::Error for StatusBuffBarError {}

/// Single visible slot in the resolved HUD status buff bar layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VisibleStatusBuffSlot {
    pub slot_index: usize,
    pub buff_id: StatusBuffId,
    pub category: StatusBuffCategory,
    pub priority: u16,
    pub remaining_ticks: Option<u64>,
    pub stacks: u16,
    pub pinned: bool,
    /// True when finite `remaining_ticks <= expiring_blink_threshold_ticks`.
    pub is_expiring_blink: bool,
    /// Deterministic blink visual phase (`true` = highlight phase, `false` when not expiring).
    pub blink_phase_on: bool,
}

/// Per-category counts (used for folded overflow summary).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatusBuffCategoryCounts {
    pub debuffs: usize,
    pub buffs: usize,
    pub passives: usize,
}

impl StatusBuffCategoryCounts {
    /// Total count across all categories.
    #[must_use]
    pub const fn total(self) -> usize {
        self.debuffs + self.buffs + self.passives
    }

    fn increment(&mut self, category: StatusBuffCategory) {
        match category {
            StatusBuffCategory::Debuff => self.debuffs += 1,
            StatusBuffCategory::Buff => self.buffs += 1,
            StatusBuffCategory::Passive => self.passives += 1,
        }
    }
}

/// Deterministic layout snapshot produced by [`HudStatusBuffBarSorter::compute_layout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBuffBarLayout {
    pub visible_slots: Vec<VisibleStatusBuffSlot>,
    pub overflow_count: usize,
    pub overflow_by_category: StatusBuffCategoryCounts,
    pub total_active_count: usize,
    pub expiring_visible_count: usize,
    pub expiring_overflow_count: usize,
}

#[derive(Debug, Clone)]
struct HudStatusBuffBarPieSnapshot {
    config: HudStatusBuffBarConfig,
    current_tick: u64,
    entries: BTreeMap<StatusBuffId, StatusBuffEntry>,
}

/// Pure-integer, deterministic HUD status buff/debuff bar priority sorter and overflow folder.
///
/// Sorting order (strict total order):
/// 1. `pinned`: pinned (`true`) before unpinned (`false`)
/// 2. `category`: `Debuff` > `Buff` > `Passive`
/// 3. `priority`: descending (higher value first)
/// 4. `remaining_ticks`: ascending (shorter remaining duration first; `None`/permanent last)
/// 5. `buff_id`: ascending (deterministic tie-breaker)
#[derive(Debug, Clone)]
pub struct HudStatusBuffBarSorter {
    config: HudStatusBuffBarConfig,
    current_tick: u64,
    entries: BTreeMap<StatusBuffId, StatusBuffEntry>,
    pie_snapshot: Option<HudStatusBuffBarPieSnapshot>,
}

impl Default for HudStatusBuffBarSorter {
    fn default() -> Self {
        Self::new(HudStatusBuffBarConfig::default())
    }
}

impl HudStatusBuffBarSorter {
    /// Creates a new sorter with the provided configuration.
    #[must_use]
    pub const fn new(config: HudStatusBuffBarConfig) -> Self {
        Self {
            config,
            current_tick: 0,
            entries: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> HudStatusBuffBarConfig {
        self.config
    }

    /// Updates the sorter configuration in place.
    pub fn set_config(&mut self, config: HudStatusBuffBarConfig) {
        self.config = config;
    }

    /// Updates the maximum visible slot limit.
    pub fn set_max_visible_slots(&mut self, max_visible_slots: usize) {
        self.config.max_visible_slots = max_visible_slots;
    }

    /// Updates the expiring-blink threshold in ticks.
    pub fn set_expiring_blink_threshold_ticks(&mut self, threshold_ticks: u64) {
        self.config.expiring_blink_threshold_ticks = threshold_ticks;
    }

    /// Returns the current monotonic simulation tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the number of active status entries.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if no active status entries are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up an active status entry by [`StatusBuffId`].
    #[must_use]
    pub fn get(&self, buff_id: StatusBuffId) -> Option<&StatusBuffEntry> {
        self.entries.get(&buff_id)
    }

    /// Inserts or replaces an active status entry after validating stacks and duration.
    pub fn upsert(
        &mut self,
        entry: StatusBuffEntry,
    ) -> Result<Option<StatusBuffEntry>, StatusBuffBarError> {
        if entry.stacks == 0 {
            return Err(StatusBuffBarError::ZeroStacks(entry.buff_id));
        }
        if entry.remaining_ticks == Some(0) {
            return Err(StatusBuffBarError::ZeroRemainingTicks(entry.buff_id));
        }
        Ok(self.entries.insert(entry.buff_id, entry))
    }

    /// Removes an active status entry by id.
    pub fn remove(&mut self, buff_id: StatusBuffId) -> Option<StatusBuffEntry> {
        self.entries.remove(&buff_id)
    }

    /// Toggles or sets the pinned flag for an existing entry; returns `true` if found.
    pub fn set_pinned(&mut self, buff_id: StatusBuffId, pinned: bool) -> bool {
        if let Some(entry) = self.entries.get_mut(&buff_id) {
            entry.pinned = pinned;
            true
        } else {
            false
        }
    }

    /// Updates stacks for an existing entry; returns `Err` if `stacks == 0`, `Ok(false)` if absent.
    pub fn set_stacks(
        &mut self,
        buff_id: StatusBuffId,
        stacks: u16,
    ) -> Result<bool, StatusBuffBarError> {
        if stacks == 0 {
            return Err(StatusBuffBarError::ZeroStacks(buff_id));
        }
        if let Some(entry) = self.entries.get_mut(&buff_id) {
            entry.stacks = stacks;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Clears all active status entries without changing configuration or tick.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Advances simulation time by `delta_ticks`, decrements finite durations, and removes
    /// expired entries (`remaining_ticks == 0`).
    ///
    /// Returns the removed [`StatusBuffId`] list in deterministic ascending order.
    pub fn advance_ticks(&mut self, delta_ticks: u64) -> Vec<StatusBuffId> {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);
        if delta_ticks == 0 {
            return Vec::new();
        }

        let mut expired = Vec::new();
        for (&id, entry) in &mut self.entries {
            if let Some(rem) = entry.remaining_ticks {
                let next = rem.saturating_sub(delta_ticks);
                if next == 0 {
                    expired.push(id);
                } else {
                    entry.remaining_ticks = Some(next);
                }
            }
        }

        for id in &expired {
            self.entries.remove(id);
        }

        expired
    }

    /// Computes the deterministic sorted visible slots and folded overflow counts.
    #[must_use]
    pub fn compute_layout(&self) -> StatusBuffBarLayout {
        let mut sorted: Vec<StatusBuffEntry> = self.entries.values().copied().collect();
        sorted.sort_by(compare_status_entries);

        let total_active_count = sorted.len();
        let visible_cap = self.config.max_visible_slots.min(total_active_count);
        let threshold = self.config.expiring_blink_threshold_ticks;
        let blink_on_phase = self.is_blink_phase_on();

        let mut visible_slots = Vec::with_capacity(visible_cap);
        let mut expiring_visible_count = 0usize;
        for (slot_index, entry) in sorted.iter().take(visible_cap).enumerate() {
            let is_expiring_blink = entry.is_expiring(threshold);
            if is_expiring_blink {
                expiring_visible_count += 1;
            }
            visible_slots.push(VisibleStatusBuffSlot {
                slot_index,
                buff_id: entry.buff_id,
                category: entry.category,
                priority: entry.priority,
                remaining_ticks: entry.remaining_ticks,
                stacks: entry.stacks,
                pinned: entry.pinned,
                is_expiring_blink,
                blink_phase_on: is_expiring_blink && blink_on_phase,
            });
        }

        let mut overflow_by_category = StatusBuffCategoryCounts::default();
        let mut expiring_overflow_count = 0usize;
        for entry in sorted.iter().skip(visible_cap) {
            overflow_by_category.increment(entry.category);
            if entry.is_expiring(threshold) {
                expiring_overflow_count += 1;
            }
        }

        StatusBuffBarLayout {
            visible_slots,
            overflow_count: total_active_count - visible_cap,
            overflow_by_category,
            total_active_count,
            expiring_visible_count,
            expiring_overflow_count,
        }
    }

    /// Computes a canonical BLAKE3 digest of all sorter state (config, tick, and active entries).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(HUD_STATUS_BUFF_BAR_SORTER_STATE_HASH_DOMAIN);
        hasher.write_u64(self.config.max_visible_slots as u64);
        hasher.write_u64(self.config.expiring_blink_threshold_ticks);
        hasher.write_u64(self.config.blink_half_period_ticks);
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.entries.len() as u64);

        for (&id, entry) in &self.entries {
            hasher.write_u64(id.0);
            hasher.write_u32(u32::from(entry.category.hash_tag()));
            hasher.write_u32(u32::from(entry.priority));
            match entry.remaining_ticks {
                Some(ticks) => {
                    hasher.write_u32(1);
                    hasher.write_u64(ticks);
                }
                None => {
                    hasher.write_u32(0);
                    hasher.write_u64(0);
                }
            }
            hasher.write_u32(u32::from(entry.stacks));
            hasher.write_u32(u32::from(entry.pinned));
        }

        hasher.finalize()
    }

    /// Returns the lowercase hexadecimal representation of [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Resets transient runtime state for PIE entry while preserving configuration.
    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.entries.clear();
    }

    #[must_use]
    const fn is_blink_phase_on(&self) -> bool {
        match self
            .current_tick
            .checked_div(self.config.blink_half_period_ticks)
        {
            Some(cycles) => cycles.is_multiple_of(2),
            None => true,
        }
    }
}

impl PieParticipant for HudStatusBuffBarSorter {
    fn participant_name(&self) -> &'static str {
        HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(HudStatusBuffBarPieSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            entries: self.entries.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.current_tick = snapshot.current_tick;
            self.entries = snapshot.entries;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn compare_status_entries(a: &StatusBuffEntry, b: &StatusBuffEntry) -> Ordering {
    // 1. Pinned entries first (true > false).
    b.pinned
        .cmp(&a.pinned)
        // 2. Category precedence: Debuff (0) < Buff (1) < Passive (2).
        .then_with(|| a.category.sort_rank().cmp(&b.category.sort_rank()))
        // 3. Priority descending (higher priority first).
        .then_with(|| b.priority.cmp(&a.priority))
        // 4. Remaining duration ascending (soonest to expire first; permanent None last).
        .then_with(|| {
            a.remaining_ticks
                .unwrap_or(u64::MAX)
                .cmp(&b.remaining_ticks.unwrap_or(u64::MAX))
        })
        // 5. Buff id ascending as strict deterministic tie-breaker.
        .then_with(|| a.buff_id.cmp(&b.buff_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_dimensional_sorting_respects_pin_category_priority_remaining_and_id() {
        let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
            max_visible_slots: 16,
            expiring_blink_threshold_ticks: 100,
            blink_half_period_ticks: 10,
        });

        let entries = [
            // Unpinned passive
            StatusBuffEntry::new(
                StatusBuffId(10),
                StatusBuffCategory::Passive,
                999,
                None,
                1,
                false,
            ),
            // Pinned passive (should beat unpinned debuff!)
            StatusBuffEntry::new(
                StatusBuffId(20),
                StatusBuffCategory::Passive,
                1,
                None,
                1,
                true,
            ),
            // Pinned debuff (beats pinned passive)
            StatusBuffEntry::new(
                StatusBuffId(30),
                StatusBuffCategory::Debuff,
                1,
                Some(500),
                2,
                true,
            ),
            // Unpinned debuff, priority 50, remaining 300
            StatusBuffEntry::new(
                StatusBuffId(40),
                StatusBuffCategory::Debuff,
                50,
                Some(300),
                1,
                false,
            ),
            // Unpinned debuff, priority 50, remaining 120 (shorter remaining -> earlier)
            StatusBuffEntry::new(
                StatusBuffId(45),
                StatusBuffCategory::Debuff,
                50,
                Some(120),
                1,
                false,
            ),
            // Unpinned debuff, priority 80 (higher priority -> earlier than priority 50)
            StatusBuffEntry::new(
                StatusBuffId(50),
                StatusBuffCategory::Debuff,
                80,
                Some(900),
                3,
                false,
            ),
            // Unpinned buff tie-break by buff_id ascending
            StatusBuffEntry::new(
                StatusBuffId(70),
                StatusBuffCategory::Buff,
                10,
                Some(200),
                1,
                false,
            ),
            StatusBuffEntry::new(
                StatusBuffId(60),
                StatusBuffCategory::Buff,
                10,
                Some(200),
                1,
                false,
            ),
            // Permanent buff vs finite buff at same priority (finite comes first)
            StatusBuffEntry::new(
                StatusBuffId(55),
                StatusBuffCategory::Buff,
                10,
                None,
                1,
                false,
            ),
        ];

        for entry in entries {
            sorter.upsert(entry).expect("valid entry");
        }

        let layout = sorter.compute_layout();
        let ordered_ids: Vec<u64> = layout
            .visible_slots
            .iter()
            .map(|slot| slot.buff_id.0)
            .collect();

        assert_eq!(ordered_ids, vec![30, 20, 50, 45, 40, 60, 70, 55, 10]);
        assert_eq!(layout.overflow_count, 0);
        assert_eq!(layout.total_active_count, 9);
    }

    #[test]
    fn overflow_folding_counts_total_and_category_breakdown() {
        let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
            max_visible_slots: 2,
            expiring_blink_threshold_ticks: 60,
            blink_half_period_ticks: 10,
        });

        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(1),
                StatusBuffCategory::Debuff,
                100,
                Some(40),
                1,
                false,
            ))
            .unwrap();
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(2),
                StatusBuffCategory::Debuff,
                50,
                Some(30),
                1,
                false,
            ))
            .unwrap();
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(3),
                StatusBuffCategory::Debuff,
                10,
                Some(20),
                1,
                false,
            ))
            .unwrap();
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(4),
                StatusBuffCategory::Buff,
                80,
                Some(50),
                2,
                false,
            ))
            .unwrap();
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(5),
                StatusBuffCategory::Passive,
                10,
                None,
                1,
                false,
            ))
            .unwrap();

        let layout = sorter.compute_layout();
        assert_eq!(layout.visible_slots.len(), 2);
        assert_eq!(layout.visible_slots[0].buff_id, StatusBuffId(1));
        assert_eq!(layout.visible_slots[1].buff_id, StatusBuffId(2));
        assert_eq!(layout.overflow_count, 3);
        assert_eq!(layout.overflow_by_category.debuffs, 1);
        assert_eq!(layout.overflow_by_category.buffs, 1);
        assert_eq!(layout.overflow_by_category.passives, 1);
        assert_eq!(layout.overflow_by_category.total(), 3);
        assert_eq!(layout.expiring_visible_count, 2);
        assert_eq!(layout.expiring_overflow_count, 2);
    }

    #[test]
    fn expiring_blink_threshold_phase_and_expiry_cleanup() {
        let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
            max_visible_slots: 4,
            expiring_blink_threshold_ticks: 50,
            blink_half_period_ticks: 10,
        });

        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(1),
                StatusBuffCategory::Buff,
                10,
                Some(60),
                1,
                false,
            ))
            .unwrap();
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(2),
                StatusBuffCategory::Passive,
                5,
                None,
                1,
                false,
            ))
            .unwrap();

        // At tick 0, remaining 60 > threshold 50 -> not blinking.
        let l0 = sorter.compute_layout();
        assert!(!l0.visible_slots[0].is_expiring_blink);
        assert!(!l0.visible_slots[0].blink_phase_on);
        assert!(!l0.visible_slots[1].is_expiring_blink);

        // Advance 10 ticks -> current_tick = 10 (phase off: 10/10 = 1 odd), remaining = 50 <= 50 -> blinking!
        let expired1 = sorter.advance_ticks(10);
        assert!(expired1.is_empty());
        let l1 = sorter.compute_layout();
        assert!(l1.visible_slots[0].is_expiring_blink);
        assert!(!l1.visible_slots[0].blink_phase_on);

        // Advance 10 more ticks -> current_tick = 20 (phase on: 20/10 = 2 even), remaining = 40.
        let expired2 = sorter.advance_ticks(10);
        assert!(expired2.is_empty());
        let l2 = sorter.compute_layout();
        assert!(l2.visible_slots[0].is_expiring_blink);
        assert!(l2.visible_slots[0].blink_phase_on);

        // Advance 40 more ticks -> buff 1 expires, permanent passive remains.
        let expired3 = sorter.advance_ticks(40);
        assert_eq!(expired3, vec![StatusBuffId(1)]);
        assert_eq!(sorter.active_count(), 1);
        assert!(sorter.get(StatusBuffId(1)).is_none());
        assert!(sorter.get(StatusBuffId(2)).is_some());
    }

    #[test]
    fn state_hash_is_insertion_order_independent_and_sensitive_to_mutations() {
        let e1 = StatusBuffEntry::new(
            StatusBuffId(101),
            StatusBuffCategory::Debuff,
            20,
            Some(90),
            2,
            false,
        );
        let e2 = StatusBuffEntry::new(
            StatusBuffId(202),
            StatusBuffCategory::Buff,
            10,
            None,
            1,
            true,
        );

        let mut a = HudStatusBuffBarSorter::default();
        a.upsert(e1).unwrap();
        a.upsert(e2).unwrap();

        let mut b = HudStatusBuffBarSorter::default();
        b.upsert(e2).unwrap();
        b.upsert(e1).unwrap();

        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.state_hash_hex(), b.state_hash_hex());
        assert_eq!(a.state_hash_hex().len(), 64);

        // Mutation must alter hash.
        b.set_stacks(StatusBuffId(101), 3).unwrap();
        assert_ne!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_state_hash() {
        let mut sorter = HudStatusBuffBarSorter::new(HudStatusBuffBarConfig {
            max_visible_slots: 6,
            expiring_blink_threshold_ticks: 120,
            blink_half_period_ticks: 12,
        });
        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(7),
                StatusBuffCategory::Buff,
                40,
                Some(300),
                3,
                true,
            ))
            .unwrap();
        let _ = sorter.advance_ticks(15);

        let pre_hash = PieParticipant::state_hash(&sorter);
        assert_eq!(
            sorter.participant_name(),
            HUD_STATUS_BUFF_BAR_SORTER_PIE_PARTICIPANT_NAME
        );

        sorter.capture_pie_snapshot();
        sorter.reset_pie_state();
        assert!(sorter.is_empty());
        assert_eq!(sorter.current_tick(), 0);
        assert_ne!(PieParticipant::state_hash(&sorter), pre_hash);

        sorter
            .upsert(StatusBuffEntry::new(
                StatusBuffId(999),
                StatusBuffCategory::Debuff,
                999,
                Some(10),
                9,
                false,
            ))
            .unwrap();
        sorter.set_max_visible_slots(2);

        sorter.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&sorter), pre_hash);
        assert_eq!(sorter.active_count(), 1);
        assert_eq!(sorter.current_tick(), 15);
        assert_eq!(sorter.config().max_visible_slots, 6);
    }

    #[test]
    fn validation_rejects_zero_stacks_and_zero_remaining_ticks() {
        let mut sorter = HudStatusBuffBarSorter::default();
        assert_eq!(
            sorter.upsert(StatusBuffEntry::new(
                StatusBuffId(1),
                StatusBuffCategory::Buff,
                1,
                Some(10),
                0,
                false,
            )),
            Err(StatusBuffBarError::ZeroStacks(StatusBuffId(1)))
        );
        assert_eq!(
            sorter.upsert(StatusBuffEntry::new(
                StatusBuffId(2),
                StatusBuffCategory::Debuff,
                1,
                Some(0),
                1,
                false,
            )),
            Err(StatusBuffBarError::ZeroRemainingTicks(StatusBuffId(2)))
        );
        assert_eq!(
            sorter.set_stacks(StatusBuffId(1), 0),
            Err(StatusBuffBarError::ZeroStacks(StatusBuffId(1)))
        );
    }
}

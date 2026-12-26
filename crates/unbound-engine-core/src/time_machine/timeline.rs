use std::collections::BTreeMap;

use crate::hash::LayeredWorldHash;
use crate::time_machine::TimeMachineError;
use crate::time_machine::snapshot::KeyframeSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionPolicy {
    RingOldest,
    SparseMinGap { min_protected_recent: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineConfig {
    pub keyframe_interval: u64,
    pub max_keyframes: usize,
    pub max_memory_bytes: usize,
    pub eviction_policy: EvictionPolicy,
    pub pin_earliest_keyframe: bool,
}

impl TimelineConfig {
    #[must_use]
    pub const fn new(
        keyframe_interval: u64,
        max_keyframes: usize,
        max_memory_bytes: usize,
        eviction_policy: EvictionPolicy,
        pin_earliest_keyframe: bool,
    ) -> Self {
        Self {
            keyframe_interval,
            max_keyframes,
            max_memory_bytes,
            eviction_policy,
            pin_earliest_keyframe,
        }
    }

    pub fn validate(&self) -> Result<(), TimeMachineError> {
        if self.keyframe_interval == 0 {
            return Err(TimeMachineError::InvalidConfig {
                reason: "keyframe_interval must be >= 1",
            });
        }
        if self.max_keyframes == 0 {
            return Err(TimeMachineError::InvalidConfig {
                reason: "max_keyframes must be >= 1",
            });
        }
        if self.max_memory_bytes == 0 {
            return Err(TimeMachineError::InvalidConfig {
                reason: "max_memory_bytes must be >= 1",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionSummary {
    pub evicted_ticks: Vec<u64>,
    pub reclaimed_bytes: usize,
    pub remaining_keyframes: usize,
    pub remaining_memory_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeekOutcome {
    pub target_tick: u64,
    pub restored_from_keyframe_tick: u64,
    pub replayed_ticks: u64,
    pub verified_hash: LayeredWorldHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchTakeoverOutcome {
    pub seek: SeekOutcome,
    pub branch_id: u64,
    pub parent_branch_id: u64,
    pub forked_from_tick: u64,
    pub branched_timeline: SnapshotTimeline,
}

pub trait TimeMachineDriver {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError>;

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError>;

    fn current_world_hash(&self) -> LayeredWorldHash;

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotTimeline {
    config: TimelineConfig,
    branch_id: u64,
    parent_branch_id: Option<u64>,
    forked_from_tick: Option<u64>,
    keyframes: BTreeMap<u64, KeyframeSnapshot>,
    hash_timeline: BTreeMap<u64, LayeredWorldHash>,
    input_tape: BTreeMap<u64, Vec<u8>>,
    memory_bytes: usize,
    evicted_count: u64,
}

impl SnapshotTimeline {
    pub fn new(branch_id: u64, config: TimelineConfig) -> Result<Self, TimeMachineError> {
        config.validate()?;
        Ok(Self {
            config,
            branch_id,
            parent_branch_id: None,
            forked_from_tick: None,
            keyframes: BTreeMap::new(),
            hash_timeline: BTreeMap::new(),
            input_tape: BTreeMap::new(),
            memory_bytes: 0,
            evicted_count: 0,
        })
    }

    #[must_use]
    pub const fn config(&self) -> TimelineConfig {
        self.config
    }

    #[must_use]
    pub const fn branch_id(&self) -> u64 {
        self.branch_id
    }

    #[must_use]
    pub const fn parent_branch_id(&self) -> Option<u64> {
        self.parent_branch_id
    }

    #[must_use]
    pub const fn forked_from_tick(&self) -> Option<u64> {
        self.forked_from_tick
    }

    #[must_use]
    pub const fn memory_bytes(&self) -> usize {
        self.memory_bytes
    }

    #[must_use]
    pub fn keyframe_count(&self) -> usize {
        self.keyframes.len()
    }

    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    #[must_use]
    pub fn keyframes(&self) -> &BTreeMap<u64, KeyframeSnapshot> {
        &self.keyframes
    }

    #[must_use]
    pub fn hash_timeline(&self) -> &BTreeMap<u64, LayeredWorldHash> {
        &self.hash_timeline
    }

    #[must_use]
    pub fn input_tape(&self) -> &BTreeMap<u64, Vec<u8>> {
        &self.input_tape
    }

    #[must_use]
    pub fn earliest_keyframe_tick(&self) -> Option<u64> {
        self.keyframes.keys().next().copied()
    }

    #[must_use]
    pub fn latest_keyframe_tick(&self) -> Option<u64> {
        self.keyframes.keys().next_back().copied()
    }

    #[must_use]
    pub fn earliest_tick(&self) -> Option<u64> {
        self.hash_timeline.keys().next().copied()
    }

    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        self.hash_timeline.keys().next_back().copied()
    }

    #[must_use]
    pub fn should_capture_keyframe(&self, tick: u64) -> bool {
        match self.latest_keyframe_tick() {
            None => true,
            Some(last_tick) => tick.saturating_sub(last_tick) >= self.config.keyframe_interval,
        }
    }

    #[must_use]
    pub fn keyframe_at(&self, tick: u64) -> Option<&KeyframeSnapshot> {
        self.keyframes.get(&tick)
    }

    #[must_use]
    pub fn hash_at(&self, tick: u64) -> Option<LayeredWorldHash> {
        self.hash_timeline.get(&tick).copied()
    }

    #[must_use]
    pub fn nearest_keyframe_at_or_before(&self, target_tick: u64) -> Option<&KeyframeSnapshot> {
        self.keyframes
            .range(..=target_tick)
            .next_back()
            .map(|(_, snapshot)| snapshot)
    }

    pub fn record_input(&mut self, tick: u64, payload: Vec<u8>) {
        self.input_tape.insert(tick, payload);
    }

    pub fn record_tick_hash(
        &mut self,
        tick: u64,
        world_hash: LayeredWorldHash,
    ) -> Result<(), TimeMachineError> {
        if !world_hash.verify_world_hash() {
            return Err(TimeMachineError::TamperedWorldHash { tick });
        }
        if let Some(latest) = self.latest_tick()
            && tick < latest
        {
            return Err(TimeMachineError::NonMonotonicTick {
                latest_tick: latest,
                attempted_tick: tick,
            });
        }
        self.hash_timeline.insert(tick, world_hash);
        Ok(())
    }

    pub fn record_keyframe(
        &mut self,
        snapshot: KeyframeSnapshot,
    ) -> Result<EvictionSummary, TimeMachineError> {
        snapshot.verify_integrity(false)?;
        let snapshot_bytes = snapshot.estimated_bytes();
        if snapshot_bytes > self.config.max_memory_bytes {
            return Err(TimeMachineError::SnapshotExceedsBudget {
                tick: snapshot.tick,
                snapshot_bytes,
                max_memory_bytes: self.config.max_memory_bytes,
            });
        }
        if let Some(latest) = self.latest_tick()
            && snapshot.tick < latest
        {
            return Err(TimeMachineError::NonMonotonicTick {
                latest_tick: latest,
                attempted_tick: snapshot.tick,
            });
        }

        let tick = snapshot.tick;
        let world_hash = snapshot.world_hash;

        if let Some(previous) = self.keyframes.insert(tick, snapshot) {
            self.memory_bytes = self.memory_bytes.saturating_sub(previous.estimated_bytes());
        }
        self.memory_bytes = self.memory_bytes.saturating_add(snapshot_bytes);
        self.hash_timeline.insert(tick, world_hash);

        let summary = self.enforce_budget(tick);
        Ok(summary)
    }

    fn enforce_budget(&mut self, protected_newest_tick: u64) -> EvictionSummary {
        let mut evicted_ticks = Vec::new();
        let mut reclaimed_bytes = 0_usize;

        while self.keyframes.len() > self.config.max_keyframes
            || self.memory_bytes > self.config.max_memory_bytes
        {
            let Some(victim_tick) = self.select_eviction_victim(protected_newest_tick) else {
                break;
            };
            if let Some(removed) = self.keyframes.remove(&victim_tick) {
                let bytes = removed.estimated_bytes();
                self.memory_bytes = self.memory_bytes.saturating_sub(bytes);
                reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
                evicted_ticks.push(victim_tick);
                self.evicted_count = self.evicted_count.saturating_add(1);
            } else {
                break;
            }
        }

        EvictionSummary {
            evicted_ticks,
            reclaimed_bytes,
            remaining_keyframes: self.keyframes.len(),
            remaining_memory_bytes: self.memory_bytes,
        }
    }

    fn select_eviction_victim(&self, protected_newest_tick: u64) -> Option<u64> {
        let ticks: Vec<u64> = self.keyframes.keys().copied().collect();
        if ticks.len() <= 1 {
            return None;
        }

        let earliest = ticks[0];
        let can_protect_earliest = self.config.pin_earliest_keyframe && ticks.len() > 2;

        match self.config.eviction_policy {
            EvictionPolicy::RingOldest => ticks
                .iter()
                .copied()
                .find(|&tick| {
                    tick != protected_newest_tick && (!can_protect_earliest || tick != earliest)
                })
                .or_else(|| {
                    ticks
                        .iter()
                        .copied()
                        .find(|&tick| tick != protected_newest_tick)
                }),
            EvictionPolicy::SparseMinGap {
                min_protected_recent,
            } => {
                let protect_tail = min_protected_recent.max(1);
                let protected_start_idx = ticks.len().saturating_sub(protect_tail);
                let mut best_victim: Option<(u64, u64)> = None;

                for idx in 0..ticks.len() {
                    let tick = ticks[idx];
                    if tick == protected_newest_tick {
                        continue;
                    }
                    if can_protect_earliest && tick == earliest {
                        continue;
                    }
                    if idx >= protected_start_idx {
                        continue;
                    }

                    let span = if idx > 0 && idx + 1 < ticks.len() {
                        ticks[idx + 1].saturating_sub(ticks[idx - 1])
                    } else if idx + 1 < ticks.len() {
                        ticks[idx + 1].saturating_sub(tick)
                    } else {
                        u64::MAX
                    };

                    match best_victim {
                        None => best_victim = Some((span, tick)),
                        Some((best_span, best_tick)) => {
                            if span < best_span || (span == best_span && tick < best_tick) {
                                best_victim = Some((span, tick));
                            }
                        }
                    }
                }

                best_victim.map(|(_, tick)| tick).or_else(|| {
                    ticks
                        .iter()
                        .copied()
                        .find(|&tick| {
                            tick != protected_newest_tick
                                && (!can_protect_earliest || tick != earliest)
                        })
                        .or_else(|| {
                            ticks
                                .iter()
                                .copied()
                                .find(|&tick| tick != protected_newest_tick)
                        })
                })
            }
        }
    }

    pub fn seek_to_tick<D: TimeMachineDriver>(
        &self,
        target_tick: u64,
        driver: &mut D,
    ) -> Result<SeekOutcome, TimeMachineError> {
        let Some(latest) = self.latest_tick() else {
            return Err(TimeMachineError::TargetTickOutOfRange {
                target_tick,
                latest_tick: None,
            });
        };
        if target_tick > latest {
            return Err(TimeMachineError::TargetTickOutOfRange {
                target_tick,
                latest_tick: Some(latest),
            });
        }

        let Some(keyframe) = self.nearest_keyframe_at_or_before(target_tick) else {
            return Err(TimeMachineError::NoPrecedingKeyframe {
                target_tick,
                earliest_keyframe_tick: self.earliest_keyframe_tick(),
            });
        };

        driver.restore_keyframe(keyframe)?;
        let restored_hash = driver.current_world_hash();
        let restore_diag = keyframe.world_hash.diagnose_against(&restored_hash);
        if !restore_diag.is_consistent() {
            return Err(TimeMachineError::RestoreHashMismatch {
                tick: keyframe.tick,
                diagnostic: Box::new(restore_diag),
            });
        }

        let mut current_hash = restored_hash;
        let mut replayed_ticks = 0_u64;

        for tick in (keyframe.tick + 1)..=target_tick {
            let input = self.input_tape.get(&tick).map(Vec::as_slice);
            current_hash = driver.step_tick(tick, input)?;
            replayed_ticks = replayed_ticks.saturating_add(1);

            if let Some(expected_hash) = self.hash_timeline.get(&tick) {
                let diag = expected_hash.diagnose_against(&current_hash);
                if !diag.is_consistent() {
                    return Err(TimeMachineError::ReplayDivergence {
                        tick,
                        diagnostic: Box::new(diag),
                    });
                }
            }
        }

        if let Some(expected_target) = self.hash_timeline.get(&target_tick) {
            let diag = expected_target.diagnose_against(&current_hash);
            if !diag.is_consistent() {
                return Err(TimeMachineError::ReplayDivergence {
                    tick: target_tick,
                    diagnostic: Box::new(diag),
                });
            }
        }

        Ok(SeekOutcome {
            target_tick,
            restored_from_keyframe_tick: keyframe.tick,
            replayed_ticks,
            verified_hash: current_hash,
        })
    }

    pub fn branch_takeover<D: TimeMachineDriver>(
        &self,
        fork_tick: u64,
        new_branch_id: u64,
        driver: &mut D,
    ) -> Result<BranchTakeoverOutcome, TimeMachineError> {
        let seek = self.seek_to_tick(fork_tick, driver)?;

        let mut branched_keyframes = BTreeMap::new();
        let mut branched_memory = 0_usize;
        for (&tick, snapshot) in self.keyframes.range(..=fork_tick) {
            branched_memory = branched_memory.saturating_add(snapshot.estimated_bytes());
            branched_keyframes.insert(tick, snapshot.clone());
        }

        let branched_hashes: BTreeMap<u64, LayeredWorldHash> = self
            .hash_timeline
            .range(..=fork_tick)
            .map(|(&tick, &hash)| (tick, hash))
            .collect();

        let branched_inputs: BTreeMap<u64, Vec<u8>> = self
            .input_tape
            .range(..=fork_tick)
            .map(|(&tick, bytes)| (tick, bytes.clone()))
            .collect();

        let mut branched_timeline = Self {
            config: self.config,
            branch_id: new_branch_id,
            parent_branch_id: Some(self.branch_id),
            forked_from_tick: Some(fork_tick),
            keyframes: branched_keyframes,
            hash_timeline: branched_hashes,
            input_tape: branched_inputs,
            memory_bytes: branched_memory,
            evicted_count: 0,
        };

        if !branched_timeline.keyframes.contains_key(&fork_tick) {
            let anchor = driver.capture_keyframe(fork_tick)?;
            let anchor_diag = seek.verified_hash.diagnose_against(&anchor.world_hash);
            if !anchor_diag.is_consistent() {
                return Err(TimeMachineError::RestoreHashMismatch {
                    tick: fork_tick,
                    diagnostic: Box::new(anchor_diag),
                });
            }
            let _ = branched_timeline.record_keyframe(anchor)?;
        }

        Ok(BranchTakeoverOutcome {
            seek,
            branch_id: new_branch_id,
            parent_branch_id: self.branch_id,
            forked_from_tick: fork_tick,
            branched_timeline,
        })
    }
}

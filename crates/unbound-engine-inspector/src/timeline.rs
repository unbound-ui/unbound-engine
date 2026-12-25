//! Bounded fixed-capacity headless frame timeline ring buffer (pure CPU, deterministic).
//!
//! Pre-allocates a fixed number of slots (default [`DEFAULT_TIMELINE_CAPACITY`] = 120 frames)
//! to store recent [`StepExecutionReport`] summaries and 6-layer hash trajectories without
//! unbounded heap growth. Supports deterministic tick-range slicing, JSON/RON export, and
//! zero-leak [`FrameTimelineRing::reset`] for PIE lifecycle integration.

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;
use crate::protocol::{
    SnapshotFormat, StepExecutionReport, deserialize_json, deserialize_ron, serialize_json,
    serialize_ron,
};

/// Default pre-allocated capacity for [`FrameTimelineRing`] (120 frames).
pub const DEFAULT_TIMELINE_CAPACITY: usize = 120;

/// Serializable chronological snapshot exported from [`FrameTimelineRing`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameTimelineSnapshot {
    /// Fixed slot capacity of the originating ring buffer.
    pub capacity: usize,
    /// Total number of frame reports pushed since creation or last [`FrameTimelineRing::reset`].
    pub total_recorded: u64,
    /// Buffered [`StepExecutionReport`] entries ordered from oldest to newest.
    pub entries: Vec<StepExecutionReport>,
}

impl FrameTimelineSnapshot {
    /// Serializes this timeline snapshot into a deterministic compact JSON string.
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// Deserializes a [`FrameTimelineSnapshot`] from a JSON string.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    /// Serializes this timeline snapshot into a deterministic human-readable RON string.
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// Deserializes a [`FrameTimelineSnapshot`] from a RON string.
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

/// Pre-allocated fixed-capacity ring buffer recording recent [`StepExecutionReport`] frames.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameTimelineRing {
    slots: Vec<Option<StepExecutionReport>>,
    write_cursor: usize,
    len: usize,
    total_recorded: u64,
}

impl Default for FrameTimelineRing {
    fn default() -> Self {
        Self::new(DEFAULT_TIMELINE_CAPACITY)
    }
}

impl FrameTimelineRing {
    /// Creates a pre-allocated ring buffer with the given fixed capacity (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            slots: vec![None; cap],
            write_cursor: 0,
            len: 0,
            total_recorded: 0,
        }
    }

    /// Returns the fixed pre-allocated capacity of this ring buffer.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the number of frame reports currently retained in the buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no frame reports are currently buffered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the total number of frame reports recorded since creation or last [`Self::reset`].
    #[must_use]
    pub const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    /// Returns the number of oldest frame reports overwritten due to ring capacity wrap-around.
    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.total_recorded.saturating_sub(self.len as u64)
    }

    /// Pushes a [`StepExecutionReport`] into the ring buffer, overwriting the oldest slot when full.
    pub fn push(&mut self, report: StepExecutionReport) {
        let cap = self.slots.len();
        self.slots[self.write_cursor] = Some(report);
        self.write_cursor = (self.write_cursor + 1) % cap;
        if self.len < cap {
            self.len += 1;
        }
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    /// Returns the most recently pushed [`StepExecutionReport`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<&StepExecutionReport> {
        if self.len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let idx = (self.write_cursor + cap - 1) % cap;
        self.slots[idx].as_ref()
    }

    /// Returns the oldest retained [`StepExecutionReport`], if any.
    #[must_use]
    pub fn oldest(&self) -> Option<&StepExecutionReport> {
        if self.len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let idx = (self.write_cursor + cap - self.len) % cap;
        self.slots[idx].as_ref()
    }

    /// Returns references to all retained reports ordered from oldest to newest.
    #[must_use]
    pub fn entries_chronological(&self) -> Vec<&StepExecutionReport> {
        let mut out = Vec::with_capacity(self.len);
        if self.len == 0 {
            return out;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref() {
                out.push(entry);
            }
        }
        out
    }

    /// Queries all retained reports whose `tick` falls within the inclusive range `[start_tick, end_tick]`.
    ///
    /// Preserves chronological (oldest-to-newest) order. Returns an empty `Vec` if `start_tick > end_tick`.
    #[must_use]
    pub fn query_tick_range(&self, start_tick: u64, end_tick: u64) -> Vec<&StepExecutionReport> {
        if start_tick > end_tick || self.len == 0 {
            return Vec::new();
        }
        self.entries_chronological()
            .into_iter()
            .filter(|entry| entry.tick >= start_tick && entry.tick <= end_tick)
            .collect()
    }

    /// Captures a serializable [`FrameTimelineSnapshot`] of all currently retained frames.
    #[must_use]
    pub fn snapshot(&self) -> FrameTimelineSnapshot {
        let entries = self.entries_chronological().into_iter().cloned().collect();
        FrameTimelineSnapshot {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries,
        }
    }

    /// Captures a serializable [`FrameTimelineSnapshot`] restricted to ticks in `[start_tick, end_tick]`.
    #[must_use]
    pub fn snapshot_tick_range(&self, start_tick: u64, end_tick: u64) -> FrameTimelineSnapshot {
        let entries = self
            .query_tick_range(start_tick, end_tick)
            .into_iter()
            .cloned()
            .collect();
        FrameTimelineSnapshot {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries,
        }
    }

    /// Exports the full retained timeline as a deterministic compact JSON string.
    pub fn to_json(&self) -> Result<String, InspectorError> {
        self.snapshot().to_json()
    }

    /// Exports the full retained timeline as a deterministic human-readable RON string.
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        self.snapshot().to_ron()
    }

    /// Exports the full retained timeline in the requested [`SnapshotFormat`].
    pub fn export(&self, format: SnapshotFormat) -> Result<String, InspectorError> {
        match format {
            SnapshotFormat::Json => self.to_json(),
            SnapshotFormat::Ron => self.to_ron(),
        }
    }

    /// Clears all buffered frame reports and resets counters while preserving pre-allocated capacity.
    ///
    /// Guarantees PIE zero-leak cleanup without heap reallocation.
    pub fn reset(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
        self.write_cursor = 0;
        self.len = 0;
        self.total_recorded = 0;
    }
}

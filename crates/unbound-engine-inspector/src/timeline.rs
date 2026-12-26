use serde::{Deserialize, Serialize};

use crate::error::InspectorError;
use crate::protocol::{
    SnapshotFormat, StepExecutionReport, deserialize_json, deserialize_ron, serialize_json,
    serialize_ron,
};

pub const DEFAULT_TIMELINE_CAPACITY: usize = 120;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrameTimelineSnapshot {
    pub capacity: usize,
    pub total_recorded: u64,
    pub entries: Vec<StepExecutionReport>,
}

impl FrameTimelineSnapshot {
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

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

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    #[must_use]
    pub const fn evicted_count(&self) -> u64 {
        self.total_recorded.saturating_sub(self.len as u64)
    }

    pub fn push(&mut self, report: StepExecutionReport) {
        let cap = self.slots.len();
        self.slots[self.write_cursor] = Some(report);
        self.write_cursor = (self.write_cursor + 1) % cap;
        if self.len < cap {
            self.len += 1;
        }
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    #[must_use]
    pub fn latest(&self) -> Option<&StepExecutionReport> {
        if self.len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let idx = (self.write_cursor + cap - 1) % cap;
        self.slots[idx].as_ref()
    }

    #[must_use]
    pub fn oldest(&self) -> Option<&StepExecutionReport> {
        if self.len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let idx = (self.write_cursor + cap - self.len) % cap;
        self.slots[idx].as_ref()
    }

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

    #[must_use]
    pub fn snapshot(&self) -> FrameTimelineSnapshot {
        let entries = self.entries_chronological().into_iter().cloned().collect();
        FrameTimelineSnapshot {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries,
        }
    }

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

    pub fn to_json(&self) -> Result<String, InspectorError> {
        self.snapshot().to_json()
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        self.snapshot().to_ron()
    }

    pub fn export(&self, format: SnapshotFormat) -> Result<String, InspectorError> {
        match format {
            SnapshotFormat::Json => self.to_json(),
            SnapshotFormat::Ron => self.to_ron(),
        }
    }

    pub fn reset(&mut self) {
        self.slots.fill(None);
        self.write_cursor = 0;
        self.len = 0;
        self.total_recorded = 0;
    }
}

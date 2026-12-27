use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;
use crate::protocol::{
    SnapshotFormat, StepExecutionReport, deserialize_json, deserialize_ron, serialize_json,
    serialize_json_into, serialize_ron,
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

    pub fn to_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_json_into(self, out)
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
    pub fn get_chronological(&self, index: usize) -> Option<&StepExecutionReport> {
        if index >= self.len {
            return None;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        let idx = (start + index) % cap;
        self.slots[idx].as_ref()
    }

    #[must_use]
    pub fn find_by_tick(&self, tick: u64) -> Option<&StepExecutionReport> {
        if self.len == 0 {
            return None;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref()
                && entry.tick == tick
            {
                return Some(entry);
            }
        }
        None
    }

    #[must_use]
    pub fn entries_chronological(&self) -> Vec<&StepExecutionReport> {
        let mut out = Vec::with_capacity(self.len);
        self.entries_chronological_into(&mut out);
        out
    }

    pub fn entries_chronological_into<'a>(&'a self, out: &mut Vec<&'a StepExecutionReport>) {
        out.clear();
        if self.len == 0 {
            return;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref() {
                out.push(entry);
            }
        }
    }

    #[must_use]
    pub fn query_tick_range(&self, start_tick: u64, end_tick: u64) -> Vec<&StepExecutionReport> {
        let mut out = Vec::new();
        self.query_tick_range_into(start_tick, end_tick, &mut out);
        out
    }

    pub fn query_tick_range_into<'a>(
        &'a self,
        start_tick: u64,
        end_tick: u64,
        out: &mut Vec<&'a StepExecutionReport>,
    ) {
        out.clear();
        if start_tick > end_tick || self.len == 0 {
            return;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref()
                && entry.tick >= start_tick
                && entry.tick <= end_tick
            {
                out.push(entry);
            }
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> FrameTimelineSnapshot {
        let mut out = FrameTimelineSnapshot {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries: Vec::with_capacity(self.len),
        };
        self.snapshot_into(&mut out);
        out
    }

    pub fn snapshot_into(&self, out: &mut FrameTimelineSnapshot) {
        out.capacity = self.capacity();
        out.total_recorded = self.total_recorded;
        out.entries.clear();
        if self.len == 0 {
            return;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref() {
                out.entries.push(entry.clone());
            }
        }
    }

    #[must_use]
    pub fn snapshot_tick_range(&self, start_tick: u64, end_tick: u64) -> FrameTimelineSnapshot {
        let mut out = FrameTimelineSnapshot {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries: Vec::new(),
        };
        self.snapshot_tick_range_into(start_tick, end_tick, &mut out);
        out
    }

    pub fn snapshot_tick_range_into(
        &self,
        start_tick: u64,
        end_tick: u64,
        out: &mut FrameTimelineSnapshot,
    ) {
        out.capacity = self.capacity();
        out.total_recorded = self.total_recorded;
        out.entries.clear();
        if start_tick > end_tick || self.len == 0 {
            return;
        }
        let cap = self.slots.len();
        let start = (self.write_cursor + cap - self.len) % cap;
        for offset in 0..self.len {
            let idx = (start + offset) % cap;
            if let Some(entry) = self.slots[idx].as_ref()
                && entry.tick >= start_tick
                && entry.tick <= end_tick
            {
                out.entries.push(entry.clone());
            }
        }
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::new();
        self.to_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    pub fn to_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        let view = FrameTimelineSnapshotRef {
            capacity: self.capacity(),
            total_recorded: self.total_recorded,
            entries: FrameTimelineEntriesSeq { ring: self },
        };
        serialize_json_into(&view, out)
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

    pub fn export_into(
        &self,
        format: SnapshotFormat,
        out: &mut Vec<u8>,
    ) -> Result<(), InspectorError> {
        match format {
            SnapshotFormat::Json => self.to_json_into(out),
            SnapshotFormat::Ron => {
                out.clear();
                let ron = self.to_ron()?;
                out.extend_from_slice(ron.as_bytes());
                Ok(())
            }
        }
    }

    pub fn reset(&mut self) {
        self.slots.fill(None);
        self.write_cursor = 0;
        self.len = 0;
        self.total_recorded = 0;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimelinePlaybackState {
    #[default]
    Stopped,
    Playing,
    Paused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineMarker {
    pub tick: u64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelinePanel {
    ring: FrameTimelineRing,
    playback_state: TimelinePlaybackState,
    playhead_tick: u64,
    start_tick: u64,
    end_tick: u64,
    looping: bool,
    playback_rate: f32,
    zoom: f32,
    selected_tick: Option<u64>,
    markers: BTreeMap<u64, String>,
}

impl Default for TimelinePanel {
    fn default() -> Self {
        Self::new()
    }
}

impl TimelinePanel {
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_TIMELINE_CAPACITY)
    }

    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            ring: FrameTimelineRing::new(capacity),
            playback_state: TimelinePlaybackState::Stopped,
            playhead_tick: 0,
            start_tick: 0,
            end_tick: 0,
            looping: false,
            playback_rate: 1.0,
            zoom: 1.0,
            selected_tick: None,
            markers: BTreeMap::new(),
        }
    }

    pub fn record_step(&mut self, report: StepExecutionReport) {
        let tick = report.tick;
        self.ring.push(report);
        self.start_tick = self.ring.oldest().map_or(0, |entry| entry.tick);
        self.end_tick = self.ring.latest().map_or(tick, |entry| entry.tick);
        if self.playback_state != TimelinePlaybackState::Paused {
            self.playhead_tick = tick;
        } else {
            self.playhead_tick = self.playhead_tick.clamp(self.start_tick, self.end_tick);
        }
    }

    pub fn play(&mut self) {
        self.playback_state = TimelinePlaybackState::Playing;
    }

    pub fn pause(&mut self) {
        self.playback_state = TimelinePlaybackState::Paused;
    }

    pub fn stop(&mut self) {
        self.playback_state = TimelinePlaybackState::Stopped;
        self.playhead_tick = self.start_tick;
    }

    pub fn toggle_play_pause(&mut self) -> TimelinePlaybackState {
        self.playback_state = match self.playback_state {
            TimelinePlaybackState::Playing => TimelinePlaybackState::Paused,
            TimelinePlaybackState::Stopped | TimelinePlaybackState::Paused => {
                TimelinePlaybackState::Playing
            }
        };
        self.playback_state
    }

    pub fn scrub_to(&mut self, tick: u64) -> u64 {
        let clamped = tick.clamp(self.start_tick, self.end_tick);
        self.playhead_tick = clamped;
        self.selected_tick = Some(clamped);
        clamped
    }

    pub fn step_forward(&mut self) -> u64 {
        if self.playhead_tick >= self.end_tick {
            if self.looping {
                self.playhead_tick = self.start_tick;
            }
        } else {
            self.playhead_tick = self.playhead_tick.saturating_add(1);
        }
        self.selected_tick = Some(self.playhead_tick);
        self.playhead_tick
    }

    pub fn step_backward(&mut self) -> u64 {
        if self.playhead_tick <= self.start_tick {
            if self.looping {
                self.playhead_tick = self.end_tick;
            }
        } else {
            self.playhead_tick = self.playhead_tick.saturating_sub(1);
        }
        self.selected_tick = Some(self.playhead_tick);
        self.playhead_tick
    }

    pub fn set_looping(&mut self, looping: bool) {
        self.looping = looping;
    }

    #[must_use]
    pub const fn is_looping(&self) -> bool {
        self.looping
    }

    pub fn set_playback_rate(&mut self, rate: f32) {
        if rate.is_finite() {
            self.playback_rate = rate.clamp(0.1, 8.0);
        }
    }

    #[must_use]
    pub const fn playback_rate(&self) -> f32 {
        self.playback_rate
    }

    pub fn set_zoom(&mut self, zoom: f32) {
        if zoom.is_finite() {
            self.zoom = zoom.clamp(0.1, 16.0);
        }
    }

    #[must_use]
    pub const fn zoom(&self) -> f32 {
        self.zoom
    }

    pub fn add_marker(&mut self, tick: u64, label: impl Into<String>) {
        self.markers.insert(tick, label.into());
    }

    pub fn remove_marker(&mut self, tick: u64) -> Option<String> {
        self.markers.remove(&tick)
    }

    #[must_use]
    pub fn markers(&self) -> Vec<TimelineMarker> {
        self.markers
            .iter()
            .map(|(tick, label)| TimelineMarker {
                tick: *tick,
                label: label.clone(),
            })
            .collect()
    }

    pub fn select_tick(&mut self, tick: Option<u64>) {
        self.selected_tick = tick.map(|t| t.clamp(self.start_tick, self.end_tick));
    }

    #[must_use]
    pub const fn selected_tick(&self) -> Option<u64> {
        self.selected_tick
    }

    #[must_use]
    pub fn selected_report(&self) -> Option<&StepExecutionReport> {
        let target = self.selected_tick?;
        self.ring.find_by_tick(target)
    }

    #[must_use]
    pub const fn ring(&self) -> &FrameTimelineRing {
        &self.ring
    }

    #[must_use]
    pub const fn playback_state(&self) -> TimelinePlaybackState {
        self.playback_state
    }

    #[must_use]
    pub const fn playhead_tick(&self) -> u64 {
        self.playhead_tick
    }

    #[must_use]
    pub const fn tick_range(&self) -> (u64, u64) {
        (self.start_tick, self.end_tick)
    }

    pub fn reset(&mut self) {
        self.ring.reset();
        self.playback_state = TimelinePlaybackState::Stopped;
        self.playhead_tick = 0;
        self.start_tick = 0;
        self.end_tick = 0;
        self.looping = false;
        self.playback_rate = 1.0;
        self.zoom = 1.0;
        self.selected_tick = None;
        self.markers.clear();
    }
}

#[derive(Serialize)]
struct FrameTimelineSnapshotRef<'a> {
    capacity: usize,
    total_recorded: u64,
    entries: FrameTimelineEntriesSeq<'a>,
}

struct FrameTimelineEntriesSeq<'a> {
    ring: &'a FrameTimelineRing,
}

impl Serialize for FrameTimelineEntriesSeq<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;

        let mut seq = serializer.serialize_seq(Some(self.ring.len))?;
        if self.ring.len > 0 {
            let cap = self.ring.slots.len();
            let start = (self.ring.write_cursor + cap - self.ring.len) % cap;
            for offset in 0..self.ring.len {
                let idx = (start + offset) % cap;
                if let Some(entry) = self.ring.slots[idx].as_ref() {
                    seq.serialize_element(entry)?;
                }
            }
        }
        seq.end()
    }
}

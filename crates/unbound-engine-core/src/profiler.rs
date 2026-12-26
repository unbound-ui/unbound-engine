use crate::app::Stage;
use crate::perf::{AllocSnapshot, SimPerfRecorder};

pub const DEFAULT_TRACE_RING_FRAMES: usize = 256;
pub const DEFAULT_MAX_SPANS_PER_FRAME: usize = 4_096;
pub const DEFAULT_MAX_TOTAL_SPANS: usize = 65_536;
pub const DEFAULT_MAX_INTERNED_NAMES: usize = 1_024;
pub const MAX_SPAN_DEPTH: usize = 64;
pub const DEFAULT_FRAME_BUDGET_US: u64 = 16_667;
pub const DEFAULT_MAX_SPIKE_FRAMES: usize = 32;

const UNKNOWN_SPAN_NAME: &str = "<unknown>";
const FRAME_ROOT_SPAN_NAME: &str = "Frame";

/// Zero-sized sentinel guard used when compile-time telemetry is disabled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoopSpanGuard;

impl NoopSpanGuard {
    pub const NEW: Self = Self;

    #[inline(always)]
    #[must_use]
    pub const fn enter() -> Self {
        Self
    }

    #[inline(always)]
    pub const fn finish(self) {}
}

/// Zero-sized no-op telemetry sink ensuring zero runtime overhead when profiling is disabled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoopTelemetrySink;

impl NoopTelemetrySink {
    pub const NEW: Self = Self;

    #[inline(always)]
    #[must_use]
    pub const fn begin_frame(
        &mut self,
        _frame_index: u64,
        _tick: u64,
        _start_ns: u64,
    ) -> NoopSpanGuard {
        NoopSpanGuard
    }

    #[inline(always)]
    #[must_use]
    pub fn enter_span(
        &mut self,
        _name: &'static str,
        _category: SpanCategory,
        _stage: Option<Stage>,
        _tick: u64,
        _start_ns: u64,
        _start_alloc: AllocSnapshot,
    ) -> NoopSpanGuard {
        NoopSpanGuard
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_span(
        &mut self,
        _name: &'static str,
        _category: SpanCategory,
        _stage: Option<Stage>,
        _tick: u64,
        _start_ns: u64,
        _duration_ns: u64,
        _alloc_delta: AllocSnapshot,
    ) {
    }

    #[inline(always)]
    pub fn end_frame(&mut self, _end_ns: u64, _fixed_steps: u32, _clamped: bool) {}
}

/// Zero-cost profiling scope macro when compile-time telemetry is disabled.
///
/// Arguments are intentionally not evaluated so callers incur zero runtime overhead.
#[macro_export]
macro_rules! profile_scope {
    ($cat:expr, $name:expr $(, tick = $tick:expr)?) => {
        let _unbound_profile_guard = $crate::profiler::NoopSpanGuard::enter();
    };
}

/// Zero-cost frame boundary marker macro when compile-time telemetry is disabled.
#[macro_export]
macro_rules! profile_frame_mark {
    () => {
        let _ = $crate::profiler::NoopSpanGuard::NEW;
    };
}

const _: () = assert!(std::mem::size_of::<NoopSpanGuard>() == 0);
const _: () = assert!(std::mem::align_of::<NoopSpanGuard>() == 1);
const _: () = assert!(std::mem::size_of::<NoopTelemetrySink>() == 0);
const _: () = assert!(std::mem::align_of::<NoopTelemetrySink>() == 1);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpanCategory {
    Frame = 0,
    Stage = 1,
    System = 2,
    Physics = 3,
    Animation = 4,
    Nav = 5,
    Audio = 6,
    RenderExtract = 7,
    Assets = 8,
    Host = 9,
    Custom = 10,
}

impl SpanCategory {
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Frame,
            1 => Self::Stage,
            2 => Self::System,
            3 => Self::Physics,
            4 => Self::Animation,
            5 => Self::Nav,
            6 => Self::Audio,
            7 => Self::RenderExtract,
            8 => Self::Assets,
            9 => Self::Host,
            _ => Self::Custom,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Frame => "Frame",
            Self::Stage => "Stage",
            Self::System => "System",
            Self::Physics => "Physics",
            Self::Animation => "Animation",
            Self::Nav => "Nav",
            Self::Audio => "Audio",
            Self::RenderExtract => "RenderExtract",
            Self::Assets => "Assets",
            Self::Host => "Host",
            Self::Custom => "Custom",
        }
    }
}

#[must_use]
pub const fn stage_to_id(stage: Option<Stage>) -> u8 {
    match stage {
        None => 0,
        Some(Stage::Init) => 1,
        Some(Stage::FixedUpdate) => 2,
        Some(Stage::Update) => 3,
        Some(Stage::RenderExtract) => 4,
    }
}

#[must_use]
pub const fn stage_from_id(stage_id: u8) -> Option<Stage> {
    match stage_id {
        1 => Some(Stage::Init),
        2 => Some(Stage::FixedUpdate),
        3 => Some(Stage::Update),
        4 => Some(Stage::RenderExtract),
        _ => None,
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanRecord {
    pub span_id: u32,
    pub parent_id: u32,
    pub name_id: u32,
    pub alloc_count_delta: u32,
    pub alloc_bytes_delta: u32,
    pub depth: u16,
    pub category: u8,
    pub stage_id: u8,
    pub frame_index: u64,
    pub tick: u64,
    pub start_ns: u64,
    pub duration_ns: u64,
}

impl SpanRecord {
    pub const ZEROED: Self = Self {
        span_id: 0,
        parent_id: 0,
        name_id: 0,
        alloc_count_delta: 0,
        alloc_bytes_delta: 0,
        depth: 0,
        category: SpanCategory::Custom as u8,
        stage_id: 0,
        frame_index: 0,
        tick: 0,
        start_ns: 0,
        duration_ns: 0,
    };

    #[must_use]
    pub const fn category_enum(&self) -> SpanCategory {
        SpanCategory::from_u8(self.category)
    }

    #[must_use]
    pub const fn stage(&self) -> Option<Stage> {
        stage_from_id(self.stage_id)
    }

    #[must_use]
    pub const fn duration_us(&self) -> u64 {
        self.duration_ns / 1_000
    }

    #[must_use]
    pub const fn end_ns(&self) -> u64 {
        self.start_ns.saturating_add(self.duration_ns)
    }
}

const _: () = assert!(std::mem::size_of::<SpanCategory>() == 1);
const _: () = assert!(std::mem::size_of::<SpanRecord>() == 56);

/// Pluggable monotonic nanosecond clock for profiling telemetry.
pub trait TelemetryClock {
    fn now_ns(&mut self) -> u64;
}

/// Deterministic mock clock for headless integration tests and reproducible profiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicMockClock {
    current_ns: u64,
    auto_step_ns: u64,
}

impl DeterministicMockClock {
    #[must_use]
    pub const fn new(start_ns: u64) -> Self {
        Self {
            current_ns: start_ns,
            auto_step_ns: 0,
        }
    }

    #[must_use]
    pub const fn with_auto_step(start_ns: u64, auto_step_ns: u64) -> Self {
        Self {
            current_ns: start_ns,
            auto_step_ns,
        }
    }

    #[must_use]
    pub const fn current_ns(&self) -> u64 {
        self.current_ns
    }

    pub fn set_ns(&mut self, ns: u64) {
        self.current_ns = ns;
    }

    pub fn advance_ns(&mut self, delta_ns: u64) -> u64 {
        self.current_ns = self.current_ns.saturating_add(delta_ns);
        self.current_ns
    }

    pub fn advance_us(&mut self, delta_us: u64) -> u64 {
        self.advance_ns(delta_us.saturating_mul(1_000))
    }
}

impl Default for DeterministicMockClock {
    fn default() -> Self {
        Self::new(0)
    }
}

impl TelemetryClock for DeterministicMockClock {
    fn now_ns(&mut self) -> u64 {
        let now = self.current_ns;
        if self.auto_step_ns > 0 {
            self.current_ns = self.current_ns.saturating_add(self.auto_step_ns);
        }
        now
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRingConfig {
    pub max_frames: usize,
    pub max_spans_per_frame: usize,
    pub max_total_spans: usize,
    pub max_interned_names: usize,
}

impl Default for FrameRingConfig {
    fn default() -> Self {
        Self {
            max_frames: DEFAULT_TRACE_RING_FRAMES,
            max_spans_per_frame: DEFAULT_MAX_SPANS_PER_FRAME,
            max_total_spans: DEFAULT_MAX_TOTAL_SPANS,
            max_interned_names: DEFAULT_MAX_INTERNED_NAMES,
        }
    }
}

impl FrameRingConfig {
    #[must_use]
    pub const fn sanitized(self) -> Self {
        let max_frames = if self.max_frames == 0 {
            1
        } else {
            self.max_frames
        };
        let max_spans_per_frame = if self.max_spans_per_frame == 0 {
            1
        } else {
            self.max_spans_per_frame
        };
        let max_total_spans = if self.max_total_spans == 0 {
            1
        } else {
            self.max_total_spans
        };
        let max_interned_names = if self.max_interned_names < 2 {
            2
        } else {
            self.max_interned_names
        };
        Self {
            max_frames,
            max_spans_per_frame,
            max_total_spans,
            max_interned_names,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRecordMeta {
    pub frame_index: u64,
    pub tick: u64,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub fixed_steps: u32,
    pub clamped: bool,
    pub(crate) span_start: usize,
    pub span_count: usize,
    pub dropped_spans_in_frame: u32,
    pub depth_truncated_in_frame: u32,
    pub completed: bool,
}

impl FrameRecordMeta {
    const EMPTY: Self = Self {
        frame_index: 0,
        tick: 0,
        start_ns: 0,
        duration_ns: 0,
        fixed_steps: 0,
        clamped: false,
        span_start: 0,
        span_count: 0,
        dropped_spans_in_frame: 0,
        depth_truncated_in_frame: 0,
        completed: false,
    };

    #[must_use]
    pub const fn duration_us(&self) -> u64 {
        self.duration_ns / 1_000
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProfilerDiagnostics {
    pub captured_frames: usize,
    pub live_spans: usize,
    pub evicted_frames: u64,
    pub dropped_spans: u64,
    pub max_depth_truncated: u64,
    pub interned_names: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanToken {
    slot_index: usize,
    span_id: u32,
    stack_depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenSpanEntry {
    slot_index: usize,
    span_id: u32,
    start_ns: u64,
    start_alloc: AllocSnapshot,
}

impl OpenSpanEntry {
    const EMPTY: Self = Self {
        slot_index: 0,
        span_id: 0,
        start_ns: 0,
        start_alloc: AllocSnapshot::new(0, 0),
    };
}

/// Pre-allocated fixed-capacity ring buffer for deterministic frame/stage/system span capture.
///
/// Once constructed, all hot-path operations (`begin_frame`, `enter_span`, `exit_span`,
/// `record_span`, `end_frame`) perform zero heap allocations and never panic on overflow.
#[derive(Debug, Clone)]
pub struct FrameSpanRingBuffer {
    config: FrameRingConfig,
    frames: Vec<FrameRecordMeta>,
    frame_head: usize,
    frame_len: usize,
    active_frame_slot: Option<usize>,
    spans: Vec<SpanRecord>,
    span_write_cursor: usize,
    live_spans: usize,
    names: Vec<&'static str>,
    open_stack: [OpenSpanEntry; MAX_SPAN_DEPTH],
    open_depth: usize,
    next_span_id: u32,
    evicted_frames: u64,
    dropped_spans: u64,
    max_depth_truncated: u64,
    name_table_overflows: u64,
}

impl FrameSpanRingBuffer {
    #[must_use]
    pub fn new(config: FrameRingConfig) -> Self {
        let config = config.sanitized();
        let mut names = Vec::with_capacity(config.max_interned_names);
        names.push(UNKNOWN_SPAN_NAME);
        names.push(FRAME_ROOT_SPAN_NAME);

        Self {
            config,
            frames: vec![FrameRecordMeta::EMPTY; config.max_frames],
            frame_head: 0,
            frame_len: 0,
            active_frame_slot: None,
            spans: vec![SpanRecord::ZEROED; config.max_total_spans],
            span_write_cursor: 0,
            live_spans: 0,
            names,
            open_stack: [OpenSpanEntry::EMPTY; MAX_SPAN_DEPTH],
            open_depth: 0,
            next_span_id: 1,
            evicted_frames: 0,
            dropped_spans: 0,
            max_depth_truncated: 0,
            name_table_overflows: 0,
        }
    }

    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(FrameRingConfig::default())
    }

    #[must_use]
    pub const fn config(&self) -> FrameRingConfig {
        self.config
    }

    /// Resets captured frames and counters without releasing pre-allocated storage.
    pub fn clear(&mut self) {
        self.frame_head = 0;
        self.frame_len = 0;
        self.active_frame_slot = None;
        self.span_write_cursor = 0;
        self.live_spans = 0;
        self.open_depth = 0;
        self.next_span_id = 1;
        self.evicted_frames = 0;
        self.dropped_spans = 0;
        self.max_depth_truncated = 0;
        self.name_table_overflows = 0;
    }

    #[must_use]
    pub const fn active_depth(&self) -> usize {
        self.open_depth
    }

    #[must_use]
    pub const fn is_frame_active(&self) -> bool {
        self.active_frame_slot.is_some()
    }

    #[must_use]
    pub const fn name_table_overflows(&self) -> u64 {
        self.name_table_overflows
    }

    /// Interns a static span name without heap allocation after initialization.
    pub fn intern_name(&mut self, name: &'static str) -> u32 {
        for (idx, existing) in self.names.iter().enumerate() {
            if std::ptr::eq(existing.as_ptr(), name.as_ptr()) && existing.len() == name.len() {
                return idx as u32;
            }
            if *existing == name {
                return idx as u32;
            }
        }

        if self.names.len() < self.config.max_interned_names {
            let id = self.names.len() as u32;
            self.names.push(name);
            id
        } else {
            self.name_table_overflows = self.name_table_overflows.saturating_add(1);
            0
        }
    }

    #[must_use]
    pub fn resolve_name(&self, name_id: u32) -> &'static str {
        self.names
            .get(name_id as usize)
            .copied()
            .unwrap_or(UNKNOWN_SPAN_NAME)
    }

    pub fn begin_frame(&mut self, frame_index: u64, tick: u64, start_ns: u64) -> Option<SpanToken> {
        if self.active_frame_slot.is_some() {
            self.end_frame(start_ns, 0, false);
        }

        if self.frame_len == self.config.max_frames {
            self.evict_oldest_frame();
        }

        let slot = (self.frame_head + self.frame_len) % self.config.max_frames;
        self.frames[slot] = FrameRecordMeta {
            frame_index,
            tick,
            start_ns,
            duration_ns: 0,
            fixed_steps: 0,
            clamped: false,
            span_start: self.span_write_cursor,
            span_count: 0,
            dropped_spans_in_frame: 0,
            depth_truncated_in_frame: 0,
            completed: false,
        };
        self.frame_len += 1;
        self.active_frame_slot = Some(slot);
        self.open_depth = 0;
        self.next_span_id = 1;

        self.enter_span(
            FRAME_ROOT_SPAN_NAME,
            SpanCategory::Frame,
            None,
            tick,
            start_ns,
            AllocSnapshot::default(),
        )
    }

    pub fn enter_span(
        &mut self,
        name: &'static str,
        category: SpanCategory,
        stage: Option<Stage>,
        tick: u64,
        start_ns: u64,
        start_alloc: AllocSnapshot,
    ) -> Option<SpanToken> {
        let frame_slot = self.active_frame_slot?;

        if self.open_depth >= MAX_SPAN_DEPTH {
            self.max_depth_truncated = self.max_depth_truncated.saturating_add(1);
            self.dropped_spans = self.dropped_spans.saturating_add(1);
            let frame = &mut self.frames[frame_slot];
            frame.depth_truncated_in_frame = frame.depth_truncated_in_frame.saturating_add(1);
            frame.dropped_spans_in_frame = frame.dropped_spans_in_frame.saturating_add(1);
            return None;
        }

        if self.frames[frame_slot].span_count >= self.config.max_spans_per_frame {
            self.dropped_spans = self.dropped_spans.saturating_add(1);
            let frame = &mut self.frames[frame_slot];
            frame.dropped_spans_in_frame = frame.dropped_spans_in_frame.saturating_add(1);
            return None;
        }

        while self.live_spans >= self.config.max_total_spans {
            if self.frame_len > 1 {
                self.evict_oldest_frame();
            } else {
                self.dropped_spans = self.dropped_spans.saturating_add(1);
                let frame = &mut self.frames[frame_slot];
                frame.dropped_spans_in_frame = frame.dropped_spans_in_frame.saturating_add(1);
                return None;
            }
        }

        let name_id = self.intern_name(name);
        let parent_id = if self.open_depth == 0 {
            0
        } else {
            self.open_stack[self.open_depth - 1].span_id
        };
        let span_id = self.next_span_id;
        self.next_span_id = self.next_span_id.wrapping_add(1);
        if self.next_span_id == 0 {
            self.next_span_id = 1;
        }

        let slot_index = self.span_write_cursor;
        let frame_index = self.frames[frame_slot].frame_index;
        self.spans[slot_index] = SpanRecord {
            span_id,
            parent_id,
            name_id,
            alloc_count_delta: 0,
            alloc_bytes_delta: 0,
            depth: self.open_depth as u16,
            category: category as u8,
            stage_id: stage_to_id(stage),
            frame_index,
            tick,
            start_ns,
            duration_ns: 0,
        };

        self.span_write_cursor = (self.span_write_cursor + 1) % self.config.max_total_spans;
        self.live_spans += 1;
        self.frames[frame_slot].span_count += 1;

        let stack_depth = self.open_depth;
        self.open_stack[stack_depth] = OpenSpanEntry {
            slot_index,
            span_id,
            start_ns,
            start_alloc,
        };
        self.open_depth += 1;

        Some(SpanToken {
            slot_index,
            span_id,
            stack_depth,
        })
    }

    pub fn exit_span(&mut self, token: SpanToken, end_ns: u64, end_alloc: AllocSnapshot) {
        if self.active_frame_slot.is_none() {
            return;
        }
        if token.stack_depth >= self.open_depth {
            return;
        }
        let entry = self.open_stack[token.stack_depth];
        if entry.span_id != token.span_id || entry.slot_index != token.slot_index {
            return;
        }

        // Close any nested unclosed spans cleanly up to `token.stack_depth`.
        while self.open_depth > token.stack_depth {
            let idx = self.open_depth - 1;
            let open = self.open_stack[idx];
            self.finish_open_span(open, end_ns, end_alloc);
            self.open_depth = idx;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_span(
        &mut self,
        name: &'static str,
        category: SpanCategory,
        stage: Option<Stage>,
        tick: u64,
        start_ns: u64,
        duration_ns: u64,
        alloc_delta: AllocSnapshot,
    ) -> Option<u32> {
        let token = self.enter_span(
            name,
            category,
            stage,
            tick,
            start_ns,
            AllocSnapshot::default(),
        )?;
        let span_id = token.span_id;
        self.exit_span(token, start_ns.saturating_add(duration_ns), alloc_delta);
        Some(span_id)
    }

    pub fn end_frame(&mut self, end_ns: u64, fixed_steps: u32, clamped: bool) {
        let Some(frame_slot) = self.active_frame_slot.take() else {
            return;
        };

        while self.open_depth > 0 {
            let idx = self.open_depth - 1;
            let open = self.open_stack[idx];
            self.finish_open_span(open, end_ns, open.start_alloc);
            self.open_depth = idx;
        }

        let frame = &mut self.frames[frame_slot];
        frame.duration_ns = end_ns.saturating_sub(frame.start_ns);
        frame.fixed_steps = fixed_steps;
        frame.clamped = clamped;
        frame.completed = true;
    }

    /// Iterates over completed frames from oldest to newest without heap allocation.
    pub fn iter_completed_frames(&self) -> impl Iterator<Item = FrameRecordMeta> + '_ {
        let head = self.frame_head;
        let cap = self.config.max_frames;
        (0..self.frame_len).filter_map(move |offset| {
            let meta = self.frames[(head + offset) % cap];
            meta.completed.then_some(meta)
        })
    }

    #[must_use]
    pub fn completed_frames(&self) -> Vec<FrameRecordMeta> {
        let mut out = Vec::with_capacity(self.frame_len);
        out.extend(self.iter_completed_frames());
        out
    }

    /// Returns `true` if `frame` is still resident in the ring buffer window.
    #[must_use]
    pub fn is_frame_live(&self, frame: &FrameRecordMeta) -> bool {
        let cap = self.config.max_frames;
        for offset in 0..self.frame_len {
            let slot = (self.frame_head + offset) % cap;
            let live = self.frames[slot];
            if live.frame_index == frame.frame_index
                && live.span_start == frame.span_start
                && live.span_count == frame.span_count
                && live.completed == frame.completed
            {
                return true;
            }
        }
        false
    }

    #[must_use]
    pub fn frame_spans(&self, frame: &FrameRecordMeta) -> Vec<SpanRecord> {
        self.iter_frame_spans(frame).collect()
    }

    pub fn iter_frame_spans(
        &self,
        frame: &FrameRecordMeta,
    ) -> impl Iterator<Item = SpanRecord> + '_ {
        let cap = self.config.max_total_spans;
        let start = frame.span_start;
        let count = if self.is_frame_live(frame) {
            frame.span_count.min(cap)
        } else {
            0
        };
        (0..count).map(move |offset| self.spans[(start + offset) % cap])
    }

    #[must_use]
    pub fn diagnostics(&self) -> ProfilerDiagnostics {
        let mut captured_frames = 0usize;
        for offset in 0..self.frame_len {
            let slot = (self.frame_head + offset) % self.config.max_frames;
            if self.frames[slot].completed {
                captured_frames += 1;
            }
        }
        ProfilerDiagnostics {
            captured_frames,
            live_spans: self.live_spans,
            evicted_frames: self.evicted_frames,
            dropped_spans: self.dropped_spans,
            max_depth_truncated: self.max_depth_truncated,
            interned_names: self.names.len(),
        }
    }

    fn finish_open_span(&mut self, open: OpenSpanEntry, end_ns: u64, end_alloc: AllocSnapshot) {
        let rec = &mut self.spans[open.slot_index];
        rec.duration_ns = end_ns.saturating_sub(open.start_ns);
        let delta = end_alloc.delta_since(open.start_alloc);
        rec.alloc_count_delta = delta.alloc_count.min(u64::from(u32::MAX)) as u32;
        rec.alloc_bytes_delta = delta.alloc_bytes.min(u64::from(u32::MAX)) as u32;
    }

    fn evict_oldest_frame(&mut self) {
        if self.frame_len == 0 {
            return;
        }
        debug_assert_ne!(Some(self.frame_head), self.active_frame_slot);
        let oldest = self.frames[self.frame_head];
        self.live_spans = self.live_spans.saturating_sub(oldest.span_count);
        self.frame_head = (self.frame_head + 1) % self.config.max_frames;
        self.frame_len -= 1;
        self.evicted_frames = self.evicted_frames.saturating_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpikeDetectionConfig {
    pub frame_budget_us: u64,
    pub use_p95_threshold: bool,
    pub p95_multiplier_pct: u32,
    pub min_spike_duration_us: u64,
    pub max_spikes: usize,
}

impl Default for SpikeDetectionConfig {
    fn default() -> Self {
        Self {
            frame_budget_us: DEFAULT_FRAME_BUDGET_US,
            use_p95_threshold: true,
            p95_multiplier_pct: 100,
            min_spike_duration_us: 0,
            max_spikes: DEFAULT_MAX_SPIKE_FRAMES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpikeReason {
    BudgetExceeded,
    P95Outlier,
    BudgetAndP95Exceeded,
}

impl SpikeReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BudgetExceeded => "budget_exceeded",
            Self::P95Outlier => "p95_outlier",
            Self::BudgetAndP95Exceeded => "budget_and_p95_exceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpikeFrame {
    pub frame_index: u64,
    pub tick: u64,
    pub duration_us: u64,
    pub budget_us: u64,
    pub fixed_steps: u32,
    pub clamped: bool,
    pub top_span: String,
    pub top_span_us: u64,
    pub reason: SpikeReason,
}

/// Detects frames that breach the configured frame budget and/or window p95 outlier threshold.
///
/// Results are deterministically ordered by `duration_us` descending, then `frame_index` ascending.
#[must_use]
pub fn detect_spike_frames(
    ring: &FrameSpanRingBuffer,
    frames: &[FrameRecordMeta],
    config: &SpikeDetectionConfig,
) -> Vec<SpikeFrame> {
    if frames.is_empty() || config.max_spikes == 0 {
        return Vec::new();
    }

    let mut recorder = SimPerfRecorder::with_capacity(frames.len());
    for frame in frames {
        recorder.record_sample_us(frame.duration_us());
    }
    let window_p95_us = recorder.percentiles().p95_us;
    let p95_threshold_us = if config.use_p95_threshold && window_p95_us > 0 {
        ((u128::from(window_p95_us) * u128::from(config.p95_multiplier_pct)) / 100) as u64
    } else {
        0
    };

    let mut spikes = Vec::new();
    for frame in frames {
        let duration_us = frame.duration_us();
        if duration_us < config.min_spike_duration_us {
            continue;
        }
        let budget_exceeded = config.frame_budget_us > 0 && duration_us > config.frame_budget_us;
        let p95_exceeded = p95_threshold_us > 0 && duration_us > p95_threshold_us;

        let reason = match (budget_exceeded, p95_exceeded) {
            (true, true) => SpikeReason::BudgetAndP95Exceeded,
            (true, false) => SpikeReason::BudgetExceeded,
            (false, true) => SpikeReason::P95Outlier,
            (false, false) => continue,
        };

        let (top_span, top_span_us) = find_top_span_in_frame(ring, frame);
        spikes.push(SpikeFrame {
            frame_index: frame.frame_index,
            tick: frame.tick,
            duration_us,
            budget_us: config.frame_budget_us,
            fixed_steps: frame.fixed_steps,
            clamped: frame.clamped,
            top_span: top_span.to_owned(),
            top_span_us,
            reason,
        });
    }

    spikes.sort_by(|a, b| {
        b.duration_us
            .cmp(&a.duration_us)
            .then_with(|| a.frame_index.cmp(&b.frame_index))
    });
    spikes.truncate(config.max_spikes);
    spikes
}

fn find_top_span_in_frame(
    ring: &FrameSpanRingBuffer,
    frame: &FrameRecordMeta,
) -> (&'static str, u64) {
    let mut best_work: Option<(&'static str, u64)> = None;
    let mut best_non_frame: Option<(&'static str, u64)> = None;

    for span in ring.iter_frame_spans(frame) {
        let cat = span.category_enum();
        if cat == SpanCategory::Frame {
            continue;
        }
        let name = ring.resolve_name(span.name_id);
        let dur_us = span.duration_us();

        if best_non_frame.is_none_or(|(best_name, best_us)| {
            dur_us > best_us || (dur_us == best_us && name < best_name)
        }) {
            best_non_frame = Some((name, dur_us));
        }

        if cat != SpanCategory::Stage
            && best_work.is_none_or(|(best_name, best_us)| {
                dur_us > best_us || (dur_us == best_us && name < best_name)
            })
        {
            best_work = Some((name, dur_us));
        }
    }

    best_work
        .or(best_non_frame)
        .unwrap_or((FRAME_ROOT_SPAN_NAME, frame.duration_us()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_guard_is_zero_sized() {
        assert_eq!(std::mem::size_of::<NoopSpanGuard>(), 0);
        assert_eq!(std::mem::size_of::<SpanRecord>(), 56);
    }

    #[test]
    fn mock_clock_advances_deterministically() {
        let mut clock = DeterministicMockClock::with_auto_step(1_000, 500);
        assert_eq!(clock.now_ns(), 1_000);
        assert_eq!(clock.now_ns(), 1_500);
        assert_eq!(clock.advance_us(2), 4_000);
        assert_eq!(clock.current_ns(), 4_000);
    }

    #[test]
    fn ring_buffer_evicts_oldest_frame_fifo() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 2,
            max_spans_per_frame: 16,
            max_total_spans: 64,
            max_interned_names: 32,
        });

        for frame_idx in 1..=4u64 {
            let start = frame_idx * 10_000_000;
            ring.begin_frame(frame_idx, frame_idx, start);
            ring.record_span(
                "physics_fixed_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                start + 100_000,
                1_500_000,
                AllocSnapshot::default(),
            );
            ring.end_frame(start + 2_000_000, 1, false);
        }

        let frames = ring.completed_frames();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].frame_index, 3);
        assert_eq!(frames[1].frame_index, 4);
        assert_eq!(ring.diagnostics().evicted_frames, 2);
        assert_eq!(ring.diagnostics().dropped_spans, 0);
    }

    #[test]
    fn ring_buffer_truncates_excessive_depth_without_panic() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 2,
            max_spans_per_frame: 128,
            max_total_spans: 256,
            max_interned_names: 32,
        });

        ring.begin_frame(1, 1, 0);
        // Frame root already uses depth 0; entering MAX_SPAN_DEPTH more will truncate the last one.
        let mut tokens = Vec::new();
        for i in 0..MAX_SPAN_DEPTH {
            let tok = ring.enter_span(
                "nested_scope",
                SpanCategory::Custom,
                Some(Stage::Update),
                1,
                (i as u64) * 1_000,
                AllocSnapshot::default(),
            );
            if let Some(t) = tok {
                tokens.push(t);
            }
        }
        assert_eq!(tokens.len(), MAX_SPAN_DEPTH - 1);
        ring.end_frame(100_000, 1, false);

        let diag = ring.diagnostics();
        assert_eq!(diag.max_depth_truncated, 1);
        assert_eq!(diag.dropped_spans, 1);
    }

    #[test]
    fn spike_detector_flags_budget_and_p95_outliers() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 32,
            max_spans_per_frame: 16,
            max_total_spans: 512,
            max_interned_names: 32,
        });

        for idx in 1..=25u64 {
            let start = idx * 20_000_000;
            let physics_us = if idx == 7 { 19_500 } else { 3_000 };
            let frame_us = if idx == 7 { 22_000 } else { 5_000 };
            ring.begin_frame(idx, idx * 2, start);
            ring.record_span(
                "physics_fixed_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                idx * 2,
                start + 100_000,
                physics_us * 1_000,
                AllocSnapshot::default(),
            );
            ring.end_frame(
                start + frame_us * 1_000,
                if idx == 7 { 2 } else { 1 },
                idx == 7,
            );
        }

        let frames = ring.completed_frames();
        let spikes = detect_spike_frames(&ring, &frames, &SpikeDetectionConfig::default());
        assert_eq!(spikes.len(), 1);
        assert_eq!(spikes[0].frame_index, 7);
        assert_eq!(spikes[0].tick, 14);
        assert_eq!(spikes[0].top_span, "physics_fixed_step");
        assert_eq!(spikes[0].reason, SpikeReason::BudgetAndP95Exceeded);
        assert_eq!(spikes[0].fixed_steps, 2);
        assert!(spikes[0].clamped);
    }

    #[test]
    fn noop_sentinels_and_macros_are_zero_cost_and_lazy() {
        assert_eq!(std::mem::size_of::<NoopSpanGuard>(), 0);
        assert_eq!(std::mem::size_of::<NoopTelemetrySink>(), 0);

        let mut sink = NoopTelemetrySink::NEW;
        let frame_guard = sink.begin_frame(1, 1, 0);
        let span_guard = sink.enter_span(
            "noop",
            SpanCategory::System,
            Some(Stage::Update),
            1,
            10,
            AllocSnapshot::default(),
        );
        sink.record_span(
            "noop_rec",
            SpanCategory::Custom,
            None,
            1,
            10,
            20,
            AllocSnapshot::default(),
        );
        span_guard.finish();
        frame_guard.finish();
        sink.end_frame(100, 1, false);

        let mut evaluated = false;
        crate::profile_scope!(SpanCategory::Physics, {
            evaluated = true;
            "must_not_evaluate"
        });
        crate::profile_scope!(
            SpanCategory::Physics,
            {
                evaluated = true;
                "must_not_evaluate_tick"
            },
            tick = {
                evaluated = true;
                42u64
            }
        );
        crate::profile_frame_mark!();
        assert!(
            !evaluated,
            "noop profile_scope! must not evaluate arguments"
        );
    }

    #[test]
    fn ring_buffer_wraparound_invalidates_evicted_frame_handles() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 2,
            max_spans_per_frame: 8,
            max_total_spans: 6,
            max_interned_names: 16,
        });

        ring.begin_frame(1, 1, 0);
        ring.record_span(
            "f1_work",
            SpanCategory::System,
            Some(Stage::Update),
            1,
            100,
            500,
            AllocSnapshot::default(),
        );
        ring.end_frame(1_000, 1, false);
        let evicted_meta = ring.completed_frames()[0];
        assert!(ring.is_frame_live(&evicted_meta));
        assert_eq!(ring.frame_spans(&evicted_meta).len(), 2);

        // Push frames 2 and 3 so frame 1 is evicted and its span slots are overwritten.
        for idx in 2..=3u64 {
            let base = idx * 10_000;
            ring.begin_frame(idx, idx, base);
            ring.record_span(
                "new_work",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                idx,
                base + 100,
                500,
                AllocSnapshot::default(),
            );
            ring.end_frame(base + 1_000, 1, false);
        }

        assert!(!ring.is_frame_live(&evicted_meta));
        assert!(ring.frame_spans(&evicted_meta).is_empty());

        ring.clear();
        assert!(!ring.is_frame_live(&evicted_meta));
        assert_eq!(ring.iter_completed_frames().count(), 0);
    }

    #[test]
    fn ring_buffer_recovers_after_depth_truncation_and_stale_tokens() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 2,
            max_spans_per_frame: 128,
            max_total_spans: 256,
            max_interned_names: 4,
        });

        ring.begin_frame(1, 1, 0);
        assert!(ring.is_frame_active());
        assert_eq!(ring.active_depth(), 1);

        let mut tokens = Vec::new();
        for i in 0..(MAX_SPAN_DEPTH + 4) {
            if let Some(tok) = ring.enter_span(
                "deep_scope",
                SpanCategory::Custom,
                Some(Stage::Update),
                1,
                (i as u64) * 100,
                AllocSnapshot::default(),
            ) {
                tokens.push(tok);
            }
        }
        assert_eq!(tokens.len(), MAX_SPAN_DEPTH - 1);
        assert_eq!(ring.active_depth(), MAX_SPAN_DEPTH);

        // Closing the outermost entered token unwinds all nested children cleanly.
        let outermost = tokens[0];
        let innermost = *tokens.last().expect("innermost token");
        ring.exit_span(outermost, 50_000, AllocSnapshot::default());
        assert_eq!(ring.active_depth(), 1);

        // Passing a stale inner token is a safe no-op.
        ring.exit_span(innermost, 60_000, AllocSnapshot::default());
        assert_eq!(ring.active_depth(), 1);

        // Buffer can continue recording spans in the same frame after recovery.
        assert!(
            ring.record_span(
                "recovered_span",
                SpanCategory::System,
                Some(Stage::Update),
                1,
                60_000,
                2_000,
                AllocSnapshot::default(),
            )
            .is_some()
        );
        ring.end_frame(70_000, 1, false);
        assert!(!ring.is_frame_active());

        let diag = ring.diagnostics();
        assert_eq!(diag.max_depth_truncated, 5);
        assert_eq!(diag.dropped_spans, 5);
    }

    #[test]
    fn ring_buffer_name_table_overflow_falls_back_to_unknown() {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 2,
            max_spans_per_frame: 16,
            max_total_spans: 32,
            max_interned_names: 3, // 0: <unknown>, 1: Frame, 2: first custom name
        });

        assert_eq!(ring.intern_name("first_name"), 2);
        assert_eq!(ring.intern_name("first_name"), 2);
        assert_eq!(ring.intern_name("overflow_name"), 0);
        assert_eq!(ring.resolve_name(0), "<unknown>");
        assert_eq!(ring.name_table_overflows(), 1);
    }
}

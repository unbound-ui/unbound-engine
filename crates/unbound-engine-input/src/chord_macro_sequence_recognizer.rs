//! Pure-integer deterministic multi-key chord and multi-step macro sequence recognizer.
//!
//! Tracks discrete input frames `(frame, pressed_mask, held_mask)` inside a fixed-capacity ring
//! buffer using strictly integer arithmetic (zero `f32`/`f64`, zero `HashMap`/`HashSet`, zero
//! wall-clock dependencies). Supports multi-key chord tolerance windows, multi-step macro
//! sequences with per-step maximum frame gaps, deterministic priority arbitration with
//! order-independent tie-breaking, configurable buffer consumption policies, partial progress
//! queries, domain-separated BLAKE3 [`ChordMacroSequenceRecognizer::state_hash`], and full
//! [`PieParticipant`] rollback support.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

/// Canonical BLAKE3 domain tag for [`ChordMacroSequenceRecognizer::state_hash`].
pub const CHORD_MACRO_SEQUENCE_RECOGNIZER_HASH_DOMAIN: &str =
    "unbound.input.chord_macro_sequence_recognizer.v1";

/// Default fixed capacity of the input frame ring buffer.
pub const DEFAULT_MACRO_RING_CAPACITY: usize = 64;

/// Maximum permitted fixed capacity of the input frame ring buffer.
pub const MAX_MACRO_RING_CAPACITY: usize = 512;

/// Maximum number of sequential steps permitted in a single [`ChordMacroDefinition`].
pub const MAX_MACRO_STEPS: usize = 16;

/// Stable deterministic identifier for a registered chord/macro sequence definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChordMacroId(pub u64);

impl ChordMacroId {
    /// Creates a new [`ChordMacroId`] from a raw integer value.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the underlying integer identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Buffer consumption strategy applied when a chord/macro definition matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum MacroConsumePolicy {
    /// Marks only the buffered events that participated in this match as consumed, preventing
    /// lower-priority macros or subsequent frames from re-triggering on the same inputs.
    #[default]
    ConsumeMatchedEvents,
    /// Marks all buffered events at or before the triggered frame as consumed, clearing all prior
    /// input history up through the trigger frame.
    ConsumeUpToMatchFrame,
    /// Leaves buffered events unconsumed so other macros may still observe them; duplicate
    /// triggers of the same macro on the same trigger event are still prevented.
    PreserveBuffer,
}

impl MacroConsumePolicy {
    const fn tag(self) -> u32 {
        match self {
            Self::ConsumeMatchedEvents => 1,
            Self::ConsumeUpToMatchFrame => 2,
            Self::PreserveBuffer => 3,
        }
    }
}

/// Validation or runtime error returned by [`ChordMacroSequenceRecognizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChordMacroError {
    /// Ring buffer capacity must be at least 1.
    ZeroBufferCapacity,
    /// Requested ring buffer capacity exceeds [`MAX_MACRO_RING_CAPACITY`].
    BufferCapacityExceeded {
        /// Requested capacity.
        requested: usize,
        /// Maximum supported capacity.
        max: usize,
    },
    /// Macro definition must contain at least one step.
    EmptySteps {
        /// Identifier of the invalid macro.
        macro_id: ChordMacroId,
    },
    /// Macro definition exceeds [`MAX_MACRO_STEPS`].
    TooManySteps {
        /// Identifier of the invalid macro.
        macro_id: ChordMacroId,
        /// Provided step count.
        count: usize,
        /// Maximum supported step count.
        max: usize,
    },
    /// A step's `required_mask` was zero (no keys required).
    EmptyRequiredMask {
        /// Identifier of the invalid macro.
        macro_id: ChordMacroId,
        /// Zero-based index of the invalid step.
        step_index: usize,
    },
    /// A step's `required_mask` and `forbidden_mask` share at least one bit.
    OverlappingMasks {
        /// Identifier of the invalid macro.
        macro_id: ChordMacroId,
        /// Zero-based index of the invalid step.
        step_index: usize,
        /// Bitmask of overlapping bits.
        overlap_mask: u64,
    },
    /// A macro with the same [`ChordMacroId`] is already registered.
    DuplicateMacroId(ChordMacroId),
    /// No registered macro exists with the requested [`ChordMacroId`].
    MacroNotFound(ChordMacroId),
    /// An input frame was submitted with a frame number earlier than the last processed frame.
    NonMonotonicFrame {
        /// Last frame number accepted by the recognizer.
        current_frame: u64,
        /// Out-of-order frame number supplied by the caller.
        provided_frame: u64,
    },
}

impl fmt::Display for ChordMacroError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroBufferCapacity => write!(f, "ring buffer capacity must be >= 1"),
            Self::BufferCapacityExceeded { requested, max } => {
                write!(
                    f,
                    "ring buffer capacity {requested} exceeds maximum supported capacity {max}"
                )
            }
            Self::EmptySteps { macro_id } => {
                write!(f, "macro {:?} must contain at least one step", macro_id.0)
            }
            Self::TooManySteps {
                macro_id,
                count,
                max,
            } => write!(
                f,
                "macro {} has {count} steps which exceeds max {max}",
                macro_id.0
            ),
            Self::EmptyRequiredMask {
                macro_id,
                step_index,
            } => write!(
                f,
                "macro {} step {step_index} must have a non-zero required_mask",
                macro_id.0
            ),
            Self::OverlappingMasks {
                macro_id,
                step_index,
                overlap_mask,
            } => write!(
                f,
                "macro {} step {step_index} has overlapping required and forbidden masks (0x{overlap_mask:x})",
                macro_id.0
            ),
            Self::DuplicateMacroId(id) => write!(f, "macro {} is already registered", id.0),
            Self::MacroNotFound(id) => write!(f, "macro {} is not registered", id.0),
            Self::NonMonotonicFrame {
                current_frame,
                provided_frame,
            } => write!(
                f,
                "non-monotonic input frame {provided_frame} is earlier than current frame {current_frame}"
            ),
        }
    }
}

impl std::error::Error for ChordMacroError {}

/// Single step within a [`ChordMacroDefinition`], representing either a single key press or a
/// multi-key chord satisfied within `chord_tolerance_frames`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChordMacroStep {
    /// Bitmask of keys that must be newly pressed to complete this step (must be non-zero).
    pub required_mask: u64,
    /// Bitmask of keys that must not be pressed or held during any event contributing to this step.
    pub forbidden_mask: u64,
    /// Maximum inclusive frame span allowed between the earliest and latest key presses that form
    /// this step's chord (`0` requires all keys in the mask to arrive on the same frame).
    pub chord_tolerance_frames: u64,
    /// Maximum inclusive frame gap allowed between the previous step's completion frame and this
    /// step's first frame (ignored for step index `0`).
    pub max_gap_frames: u64,
}

impl ChordMacroStep {
    /// Creates a single-key (or exact-same-frame) step with zero chord tolerance.
    #[must_use]
    pub const fn single(required_mask: u64, max_gap_frames: u64) -> Self {
        Self {
            required_mask,
            forbidden_mask: 0,
            chord_tolerance_frames: 0,
            max_gap_frames,
        }
    }

    /// Creates a multi-key chord step with the given tolerance window and inter-step gap limit.
    #[must_use]
    pub const fn chord(
        required_mask: u64,
        chord_tolerance_frames: u64,
        max_gap_frames: u64,
    ) -> Self {
        Self {
            required_mask,
            forbidden_mask: 0,
            chord_tolerance_frames,
            max_gap_frames,
        }
    }

    /// Attaches a forbidden key bitmask to this step.
    #[must_use]
    pub const fn with_forbidden_mask(mut self, forbidden_mask: u64) -> Self {
        self.forbidden_mask = forbidden_mask;
        self
    }

    /// Returns the number of distinct key bits required by this step.
    #[must_use]
    pub const fn required_key_count(self) -> u32 {
        self.required_mask.count_ones()
    }
}

/// Complete definition of a chord or multi-step macro sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChordMacroDefinition {
    /// Unique deterministic macro identifier.
    pub id: ChordMacroId,
    /// Ordered sequence of required steps (1..=[`MAX_MACRO_STEPS`]).
    pub steps: Vec<ChordMacroStep>,
    /// Arbitration priority; higher numeric values win when multiple macros match on the same frame.
    pub priority: u32,
    /// Buffer consumption policy applied upon match.
    pub consume_policy: MacroConsumePolicy,
    /// Optional cooldown in frames after a trigger during which this macro cannot re-trigger.
    pub cooldown_frames: u64,
    /// When `false`, any extra key bit outside a step's `required_mask` disqualifies an event.
    pub allow_extra_keys: bool,
}

impl ChordMacroDefinition {
    /// Creates a new macro definition with default priority (`0`),
    /// [`MacroConsumePolicy::ConsumeMatchedEvents`], zero cooldown, and `allow_extra_keys = true`.
    #[must_use]
    pub fn new(id: ChordMacroId, steps: Vec<ChordMacroStep>) -> Self {
        Self {
            id,
            steps,
            priority: 0,
            consume_policy: MacroConsumePolicy::ConsumeMatchedEvents,
            cooldown_frames: 0,
            allow_extra_keys: true,
        }
    }

    /// Sets the arbitration priority (higher wins).
    #[must_use]
    pub const fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    /// Sets the buffer consumption policy.
    #[must_use]
    pub const fn with_consume_policy(mut self, consume_policy: MacroConsumePolicy) -> Self {
        self.consume_policy = consume_policy;
        self
    }

    /// Sets the post-trigger cooldown duration in frames.
    #[must_use]
    pub const fn with_cooldown_frames(mut self, cooldown_frames: u64) -> Self {
        self.cooldown_frames = cooldown_frames;
        self
    }

    /// Controls whether extra unmentioned keys are allowed alongside a step's `required_mask`.
    #[must_use]
    pub const fn with_allow_extra_keys(mut self, allow_extra_keys: bool) -> Self {
        self.allow_extra_keys = allow_extra_keys;
        self
    }

    /// Validates all structural invariants of this macro definition.
    pub fn validate(&self) -> Result<(), ChordMacroError> {
        if self.steps.is_empty() {
            return Err(ChordMacroError::EmptySteps { macro_id: self.id });
        }
        if self.steps.len() > MAX_MACRO_STEPS {
            return Err(ChordMacroError::TooManySteps {
                macro_id: self.id,
                count: self.steps.len(),
                max: MAX_MACRO_STEPS,
            });
        }
        for (step_index, step) in self.steps.iter().enumerate() {
            if step.required_mask == 0 {
                return Err(ChordMacroError::EmptyRequiredMask {
                    macro_id: self.id,
                    step_index,
                });
            }
            let overlap = step.required_mask & step.forbidden_mask;
            if overlap != 0 {
                return Err(ChordMacroError::OverlappingMasks {
                    macro_id: self.id,
                    step_index,
                    overlap_mask: overlap,
                });
            }
        }
        Ok(())
    }

    /// Returns the total number of required key bits summed across all steps.
    #[must_use]
    pub fn total_required_bits(&self) -> u32 {
        let mut total = 0_u32;
        for step in &self.steps {
            total = total.saturating_add(step.required_key_count());
        }
        total
    }
}

/// Discrete integer input sample fed into [`ChordMacroSequenceRecognizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacroInputFrame {
    /// Monotonic simulation frame number.
    pub frame: u64,
    /// Bitmask of keys newly pressed on this frame (rising edges).
    pub pressed_mask: u64,
    /// Bitmask of all keys currently held on this frame (superset of `pressed_mask` in normal play).
    pub held_mask: u64,
}

impl MacroInputFrame {
    /// Creates an input frame with explicit `pressed_mask` and `held_mask`.
    #[must_use]
    pub const fn new(frame: u64, pressed_mask: u64, held_mask: u64) -> Self {
        Self {
            frame,
            pressed_mask,
            held_mask,
        }
    }

    /// Creates an input frame where `held_mask` equals `pressed_mask`.
    #[must_use]
    pub const fn press(frame: u64, pressed_mask: u64) -> Self {
        Self {
            frame,
            pressed_mask,
            held_mask: pressed_mask,
        }
    }
}

/// Entry stored inside the fixed-capacity input ring buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferedMacroFrame {
    /// Strictly increasing sequence number assigned upon insertion.
    pub sequence_id: u64,
    /// Simulation frame number when this input arrived.
    pub frame: u64,
    /// Bitmask of keys newly pressed in this entry.
    pub pressed_mask: u64,
    /// Bitmask of keys held when this entry was recorded.
    pub held_mask: u64,
    /// Whether this entry has already been consumed by a prior macro match.
    pub consumed: bool,
}

/// Deterministic match event emitted when a registered chord/macro sequence completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChordMacroMatch {
    /// Identifier of the matched macro.
    pub macro_id: ChordMacroId,
    /// Priority of the matched macro.
    pub priority: u32,
    /// Frame number of the earliest event participating in the match.
    pub start_frame: u64,
    /// Frame number on which the final step completed.
    pub triggered_frame: u64,
    /// Number of steps in the matched macro definition.
    pub step_count: usize,
    /// Consumption policy applied for this match.
    pub consume_policy: MacroConsumePolicy,
    /// Ascending sequence IDs of the buffered input entries that formed this match.
    pub matched_sequence_ids: Vec<u64>,
}

/// Partial progress inspection result for a registered macro at a given frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChordMacroProgress {
    /// Identifier of the inspected macro.
    pub macro_id: ChordMacroId,
    /// Number of fully completed leading steps (`0..=total_steps`).
    pub completed_steps: usize,
    /// Total steps in the macro definition.
    pub total_steps: usize,
    /// Key bits already collected toward the next incomplete step's chord.
    pub current_step_collected_mask: u64,
    /// Key bits still missing to finish the next incomplete step.
    pub current_step_remaining_mask: u64,
    /// Frame number of the most recent contributing event in the active progress chain.
    pub last_matched_frame: Option<u64>,
    /// Inclusive frame deadline after which the current partial progress expires.
    pub expires_at_frame: Option<u64>,
    /// Whether this macro is currently suppressed by its post-trigger cooldown.
    pub in_cooldown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct MacroRuntimeState {
    last_triggered_frame: Option<u64>,
    last_triggered_seq: Option<u64>,
    trigger_count: u64,
}

#[derive(Debug, Clone)]
struct RecognizerPieSnapshot {
    buffer_capacity: usize,
    definitions: BTreeMap<ChordMacroId, ChordMacroDefinition>,
    runtime_states: BTreeMap<ChordMacroId, MacroRuntimeState>,
    ring_buffer: VecDeque<BufferedMacroFrame>,
    last_frame: Option<u64>,
    next_sequence_id: u64,
    total_matches_emitted: u64,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    macro_id: ChordMacroId,
    priority: u32,
    step_count: usize,
    total_required_bits: u32,
    start_frame: u64,
    triggered_frame: u64,
    consume_policy: MacroConsumePolicy,
    matched_sequence_ids: Vec<u64>,
}

/// Pure-integer deterministic multi-key chord and multi-step macro sequence recognizer.
#[derive(Debug, Clone)]
pub struct ChordMacroSequenceRecognizer {
    buffer_capacity: usize,
    definitions: BTreeMap<ChordMacroId, ChordMacroDefinition>,
    runtime_states: BTreeMap<ChordMacroId, MacroRuntimeState>,
    ring_buffer: VecDeque<BufferedMacroFrame>,
    last_frame: Option<u64>,
    next_sequence_id: u64,
    total_matches_emitted: u64,
    pie_snapshot: Option<RecognizerPieSnapshot>,
}

impl Default for ChordMacroSequenceRecognizer {
    fn default() -> Self {
        Self {
            buffer_capacity: DEFAULT_MACRO_RING_CAPACITY,
            definitions: BTreeMap::new(),
            runtime_states: BTreeMap::new(),
            ring_buffer: VecDeque::with_capacity(DEFAULT_MACRO_RING_CAPACITY),
            last_frame: None,
            next_sequence_id: 0,
            total_matches_emitted: 0,
            pie_snapshot: None,
        }
    }
}

impl ChordMacroSequenceRecognizer {
    /// Creates a recognizer with [`DEFAULT_MACRO_RING_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a recognizer with an explicit fixed ring buffer capacity (`1..=MAX_MACRO_RING_CAPACITY`).
    pub fn with_buffer_capacity(buffer_capacity: usize) -> Result<Self, ChordMacroError> {
        if buffer_capacity == 0 {
            return Err(ChordMacroError::ZeroBufferCapacity);
        }
        if buffer_capacity > MAX_MACRO_RING_CAPACITY {
            return Err(ChordMacroError::BufferCapacityExceeded {
                requested: buffer_capacity,
                max: MAX_MACRO_RING_CAPACITY,
            });
        }
        Ok(Self {
            buffer_capacity,
            definitions: BTreeMap::new(),
            runtime_states: BTreeMap::new(),
            ring_buffer: VecDeque::with_capacity(buffer_capacity),
            last_frame: None,
            next_sequence_id: 0,
            total_matches_emitted: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the fixed maximum capacity of the input ring buffer.
    #[must_use]
    pub const fn buffer_capacity(&self) -> usize {
        self.buffer_capacity
    }

    /// Returns the number of entries currently stored in the input ring buffer.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.ring_buffer.len()
    }

    /// Returns a slice-like iterator over buffered entries from oldest to newest.
    pub fn buffered_frames(&self) -> impl Iterator<Item = &BufferedMacroFrame> {
        self.ring_buffer.iter()
    }

    /// Returns the number of registered macro definitions.
    #[must_use]
    pub fn definition_count(&self) -> usize {
        self.definitions.len()
    }

    /// Returns a reference to a registered macro definition by ID.
    #[must_use]
    pub fn definition(&self, id: ChordMacroId) -> Option<&ChordMacroDefinition> {
        self.definitions.get(&id)
    }

    /// Returns the last simulation frame accepted by the recognizer, if any.
    #[must_use]
    pub const fn last_frame(&self) -> Option<u64> {
        self.last_frame
    }

    /// Returns the cumulative number of matches emitted since creation or last PIE reset.
    #[must_use]
    pub const fn total_matches_emitted(&self) -> u64 {
        self.total_matches_emitted
    }

    /// Returns how many times a specific macro has triggered since creation or last PIE reset.
    #[must_use]
    pub fn trigger_count(&self, id: ChordMacroId) -> u64 {
        self.runtime_states
            .get(&id)
            .map_or(0, |state| state.trigger_count)
    }

    /// Validates and registers a new chord/macro definition. Fails on duplicate [`ChordMacroId`].
    pub fn register_macro(
        &mut self,
        definition: ChordMacroDefinition,
    ) -> Result<(), ChordMacroError> {
        definition.validate()?;
        if self.definitions.contains_key(&definition.id) {
            return Err(ChordMacroError::DuplicateMacroId(definition.id));
        }
        let id = definition.id;
        self.definitions.insert(id, definition);
        self.runtime_states.entry(id).or_default();
        Ok(())
    }

    /// Validates and inserts or replaces a chord/macro definition.
    pub fn upsert_macro(
        &mut self,
        definition: ChordMacroDefinition,
    ) -> Result<(), ChordMacroError> {
        definition.validate()?;
        let id = definition.id;
        self.definitions.insert(id, definition);
        self.runtime_states.entry(id).or_default();
        Ok(())
    }

    /// Unregisters a chord/macro definition and removes its runtime state.
    pub fn unregister_macro(
        &mut self,
        id: ChordMacroId,
    ) -> Result<ChordMacroDefinition, ChordMacroError> {
        let removed = self
            .definitions
            .remove(&id)
            .ok_or(ChordMacroError::MacroNotFound(id))?;
        self.runtime_states.remove(&id);
        Ok(removed)
    }

    /// Clears dynamic runtime state (ring buffer, frame cursor, cooldowns, match counters) while
    /// keeping registered macro definitions and buffer capacity intact.
    pub fn reset_for_pie(&mut self) {
        self.ring_buffer.clear();
        self.last_frame = None;
        self.next_sequence_id = 0;
        self.total_matches_emitted = 0;
        for state in self.runtime_states.values_mut() {
            *state = MacroRuntimeState::default();
        }
    }

    /// Pushes a single monotonic input frame, appends non-zero press masks to the fixed-capacity
    /// ring buffer, and runs deterministic priority arbitration to emit any completed matches.
    pub fn push_frame(
        &mut self,
        input: MacroInputFrame,
    ) -> Result<Vec<ChordMacroMatch>, ChordMacroError> {
        if let Some(current_frame) = self.last_frame
            && input.frame < current_frame
        {
            return Err(ChordMacroError::NonMonotonicFrame {
                current_frame,
                provided_frame: input.frame,
            });
        }
        self.last_frame = Some(input.frame);

        if input.pressed_mask == 0 {
            return Ok(Vec::new());
        }

        let seq_id = self.next_sequence_id;
        self.next_sequence_id = self.next_sequence_id.saturating_add(1);

        if self.ring_buffer.len() == self.buffer_capacity {
            let _ = self.ring_buffer.pop_front();
        }
        self.ring_buffer.push_back(BufferedMacroFrame {
            sequence_id: seq_id,
            frame: input.frame,
            pressed_mask: input.pressed_mask,
            held_mask: input.held_mask,
            consumed: false,
        });

        Ok(self.evaluate_and_arbitrate(input.frame, seq_id))
    }

    /// Deterministically canonicalizes a potentially out-of-order batch of input frames by sorting
    /// on `(frame, pressed_mask, held_mask)` before feeding each frame in order.
    pub fn push_frames_sorted(
        &mut self,
        frames: &[MacroInputFrame],
    ) -> Result<Vec<ChordMacroMatch>, ChordMacroError> {
        let mut sorted = frames.to_vec();
        sorted.sort();
        if let (Some(current_frame), Some(first)) = (self.last_frame, sorted.first())
            && first.frame < current_frame
        {
            return Err(ChordMacroError::NonMonotonicFrame {
                current_frame,
                provided_frame: first.frame,
            });
        }
        let mut all_matches = Vec::new();
        for frame in sorted {
            let mut step_matches = self.push_frame(frame)?;
            all_matches.append(&mut step_matches);
        }
        Ok(all_matches)
    }

    /// Queries the current partial progress of a registered macro at `current_frame`.
    #[must_use]
    pub fn query_progress(
        &self,
        id: ChordMacroId,
        current_frame: u64,
    ) -> Option<ChordMacroProgress> {
        let def = self.definitions.get(&id)?;
        let runtime = self.runtime_states.get(&id).copied().unwrap_or_default();
        Some(self.compute_progress_for_def(def, runtime, current_frame))
    }

    /// Queries the partial progress of all registered macros in deterministic [`ChordMacroId`] order.
    #[must_use]
    pub fn all_progress(&self, current_frame: u64) -> BTreeMap<ChordMacroId, ChordMacroProgress> {
        let mut result = BTreeMap::new();
        for (id, def) in &self.definitions {
            let runtime = self.runtime_states.get(id).copied().unwrap_or_default();
            result.insert(
                *id,
                self.compute_progress_for_def(def, runtime, current_frame),
            );
        }
        result
    }

    /// Computes a canonical, domain-separated BLAKE3 digest of all recognizer definitions,
    /// ring-buffer entries, and runtime state (excluding transient PIE snapshot storage).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(CHORD_MACRO_SEQUENCE_RECOGNIZER_HASH_DOMAIN);
        hasher.write_u64(self.buffer_capacity as u64);
        match self.last_frame {
            Some(frame) => {
                hasher.write_u32(1);
                hasher.write_u64(frame);
            }
            None => hasher.write_u32(0),
        }
        hasher.write_u64(self.next_sequence_id);
        hasher.write_u64(self.total_matches_emitted);

        hasher.write_u64(self.definitions.len() as u64);
        for (id, def) in &self.definitions {
            hasher.write_u64(id.0);
            hasher.write_u32(def.priority);
            hasher.write_u32(def.consume_policy.tag());
            hasher.write_u64(def.cooldown_frames);
            hasher.write_u32(u32::from(def.allow_extra_keys));
            hasher.write_u64(def.steps.len() as u64);
            for step in &def.steps {
                hasher.write_u64(step.required_mask);
                hasher.write_u64(step.forbidden_mask);
                hasher.write_u64(step.chord_tolerance_frames);
                hasher.write_u64(step.max_gap_frames);
            }
        }

        hasher.write_u64(self.runtime_states.len() as u64);
        for (id, state) in &self.runtime_states {
            hasher.write_u64(id.0);
            match state.last_triggered_frame {
                Some(frame) => {
                    hasher.write_u32(1);
                    hasher.write_u64(frame);
                }
                None => hasher.write_u32(0),
            }
            match state.last_triggered_seq {
                Some(seq) => {
                    hasher.write_u32(1);
                    hasher.write_u64(seq);
                }
                None => hasher.write_u32(0),
            }
            hasher.write_u64(state.trigger_count);
        }

        hasher.write_u64(self.ring_buffer.len() as u64);
        for entry in &self.ring_buffer {
            hasher.write_u64(entry.sequence_id);
            hasher.write_u64(entry.frame);
            hasher.write_u64(entry.pressed_mask);
            hasher.write_u64(entry.held_mask);
            hasher.write_u32(u32::from(entry.consumed));
        }

        hasher.finalize()
    }

    fn is_in_cooldown(
        def: &ChordMacroDefinition,
        runtime: MacroRuntimeState,
        current_frame: u64,
    ) -> bool {
        if def.cooldown_frames == 0 {
            return false;
        }
        match runtime.last_triggered_frame {
            Some(last_trig) => current_frame < last_trig.saturating_add(def.cooldown_frames),
            None => false,
        }
    }

    fn event_allowed_for_step(
        entry: &BufferedMacroFrame,
        step: &ChordMacroStep,
        allow_extra_keys: bool,
    ) -> bool {
        let active_bits = entry.pressed_mask | entry.held_mask;
        if (active_bits & step.forbidden_mask) != 0 {
            return false;
        }
        if !allow_extra_keys && (active_bits & !step.required_mask) != 0 {
            return false;
        }
        true
    }

    fn match_step_backwards(
        unconsumed: &[BufferedMacroFrame],
        end_pos: usize,
        step: &ChordMacroStep,
        allow_extra_keys: bool,
    ) -> Option<(usize, u64, Vec<u64>)> {
        let end_entry = unconsumed.get(end_pos)?;
        if !Self::event_allowed_for_step(end_entry, step, allow_extra_keys) {
            return None;
        }
        let end_contrib = end_entry.pressed_mask & step.required_mask;
        if end_contrib == 0 {
            return None;
        }

        let mut collected = end_contrib;
        let mut selected_seqs = vec![end_entry.sequence_id];
        let mut first_pos = end_pos;
        let mut first_frame = end_entry.frame;

        if collected == step.required_mask {
            return Some((first_pos, first_frame, selected_seqs));
        }

        let min_frame = end_entry.frame.saturating_sub(step.chord_tolerance_frames);
        let mut idx = end_pos;
        while idx > 0 {
            idx -= 1;
            let entry = &unconsumed[idx];
            if entry.frame < min_frame {
                break;
            }
            if !Self::event_allowed_for_step(entry, step, allow_extra_keys) {
                continue;
            }
            let needed = step.required_mask & !collected;
            let contrib = entry.pressed_mask & needed;
            if contrib != 0 {
                collected |= contrib;
                selected_seqs.push(entry.sequence_id);
                first_pos = idx;
                first_frame = entry.frame;
                if collected == step.required_mask {
                    selected_seqs.reverse();
                    return Some((first_pos, first_frame, selected_seqs));
                }
            }
        }

        None
    }

    fn find_candidate_match(
        def: &ChordMacroDefinition,
        runtime: MacroRuntimeState,
        unconsumed: &[BufferedMacroFrame],
        current_frame: u64,
        trigger_seq: u64,
    ) -> Option<CandidateMatch> {
        if Self::is_in_cooldown(def, runtime, current_frame) {
            return None;
        }
        if runtime.last_triggered_seq == Some(trigger_seq) {
            return None;
        }
        let last_pos = unconsumed.len().checked_sub(1)?;
        if unconsumed[last_pos].sequence_id != trigger_seq {
            return None;
        }

        let step_count = def.steps.len();
        let last_step = def.steps.last()?;
        let (mut next_step_first_pos, mut next_step_first_frame, mut step_seqs) =
            Self::match_step_backwards(unconsumed, last_pos, last_step, def.allow_extra_keys)?;

        let mut all_step_seqs: Vec<Vec<u64>> = Vec::with_capacity(step_count);
        all_step_seqs.push(std::mem::take(&mut step_seqs));

        for step_idx in (0..step_count.saturating_sub(1)).rev() {
            let next_step = &def.steps[step_idx + 1];
            let step = &def.steps[step_idx];
            let min_prev_end_frame = next_step_first_frame.saturating_sub(next_step.max_gap_frames);

            let mut matched_prev: Option<(usize, u64, Vec<u64>)> = None;
            let mut candidate_end = next_step_first_pos;
            while candidate_end > 0 {
                candidate_end -= 1;
                let entry = &unconsumed[candidate_end];
                if entry.frame < min_prev_end_frame {
                    break;
                }
                if let Some(found) = Self::match_step_backwards(
                    unconsumed,
                    candidate_end,
                    step,
                    def.allow_extra_keys,
                ) {
                    matched_prev = Some(found);
                    break;
                }
            }

            let (prev_first_pos, prev_first_frame, prev_seqs) = matched_prev?;
            next_step_first_pos = prev_first_pos;
            next_step_first_frame = prev_first_frame;
            all_step_seqs.push(prev_seqs);
        }

        all_step_seqs.reverse();
        let mut matched_sequence_ids = Vec::new();
        for mut seqs in all_step_seqs {
            matched_sequence_ids.append(&mut seqs);
        }
        matched_sequence_ids.sort_unstable();
        matched_sequence_ids.dedup();

        Some(CandidateMatch {
            macro_id: def.id,
            priority: def.priority,
            step_count,
            total_required_bits: def.total_required_bits(),
            start_frame: next_step_first_frame,
            triggered_frame: current_frame,
            consume_policy: def.consume_policy,
            matched_sequence_ids,
        })
    }

    fn evaluate_and_arbitrate(
        &mut self,
        current_frame: u64,
        trigger_seq: u64,
    ) -> Vec<ChordMacroMatch> {
        let unconsumed: Vec<BufferedMacroFrame> = self
            .ring_buffer
            .iter()
            .copied()
            .filter(|entry| !entry.consumed)
            .collect();

        if unconsumed.is_empty() {
            return Vec::new();
        }

        let mut candidates = Vec::new();
        for (id, def) in &self.definitions {
            let runtime = self.runtime_states.get(id).copied().unwrap_or_default();
            if let Some(candidate) =
                Self::find_candidate_match(def, runtime, &unconsumed, current_frame, trigger_seq)
            {
                candidates.push(candidate);
            }
        }

        if candidates.is_empty() {
            return Vec::new();
        }

        // Deterministic arbitration order:
        // 1. Higher priority first
        // 2. More steps first (longer combo beats shorter prefix)
        // 3. More total required key bits first (multi-key chord beats single key)
        // 4. Lower ChordMacroId first (order-independent tie-breaker)
        candidates.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.step_count.cmp(&a.step_count))
                .then_with(|| b.total_required_bits.cmp(&a.total_required_bits))
                .then_with(|| a.macro_id.cmp(&b.macro_id))
        });

        let mut consumed_in_tick: BTreeSet<u64> = BTreeSet::new();
        let mut consumed_up_to_frame: Option<u64> = None;
        let mut emitted = Vec::new();

        for candidate in candidates {
            let still_available = candidate.matched_sequence_ids.iter().all(|seq| {
                if consumed_in_tick.contains(seq) {
                    return false;
                }
                if let Some(limit_frame) = consumed_up_to_frame
                    && let Some(entry) = self.ring_buffer.iter().find(|e| e.sequence_id == *seq)
                    && entry.frame <= limit_frame
                {
                    return false;
                }
                true
            });

            if !still_available {
                continue;
            }

            match candidate.consume_policy {
                MacroConsumePolicy::ConsumeMatchedEvents => {
                    for seq in &candidate.matched_sequence_ids {
                        consumed_in_tick.insert(*seq);
                    }
                }
                MacroConsumePolicy::ConsumeUpToMatchFrame => {
                    consumed_up_to_frame = Some(
                        consumed_up_to_frame.map_or(candidate.triggered_frame, |prev| {
                            prev.max(candidate.triggered_frame)
                        }),
                    );
                }
                MacroConsumePolicy::PreserveBuffer => {}
            }

            let state = self.runtime_states.entry(candidate.macro_id).or_default();
            state.last_triggered_frame = Some(candidate.triggered_frame);
            state.last_triggered_seq = Some(trigger_seq);
            state.trigger_count = state.trigger_count.saturating_add(1);
            self.total_matches_emitted = self.total_matches_emitted.saturating_add(1);

            emitted.push(ChordMacroMatch {
                macro_id: candidate.macro_id,
                priority: candidate.priority,
                start_frame: candidate.start_frame,
                triggered_frame: candidate.triggered_frame,
                step_count: candidate.step_count,
                consume_policy: candidate.consume_policy,
                matched_sequence_ids: candidate.matched_sequence_ids,
            });
        }

        if !consumed_in_tick.is_empty() || consumed_up_to_frame.is_some() {
            for entry in &mut self.ring_buffer {
                if consumed_in_tick.contains(&entry.sequence_id) {
                    entry.consumed = true;
                }
                if let Some(limit_frame) = consumed_up_to_frame
                    && entry.frame <= limit_frame
                {
                    entry.consumed = true;
                }
            }
        }

        emitted
    }

    fn compute_progress_for_def(
        &self,
        def: &ChordMacroDefinition,
        runtime: MacroRuntimeState,
        current_frame: u64,
    ) -> ChordMacroProgress {
        let total_steps = def.steps.len();
        let first_mask = def.steps.first().map_or(0, |s| s.required_mask);

        if Self::is_in_cooldown(def, runtime, current_frame) {
            return ChordMacroProgress {
                macro_id: def.id,
                completed_steps: 0,
                total_steps,
                current_step_collected_mask: 0,
                current_step_remaining_mask: first_mask,
                last_matched_frame: None,
                expires_at_frame: None,
                in_cooldown: true,
            };
        }

        let unconsumed: Vec<BufferedMacroFrame> = self
            .ring_buffer
            .iter()
            .copied()
            .filter(|entry| !entry.consumed && entry.frame <= current_frame)
            .collect();

        let mut best = ChordMacroProgress {
            macro_id: def.id,
            completed_steps: 0,
            total_steps,
            current_step_collected_mask: 0,
            current_step_remaining_mask: first_mask,
            last_matched_frame: None,
            expires_at_frame: None,
            in_cooldown: false,
        };

        for start_idx in 0..unconsumed.len() {
            let candidate =
                Self::evaluate_progress_from_start(def, &unconsumed, start_idx, current_frame);
            if Self::is_better_progress(&candidate, &best) {
                best = candidate;
            }
        }

        best
    }

    fn is_better_progress(candidate: &ChordMacroProgress, best: &ChordMacroProgress) -> bool {
        let cand_key = (
            candidate.completed_steps,
            candidate.current_step_collected_mask.count_ones(),
            candidate.last_matched_frame.unwrap_or(0),
        );
        let best_key = (
            best.completed_steps,
            best.current_step_collected_mask.count_ones(),
            best.last_matched_frame.unwrap_or(0),
        );
        cand_key > best_key
    }

    fn evaluate_progress_from_start(
        def: &ChordMacroDefinition,
        unconsumed: &[BufferedMacroFrame],
        start_idx: usize,
        current_frame: u64,
    ) -> ChordMacroProgress {
        let total_steps = def.steps.len();
        let mut step_idx = 0_usize;
        let mut cursor = start_idx;
        let mut prev_step_end_frame: Option<u64> = None;

        while step_idx < total_steps && cursor < unconsumed.len() {
            let step = &def.steps[step_idx];
            let mut collected = 0_u64;
            let mut step_first_frame: Option<u64> = None;
            let mut step_last_frame: Option<u64> = None;
            let mut next_cursor = cursor;

            while next_cursor < unconsumed.len() {
                let entry = &unconsumed[next_cursor];
                if step_first_frame.is_none() {
                    if let Some(prev_end) = prev_step_end_frame
                        && entry.frame.saturating_sub(prev_end) > step.max_gap_frames
                    {
                        break;
                    }
                    if !Self::event_allowed_for_step(entry, step, def.allow_extra_keys) {
                        next_cursor += 1;
                        continue;
                    }
                    let contrib = entry.pressed_mask & step.required_mask;
                    if contrib != 0 {
                        collected |= contrib;
                        step_first_frame = Some(entry.frame);
                        step_last_frame = Some(entry.frame);
                        next_cursor += 1;
                        if collected == step.required_mask {
                            break;
                        }
                    } else {
                        next_cursor += 1;
                    }
                } else if let Some(first_frame) = step_first_frame {
                    if entry.frame.saturating_sub(first_frame) > step.chord_tolerance_frames {
                        break;
                    }
                    if !Self::event_allowed_for_step(entry, step, def.allow_extra_keys) {
                        next_cursor += 1;
                        continue;
                    }
                    let needed = step.required_mask & !collected;
                    let contrib = entry.pressed_mask & needed;
                    if contrib != 0 {
                        collected |= contrib;
                        step_last_frame = Some(entry.frame);
                        next_cursor += 1;
                        if collected == step.required_mask {
                            break;
                        }
                    } else {
                        next_cursor += 1;
                    }
                }
            }

            if collected == step.required_mask {
                let completed_frame = step_last_frame.unwrap_or(0);
                step_idx += 1;
                prev_step_end_frame = Some(completed_frame);
                cursor = next_cursor;
            } else {
                // Partial progress inside `step_idx` if still within chord tolerance window.
                if let Some(first_frame) = step_first_frame {
                    let deadline = first_frame.saturating_add(step.chord_tolerance_frames);
                    if current_frame <= deadline {
                        return ChordMacroProgress {
                            macro_id: def.id,
                            completed_steps: step_idx,
                            total_steps,
                            current_step_collected_mask: collected,
                            current_step_remaining_mask: step.required_mask & !collected,
                            last_matched_frame: step_last_frame,
                            expires_at_frame: Some(deadline),
                            in_cooldown: false,
                        };
                    }
                }
                break;
            }
        }

        if step_idx > 0 && step_idx < total_steps {
            let next_step = &def.steps[step_idx];
            if let Some(prev_end) = prev_step_end_frame {
                let deadline = prev_end.saturating_add(next_step.max_gap_frames);
                if current_frame <= deadline {
                    return ChordMacroProgress {
                        macro_id: def.id,
                        completed_steps: step_idx,
                        total_steps,
                        current_step_collected_mask: 0,
                        current_step_remaining_mask: next_step.required_mask,
                        last_matched_frame: Some(prev_end),
                        expires_at_frame: Some(deadline),
                        in_cooldown: false,
                    };
                }
            }
        }

        ChordMacroProgress {
            macro_id: def.id,
            completed_steps: 0,
            total_steps,
            current_step_collected_mask: 0,
            current_step_remaining_mask: def.steps.first().map_or(0, |s| s.required_mask),
            last_matched_frame: None,
            expires_at_frame: None,
            in_cooldown: false,
        }
    }
}

impl PieParticipant for ChordMacroSequenceRecognizer {
    fn participant_name(&self) -> &'static str {
        "chord_macro_sequence_recognizer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RecognizerPieSnapshot {
            buffer_capacity: self.buffer_capacity,
            definitions: self.definitions.clone(),
            runtime_states: self.runtime_states.clone(),
            ring_buffer: self.ring_buffer.clone(),
            last_frame: self.last_frame,
            next_sequence_id: self.next_sequence_id,
            total_matches_emitted: self.total_matches_emitted,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.buffer_capacity = snapshot.buffer_capacity;
            self.definitions = snapshot.definitions;
            self.runtime_states = snapshot.runtime_states;
            self.ring_buffer = snapshot.ring_buffer;
            self.last_frame = snapshot.last_frame;
            self.next_sequence_id = snapshot.next_sequence_id;
            self.total_matches_emitted = snapshot.total_matches_emitted;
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

    const KEY_A: u64 = 1 << 0;
    const KEY_B: u64 = 1 << 1;
    const KEY_C: u64 = 1 << 2;
    const KEY_DOWN: u64 = 1 << 3;
    const KEY_FORWARD: u64 = 1 << 4;

    #[test]
    fn definition_and_capacity_validation_rejects_invalid_inputs() {
        assert_eq!(
            ChordMacroSequenceRecognizer::with_buffer_capacity(0).err(),
            Some(ChordMacroError::ZeroBufferCapacity)
        );
        assert_eq!(
            ChordMacroSequenceRecognizer::with_buffer_capacity(MAX_MACRO_RING_CAPACITY + 1).err(),
            Some(ChordMacroError::BufferCapacityExceeded {
                requested: MAX_MACRO_RING_CAPACITY + 1,
                max: MAX_MACRO_RING_CAPACITY,
            })
        );

        let mut rec = ChordMacroSequenceRecognizer::new();
        let empty = ChordMacroDefinition::new(ChordMacroId(1), Vec::new());
        assert_eq!(
            rec.register_macro(empty),
            Err(ChordMacroError::EmptySteps {
                macro_id: ChordMacroId(1)
            })
        );

        let too_many = ChordMacroDefinition::new(
            ChordMacroId(2),
            vec![ChordMacroStep::single(KEY_A, 5); MAX_MACRO_STEPS + 1],
        );
        assert_eq!(
            rec.register_macro(too_many),
            Err(ChordMacroError::TooManySteps {
                macro_id: ChordMacroId(2),
                count: MAX_MACRO_STEPS + 1,
                max: MAX_MACRO_STEPS,
            })
        );

        let zero_mask =
            ChordMacroDefinition::new(ChordMacroId(3), vec![ChordMacroStep::single(0, 0)]);
        assert_eq!(
            rec.register_macro(zero_mask),
            Err(ChordMacroError::EmptyRequiredMask {
                macro_id: ChordMacroId(3),
                step_index: 0,
            })
        );

        let overlapping = ChordMacroDefinition::new(
            ChordMacroId(4),
            vec![ChordMacroStep::chord(KEY_A | KEY_B, 2, 0).with_forbidden_mask(KEY_B | KEY_C)],
        );
        assert_eq!(
            rec.register_macro(overlapping),
            Err(ChordMacroError::OverlappingMasks {
                macro_id: ChordMacroId(4),
                step_index: 0,
                overlap_mask: KEY_B,
            })
        );

        let valid =
            ChordMacroDefinition::new(ChordMacroId(5), vec![ChordMacroStep::single(KEY_A, 0)]);
        assert_eq!(rec.register_macro(valid.clone()), Ok(()));
        assert_eq!(
            rec.register_macro(valid),
            Err(ChordMacroError::DuplicateMacroId(ChordMacroId(5)))
        );
    }

    #[test]
    fn chord_tolerance_window_matches_within_limit_and_rejects_expired() {
        let mut rec = ChordMacroSequenceRecognizer::new();
        let chord_id = ChordMacroId(10);
        assert_eq!(
            rec.register_macro(ChordMacroDefinition::new(
                chord_id,
                vec![ChordMacroStep::chord(KEY_A | KEY_B, 3, 0)],
            )),
            Ok(())
        );

        // Press A at frame 10, B at frame 14 -> delta 4 > tolerance 3 -> no match.
        assert_eq!(
            rec.push_frame(MacroInputFrame::press(10, KEY_A)),
            Ok(Vec::new())
        );
        let progress_mid = rec
            .query_progress(chord_id, 12)
            .unwrap_or_else(|| panic!("expected progress"));
        assert_eq!(progress_mid.completed_steps, 0);
        assert_eq!(progress_mid.current_step_collected_mask, KEY_A);
        assert_eq!(progress_mid.current_step_remaining_mask, KEY_B);
        assert_eq!(progress_mid.expires_at_frame, Some(13));
        assert_eq!(
            rec.push_frame(MacroInputFrame::press(14, KEY_B)),
            Ok(Vec::new())
        );

        // Press A at frame 20, B at frame 23 -> delta 3 <= tolerance 3 -> matches!
        assert_eq!(
            rec.push_frame(MacroInputFrame::press(20, KEY_A)),
            Ok(Vec::new())
        );
        let matches = rec
            .push_frame(MacroInputFrame::press(23, KEY_B))
            .unwrap_or_else(|err| panic!("push failed: {err}"));
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].macro_id, chord_id);
        assert_eq!(matches[0].start_frame, 20);
        assert_eq!(matches[0].triggered_frame, 23);
        assert_eq!(matches[0].matched_sequence_ids.len(), 2);
    }

    #[test]
    fn multi_step_macro_with_chord_finisher_and_partial_progress() {
        let mut rec = ChordMacroSequenceRecognizer::new();
        let hadouken_ex = ChordMacroId(100);
        assert_eq!(
            rec.register_macro(
                ChordMacroDefinition::new(
                    hadouken_ex,
                    vec![
                        ChordMacroStep::single(KEY_DOWN, 0),
                        ChordMacroStep::single(KEY_FORWARD, 6),
                        ChordMacroStep::chord(KEY_A | KEY_B, 2, 6),
                    ],
                )
                .with_priority(10),
            ),
            Ok(())
        );

        assert_eq!(
            rec.push_frame(MacroInputFrame::press(10, KEY_DOWN)),
            Ok(Vec::new())
        );
        let p1 = rec
            .query_progress(hadouken_ex, 12)
            .unwrap_or_else(|| panic!("expected progress after step 0"));
        assert_eq!(p1.completed_steps, 1);
        assert_eq!(p1.expires_at_frame, Some(16));

        assert_eq!(
            rec.push_frame(MacroInputFrame::press(15, KEY_FORWARD)),
            Ok(Vec::new())
        );
        let p2 = rec
            .query_progress(hadouken_ex, 18)
            .unwrap_or_else(|| panic!("expected progress after step 1"));
        assert_eq!(p2.completed_steps, 2);
        assert_eq!(p2.current_step_remaining_mask, KEY_A | KEY_B);

        assert_eq!(
            rec.push_frame(MacroInputFrame::press(19, KEY_A)),
            Ok(Vec::new())
        );
        let p3 = rec
            .query_progress(hadouken_ex, 20)
            .unwrap_or_else(|| panic!("expected partial chord progress on step 2"));
        assert_eq!(p3.completed_steps, 2);
        assert_eq!(p3.current_step_collected_mask, KEY_A);
        assert_eq!(p3.current_step_remaining_mask, KEY_B);

        let matches = rec
            .push_frame(MacroInputFrame::press(21, KEY_B))
            .unwrap_or_else(|err| panic!("push failed: {err}"));
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].macro_id, hadouken_ex);
        assert_eq!(matches[0].start_frame, 10);
        assert_eq!(matches[0].triggered_frame, 21);
        assert_eq!(matches[0].step_count, 3);
    }

    #[test]
    fn priority_arbitration_tie_breaking_and_consumption_prevent_duplicate_triggers() {
        let mut rec = ChordMacroSequenceRecognizer::new();
        let low_single = ChordMacroId(1);
        let high_chord = ChordMacroId(2);
        let tie_id_a = ChordMacroId(5);
        let tie_id_b = ChordMacroId(6);

        assert_eq!(
            rec.register_macro(
                ChordMacroDefinition::new(low_single, vec![ChordMacroStep::single(KEY_A, 0)])
                    .with_priority(1),
            ),
            Ok(())
        );
        assert_eq!(
            rec.register_macro(
                ChordMacroDefinition::new(
                    high_chord,
                    vec![ChordMacroStep::chord(KEY_A | KEY_B, 2, 0)],
                )
                .with_priority(5),
            ),
            Ok(())
        );
        // Same priority, same steps, same key count -> lower ChordMacroId (5) wins over (6).
        assert_eq!(
            rec.register_macro(
                ChordMacroDefinition::new(tie_id_b, vec![ChordMacroStep::single(KEY_C, 0)])
                    .with_priority(5),
            ),
            Ok(())
        );
        assert_eq!(
            rec.register_macro(
                ChordMacroDefinition::new(tie_id_a, vec![ChordMacroStep::single(KEY_C, 0)])
                    .with_priority(5),
            ),
            Ok(())
        );

        let m1 = rec
            .push_frame(MacroInputFrame::press(10, KEY_A | KEY_B))
            .unwrap_or_else(|err| panic!("push failed: {err}"));
        assert_eq!(m1.len(), 1);
        assert_eq!(m1[0].macro_id, high_chord);

        // Next frame with zero press should not re-trigger.
        assert_eq!(
            rec.push_frame(MacroInputFrame::press(11, 0)),
            Ok(Vec::new())
        );

        let m2 = rec
            .push_frame(MacroInputFrame::press(12, KEY_C))
            .unwrap_or_else(|err| panic!("push failed: {err}"));
        assert_eq!(m2.len(), 1);
        assert_eq!(m2[0].macro_id, tie_id_a);
    }

    #[test]
    fn ring_buffer_fixed_capacity_evicts_oldest_and_rejects_non_monotonic_frames() {
        let mut rec = ChordMacroSequenceRecognizer::with_buffer_capacity(3)
            .unwrap_or_else(|err| panic!("capacity init failed: {err}"));
        assert_eq!(rec.buffer_capacity(), 3);

        for frame in 1..=5_u64 {
            assert_eq!(
                rec.push_frame(MacroInputFrame::press(frame, KEY_A)),
                Ok(Vec::new())
            );
        }
        assert_eq!(rec.buffered_len(), 3);
        let retained_frames: Vec<u64> = rec.buffered_frames().map(|e| e.frame).collect();
        assert_eq!(retained_frames, vec![3, 4, 5]);

        let hash_before_err = rec.state_hash();
        assert_eq!(
            rec.push_frame(MacroInputFrame::press(4, KEY_B)),
            Err(ChordMacroError::NonMonotonicFrame {
                current_frame: 5,
                provided_frame: 4,
            })
        );
        assert_eq!(rec.state_hash(), hash_before_err);
    }

    #[test]
    fn pie_participant_roundtrip_and_order_independent_state_hash() {
        let def_a = ChordMacroDefinition::new(
            ChordMacroId(10),
            vec![ChordMacroStep::chord(KEY_A | KEY_B, 2, 0)],
        )
        .with_priority(3);
        let def_b = ChordMacroDefinition::new(
            ChordMacroId(20),
            vec![
                ChordMacroStep::single(KEY_DOWN, 0),
                ChordMacroStep::single(KEY_C, 4),
            ],
        )
        .with_priority(4);

        let mut rec_ab = ChordMacroSequenceRecognizer::new();
        assert_eq!(rec_ab.register_macro(def_a.clone()), Ok(()));
        assert_eq!(rec_ab.register_macro(def_b.clone()), Ok(()));

        let mut rec_ba = ChordMacroSequenceRecognizer::new();
        assert_eq!(rec_ba.register_macro(def_b), Ok(()));
        assert_eq!(rec_ba.register_macro(def_a), Ok(()));

        assert_eq!(rec_ab.state_hash(), rec_ba.state_hash());
        assert_eq!(rec_ab.participant_name(), "chord_macro_sequence_recognizer");

        let pre_pie_hash = rec_ab.state_hash();
        rec_ab.capture_pie_snapshot();

        assert_eq!(
            rec_ab.push_frame(MacroInputFrame::press(5, KEY_DOWN)),
            Ok(Vec::new())
        );
        let _ = rec_ab.push_frame(MacroInputFrame::press(7, KEY_C));
        assert_ne!(rec_ab.state_hash(), pre_pie_hash);
        assert_eq!(rec_ab.total_matches_emitted(), 1);

        rec_ab.reset_pie_state();
        rec_ab.restore_pie_snapshot();
        assert_eq!(rec_ab.state_hash(), pre_pie_hash);
        assert_eq!(rec_ab.total_matches_emitted(), 0);
        assert_eq!(rec_ab.buffered_len(), 0);
    }
}

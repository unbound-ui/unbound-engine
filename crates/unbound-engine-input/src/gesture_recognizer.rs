//! Deterministic, headless high-level input gesture recognizer and consumption arbiter.
//!
//! Single Source of Truth (SSOT) for:
//! - Default logical-tick gesture timing windows (`DEFAULT_*_TICKS`),
//! - Ambiguity consumption arbitration priority (`Chord > Hold > DoubleTap > Tap`),
//! - Accessibility window scaling in integer permille (`window_scale_permille`),
//! - Per-`PlayerSlot` isolated state machines with automatic disconnect cancellation,
//! - Domain-separated BLAKE3 state and per-tick event batch hashing, and
//! - `PieParticipant` zero-residual snapshot/reset/restore lifecycle.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, PieParticipant, Vec2};

use crate::player_router::{MAX_PLAYER_SLOTS, MIN_PLAYER_SLOTS, PlayerSlot};
use crate::types::{ActionId, ActionSnapshot, canonical_f32};

/// Default maximum press duration (in logical ticks) for a [`GestureSpec::Tap`].
pub const DEFAULT_TAP_MAX_TICKS: u32 = 12;
/// Default hold duration (in logical ticks) required to trigger [`GestureSpec::Hold`].
pub const DEFAULT_HOLD_DURATION_TICKS: u32 = 24;
/// Default maximum gap (in logical ticks) between taps for [`GestureSpec::DoubleTap`].
pub const DEFAULT_DOUBLE_TAP_WINDOW_TICKS: u32 = 18;
/// Default maximum press spread (in logical ticks) for [`GestureSpec::Chord`].
pub const DEFAULT_CHORD_WINDOW_TICKS: u32 = 6;
/// Default maximum flick duration (in logical ticks) for [`GestureSpec::DirectionalFlick`].
pub const DEFAULT_FLICK_WINDOW_TICKS: u32 = 6;
/// Default radial deadzone radius for [`GestureSpec::DirectionalFlick`].
pub const DEFAULT_FLICK_DEADZONE: f32 = 0.20;
/// Default minimum deflection magnitude for [`GestureSpec::DirectionalFlick`].
pub const DEFAULT_FLICK_MIN_MAGNITUDE: f32 = 0.75;
/// Default minimum radial speed (units per tick) for [`GestureSpec::DirectionalFlick`].
pub const DEFAULT_FLICK_MIN_SPEED_PER_TICK: f32 = 0.25;
/// Default cooldown ticks after a [`GestureSpec::DirectionalFlick`] triggers.
pub const DEFAULT_FLICK_COOLDOWN_TICKS: u32 = 10;

/// Default accessibility window scale in integer permille (`1000` = `1.0x`).
pub const DEFAULT_WINDOW_SCALE_PERMILLE: u32 = 1000;
/// Minimum allowed accessibility window scale in integer permille (`250` = `0.25x`).
pub const MIN_WINDOW_SCALE_PERMILLE: u32 = 250;
/// Maximum allowed accessibility window scale in integer permille (`4000` = `4.0x`).
pub const MAX_WINDOW_SCALE_PERMILLE: u32 = 4000;

/// SSOT arbitration priority order for digital gestures sharing an action binding.
pub const DIGITAL_GESTURE_ARBITRATION_ORDER: [GestureKind; 4] = [
    GestureKind::Chord,
    GestureKind::Hold,
    GestureKind::DoubleTap,
    GestureKind::Tap,
];

const DOMAIN_GESTURE_RECOGNIZER_STATE: &[u8] = b"unbound.input.gesture_recognizer.state.v1";
const DOMAIN_GESTURE_EVENT_BATCH: &[u8] = b"unbound.input.gesture_recognizer.batch.v1";

/// Deterministic identifier for a registered gesture rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GestureId(pub u32);

impl GestureId {
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        let mut hasher = DeterministicHasher::new();
        hasher.write_bytes(name.as_bytes());
        let h = hasher.finish();
        Self(((h >> 32) ^ h) as u32)
    }
}

/// High-level gesture family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GestureKind {
    Tap,
    Hold,
    DoubleTap,
    Chord,
    DirectionalFlick,
}

impl GestureKind {
    /// SSOT arbitration priority rank (higher wins): `Chord > Hold > DoubleTap > Tap`.
    #[must_use]
    pub const fn arbitration_priority(self) -> u8 {
        match self {
            Self::Chord => 40,
            Self::Hold => 30,
            Self::DirectionalFlick => 25,
            Self::DoubleTap => 20,
            Self::Tap => 10,
        }
    }

    const fn tag_u8(self) -> u8 {
        match self {
            Self::Tap => 0,
            Self::Hold => 1,
            Self::DoubleTap => 2,
            Self::Chord => 3,
            Self::DirectionalFlick => 4,
        }
    }
}

/// Lifecycle phase of a gesture state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GesturePhase {
    Pending,
    Triggered,
    Ongoing,
    Completed,
    Canceled,
}

impl GesturePhase {
    const fn tag_u8(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Triggered => 1,
            Self::Ongoing => 2,
            Self::Completed => 3,
            Self::Canceled => 4,
        }
    }
}

/// Reason a gesture transitioned into [`GesturePhase::Canceled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GestureCancelReason {
    ReleasedEarly,
    WindowExpired,
    ConsumedByHigherPriority,
    SlotDisconnected,
    RuleRemoved,
    Reset,
}

impl GestureCancelReason {
    const fn tag_u8(self) -> u8 {
        match self {
            Self::ReleasedEarly => 0,
            Self::WindowExpired => 1,
            Self::ConsumedByHigherPriority => 2,
            Self::SlotDisconnected => 3,
            Self::RuleRemoved => 4,
            Self::Reset => 5,
        }
    }
}

/// Quantized 8-way direction for [`GestureSpec::DirectionalFlick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlickDirection {
    Right,
    UpRight,
    Up,
    UpLeft,
    Left,
    DownLeft,
    Down,
    DownRight,
}

impl FlickDirection {
    /// Quantizes a finite non-zero 2D vector into one of 8 compass directions.
    #[must_use]
    pub fn from_vec2(dir: Vec2) -> Option<Self> {
        if !dir.x.is_finite() || !dir.y.is_finite() {
            return None;
        }
        let len_sq = dir.x * dir.x + dir.y * dir.y;
        if !len_sq.is_finite() || len_sq <= f32::EPSILON {
            return None;
        }
        // tan(22.5 deg) = sqrt(2) - 1 ≈ 0.41421356
        const TAN_22_5: f32 = 0.414_213_57;
        let ax = dir.x.abs();
        let ay = dir.y.abs();
        let sx = dir.x >= 0.0;
        let sy = dir.y >= 0.0;

        if ay <= ax * TAN_22_5 {
            Some(if sx { Self::Right } else { Self::Left })
        } else if ax <= ay * TAN_22_5 {
            Some(if sy { Self::Up } else { Self::Down })
        } else {
            Some(match (sx, sy) {
                (true, true) => Self::UpRight,
                (false, true) => Self::UpLeft,
                (false, false) => Self::DownLeft,
                (true, false) => Self::DownRight,
            })
        }
    }

    #[must_use]
    pub const fn is_cardinal(self) -> bool {
        matches!(self, Self::Right | Self::Up | Self::Left | Self::Down)
    }

    const fn tag_u8(self) -> u8 {
        match self {
            Self::Right => 0,
            Self::UpRight => 1,
            Self::Up => 2,
            Self::UpLeft => 3,
            Self::Left => 4,
            Self::DownLeft => 5,
            Self::Down => 6,
            Self::DownRight => 7,
        }
    }
}

/// Direction filter applied to a [`GestureSpec::DirectionalFlick`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlickDirectionFilter {
    #[default]
    Any,
    CardinalOnly,
    Exact(FlickDirection),
}

impl FlickDirectionFilter {
    #[must_use]
    pub const fn matches(self, dir: FlickDirection) -> bool {
        match self {
            Self::Any => true,
            Self::CardinalOnly => dir.is_cardinal(),
            Self::Exact(target) => target.tag_u8() == dir.tag_u8(),
        }
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Any => hasher.write_bytes(&[0]),
            Self::CardinalOnly => hasher.write_bytes(&[1]),
            Self::Exact(dir) => hasher.write_bytes(&[2, dir.tag_u8()]),
        }
    }
}

/// Explicit validation and runtime error for [`GestureRecognizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GestureError {
    ZeroWindow {
        gesture_id: GestureId,
        field: &'static str,
    },
    InsufficientChordActions {
        gesture_id: GestureId,
        count: usize,
    },
    InvalidFloatParameter {
        gesture_id: GestureId,
        field: &'static str,
    },
    InvalidThresholdRange {
        gesture_id: GestureId,
        field: &'static str,
    },
    InvalidWindowScalePermille {
        permille: u32,
        min: u32,
        max: u32,
    },
    NonMonotonicTick {
        slot: PlayerSlot,
        previous_tick: u64,
        current_tick: u64,
    },
}

impl fmt::Display for GestureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroWindow { gesture_id, field } => write!(
                f,
                "gesture {} has zero timing window for `{field}`",
                gesture_id.0
            ),
            Self::InsufficientChordActions { gesture_id, count } => write!(
                f,
                "chord gesture {} requires at least 2 distinct actions, got {count}",
                gesture_id.0
            ),
            Self::InvalidFloatParameter { gesture_id, field } => write!(
                f,
                "gesture {} has non-finite float parameter `{field}`",
                gesture_id.0
            ),
            Self::InvalidThresholdRange { gesture_id, field } => write!(
                f,
                "gesture {} has out-of-range threshold parameter `{field}`",
                gesture_id.0
            ),
            Self::InvalidWindowScalePermille { permille, min, max } => write!(
                f,
                "window_scale_permille {permille} is out of valid range [{min}, {max}]"
            ),
            Self::NonMonotonicTick {
                slot,
                previous_tick,
                current_tick,
            } => write!(
                f,
                "non-monotonic tick for {slot}: previous={previous_tick}, current={current_tick}"
            ),
        }
    }
}

impl std::error::Error for GestureError {}

/// Scales a base logical-tick window by an integer permille accessibility factor (`1000 = 1.0x`).
///
/// Uses ceiling integer division so any non-zero base window remains at least `1` tick.
#[must_use]
pub const fn scale_window_ticks(base_ticks: u32, scale_permille: u32) -> u32 {
    if base_ticks == 0 {
        return 0;
    }
    let scaled = (base_ticks as u64)
        .saturating_mul(scale_permille as u64)
        .saturating_add(999)
        / 1000;
    if scaled == 0 {
        1
    } else if scaled > u32::MAX as u64 {
        u32::MAX
    } else {
        scaled as u32
    }
}

/// Specification of one of the 5 supported input gestures.
#[derive(Debug, Clone, PartialEq)]
pub enum GestureSpec {
    Tap {
        action: ActionId,
        max_duration_ticks: u32,
    },
    Hold {
        action: ActionId,
        hold_ticks: u32,
        emit_ongoing: bool,
    },
    DoubleTap {
        action: ActionId,
        max_tap_ticks: u32,
        max_gap_ticks: u32,
    },
    Chord {
        actions: BTreeSet<ActionId>,
        window_ticks: u32,
    },
    DirectionalFlick {
        axis_action: ActionId,
        window_ticks: u32,
        deadzone: f32,
        min_magnitude: f32,
        min_speed_per_tick: f32,
        cooldown_ticks: u32,
        direction: FlickDirectionFilter,
    },
}

impl GestureSpec {
    #[must_use]
    pub const fn tap(action: ActionId) -> Self {
        Self::Tap {
            action,
            max_duration_ticks: DEFAULT_TAP_MAX_TICKS,
        }
    }

    #[must_use]
    pub const fn tap_with_max_ticks(action: ActionId, max_duration_ticks: u32) -> Self {
        Self::Tap {
            action,
            max_duration_ticks,
        }
    }

    #[must_use]
    pub const fn hold(action: ActionId, hold_ticks: u32) -> Self {
        Self::Hold {
            action,
            hold_ticks,
            emit_ongoing: true,
        }
    }

    #[must_use]
    pub const fn double_tap(action: ActionId, max_tap_ticks: u32, max_gap_ticks: u32) -> Self {
        Self::DoubleTap {
            action,
            max_tap_ticks,
            max_gap_ticks,
        }
    }

    #[must_use]
    pub fn chord(actions: impl IntoIterator<Item = ActionId>, window_ticks: u32) -> Self {
        Self::Chord {
            actions: actions.into_iter().collect(),
            window_ticks,
        }
    }

    #[must_use]
    pub const fn directional_flick(axis_action: ActionId) -> Self {
        Self::DirectionalFlick {
            axis_action,
            window_ticks: DEFAULT_FLICK_WINDOW_TICKS,
            deadzone: DEFAULT_FLICK_DEADZONE,
            min_magnitude: DEFAULT_FLICK_MIN_MAGNITUDE,
            min_speed_per_tick: DEFAULT_FLICK_MIN_SPEED_PER_TICK,
            cooldown_ticks: DEFAULT_FLICK_COOLDOWN_TICKS,
            direction: FlickDirectionFilter::Any,
        }
    }

    #[must_use]
    pub const fn kind(&self) -> GestureKind {
        match self {
            Self::Tap { .. } => GestureKind::Tap,
            Self::Hold { .. } => GestureKind::Hold,
            Self::DoubleTap { .. } => GestureKind::DoubleTap,
            Self::Chord { .. } => GestureKind::Chord,
            Self::DirectionalFlick { .. } => GestureKind::DirectionalFlick,
        }
    }

    fn specificity(&self) -> usize {
        match self {
            Self::Chord { actions, .. } => actions.len(),
            _ => 1,
        }
    }

    fn references_digital_action(&self, action: ActionId) -> bool {
        match self {
            Self::Tap { action: a, .. }
            | Self::Hold { action: a, .. }
            | Self::DoubleTap { action: a, .. } => *a == action,
            Self::Chord { actions, .. } => actions.contains(&action),
            Self::DirectionalFlick { .. } => false,
        }
    }

    fn validate(&self, gesture_id: GestureId) -> Result<(), GestureError> {
        match self {
            Self::Tap {
                max_duration_ticks, ..
            } => {
                if *max_duration_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "max_duration_ticks",
                    });
                }
            }
            Self::Hold { hold_ticks, .. } => {
                if *hold_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "hold_ticks",
                    });
                }
            }
            Self::DoubleTap {
                max_tap_ticks,
                max_gap_ticks,
                ..
            } => {
                if *max_tap_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "max_tap_ticks",
                    });
                }
                if *max_gap_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "max_gap_ticks",
                    });
                }
            }
            Self::Chord {
                actions,
                window_ticks,
            } => {
                if actions.len() < 2 {
                    return Err(GestureError::InsufficientChordActions {
                        gesture_id,
                        count: actions.len(),
                    });
                }
                if *window_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "window_ticks",
                    });
                }
            }
            Self::DirectionalFlick {
                window_ticks,
                deadzone,
                min_magnitude,
                min_speed_per_tick,
                ..
            } => {
                if *window_ticks == 0 {
                    return Err(GestureError::ZeroWindow {
                        gesture_id,
                        field: "window_ticks",
                    });
                }
                if !deadzone.is_finite() {
                    return Err(GestureError::InvalidFloatParameter {
                        gesture_id,
                        field: "deadzone",
                    });
                }
                if !min_magnitude.is_finite() {
                    return Err(GestureError::InvalidFloatParameter {
                        gesture_id,
                        field: "min_magnitude",
                    });
                }
                if !min_speed_per_tick.is_finite() {
                    return Err(GestureError::InvalidFloatParameter {
                        gesture_id,
                        field: "min_speed_per_tick",
                    });
                }
                if *deadzone < 0.0 || *deadzone >= 1.0 {
                    return Err(GestureError::InvalidThresholdRange {
                        gesture_id,
                        field: "deadzone",
                    });
                }
                if *min_magnitude <= *deadzone || *min_magnitude > 1.0 {
                    return Err(GestureError::InvalidThresholdRange {
                        gesture_id,
                        field: "min_magnitude",
                    });
                }
                if *min_speed_per_tick <= 0.0 {
                    return Err(GestureError::InvalidThresholdRange {
                        gesture_id,
                        field: "min_speed_per_tick",
                    });
                }
            }
        }
        Ok(())
    }

    fn canonicalized(self) -> Self {
        match self {
            Self::DirectionalFlick {
                axis_action,
                window_ticks,
                deadzone,
                min_magnitude,
                min_speed_per_tick,
                cooldown_ticks,
                direction,
            } => Self::DirectionalFlick {
                axis_action,
                window_ticks,
                deadzone: canonical_f32(deadzone),
                min_magnitude: canonical_f32(min_magnitude),
                min_speed_per_tick: canonical_f32(min_speed_per_tick),
                cooldown_ticks,
                direction,
            },
            other => other,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind().tag_u8()]);
        match self {
            Self::Tap {
                action,
                max_duration_ticks,
            } => {
                hasher.write_u32(action.0);
                hasher.write_u32(*max_duration_ticks);
            }
            Self::Hold {
                action,
                hold_ticks,
                emit_ongoing,
            } => {
                hasher.write_u32(action.0);
                hasher.write_u32(*hold_ticks);
                hasher.write_bytes(&[u8::from(*emit_ongoing)]);
            }
            Self::DoubleTap {
                action,
                max_tap_ticks,
                max_gap_ticks,
            } => {
                hasher.write_u32(action.0);
                hasher.write_u32(*max_tap_ticks);
                hasher.write_u32(*max_gap_ticks);
            }
            Self::Chord {
                actions,
                window_ticks,
            } => {
                hasher.write_u64(actions.len() as u64);
                for action in actions {
                    hasher.write_u32(action.0);
                }
                hasher.write_u32(*window_ticks);
            }
            Self::DirectionalFlick {
                axis_action,
                window_ticks,
                deadzone,
                min_magnitude,
                min_speed_per_tick,
                cooldown_ticks,
                direction,
            } => {
                hasher.write_u32(axis_action.0);
                hasher.write_u32(*window_ticks);
                hasher.write_f32(canonical_f32(*deadzone));
                hasher.write_f32(canonical_f32(*min_magnitude));
                hasher.write_f32(canonical_f32(*min_speed_per_tick));
                hasher.write_u32(*cooldown_ticks);
                direction.write_blake3(hasher);
            }
        }
    }
}

/// Registered gesture rule with arbitration metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct GestureRule {
    pub id: GestureId,
    pub spec: GestureSpec,
    /// If true, triggering this rule exclusively consumes its bound action(s) for the current press cycle.
    pub exclusive: bool,
    /// Optional tie-breaker within the same [`GestureKind`] (higher wins).
    pub priority_bias: i16,
}

impl GestureRule {
    #[must_use]
    pub fn new(id: GestureId, spec: GestureSpec) -> Self {
        Self {
            id,
            spec,
            exclusive: true,
            priority_bias: 0,
        }
    }

    #[must_use]
    pub const fn with_exclusive(mut self, exclusive: bool) -> Self {
        self.exclusive = exclusive;
        self
    }

    #[must_use]
    pub const fn with_priority_bias(mut self, priority_bias: i16) -> Self {
        self.priority_bias = priority_bias;
        self
    }

    fn arbitration_key(&self) -> ArbitrationKey {
        (
            Reverse(self.spec.kind().arbitration_priority()),
            Reverse(self.spec.specificity()),
            Reverse(self.priority_bias),
            self.id,
        )
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.id.0);
        hasher.write_bytes(&[u8::from(self.exclusive)]);
        hasher.write_bytes(&self.priority_bias.to_le_bytes());
        self.spec.write_blake3(hasher);
    }
}

type ArbitrationKey = (Reverse<u8>, Reverse<usize>, Reverse<i16>, GestureId);

/// Emitted gesture lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GestureEvent {
    pub tick: u64,
    pub slot: PlayerSlot,
    pub gesture_id: GestureId,
    pub kind: GestureKind,
    pub phase: GesturePhase,
    pub elapsed_ticks: u32,
    pub progress_permille: u16,
    pub direction: Vec2,
    pub flick_direction: Option<FlickDirection>,
    pub peak_speed: f32,
    pub cancel_reason: Option<GestureCancelReason>,
}

impl GestureEvent {
    #[allow(clippy::too_many_arguments)]
    fn digital(
        tick: u64,
        slot: PlayerSlot,
        gesture_id: GestureId,
        kind: GestureKind,
        phase: GesturePhase,
        elapsed_ticks: u32,
        progress_permille: u16,
        cancel_reason: Option<GestureCancelReason>,
    ) -> Self {
        Self {
            tick,
            slot,
            gesture_id,
            kind,
            phase,
            elapsed_ticks,
            progress_permille: progress_permille.min(1000),
            direction: Vec2::ZERO,
            flick_direction: None,
            peak_speed: 0.0,
            cancel_reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn flick(
        tick: u64,
        slot: PlayerSlot,
        gesture_id: GestureId,
        phase: GesturePhase,
        elapsed_ticks: u32,
        progress_permille: u16,
        direction: Vec2,
        flick_direction: Option<FlickDirection>,
        peak_speed: f32,
        cancel_reason: Option<GestureCancelReason>,
    ) -> Self {
        Self {
            tick,
            slot,
            gesture_id,
            kind: GestureKind::DirectionalFlick,
            phase,
            elapsed_ticks,
            progress_permille: progress_permille.min(1000),
            direction: Vec2::new(canonical_f32(direction.x), canonical_f32(direction.y)),
            flick_direction,
            peak_speed: canonical_f32(peak_speed),
            cancel_reason,
        }
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_bytes(&[self.slot.index(), self.kind.tag_u8(), self.phase.tag_u8()]);
        hasher.write_u32(self.gesture_id.0);
        hasher.write_u32(self.elapsed_ticks);
        hasher.write_bytes(&self.progress_permille.to_le_bytes());
        hasher.write_vec2(Vec2::new(
            canonical_f32(self.direction.x),
            canonical_f32(self.direction.y),
        ));
        match self.flick_direction {
            Some(dir) => hasher.write_bytes(&[1, dir.tag_u8()]),
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_f32(canonical_f32(self.peak_speed));
        match self.cancel_reason {
            Some(reason) => hasher.write_bytes(&[1, reason.tag_u8()]),
            None => hasher.write_bytes(&[0]),
        }
    }
}

/// Computes a domain-separated BLAKE3 digest for a slice of [`GestureEvent`]s.
#[must_use]
pub fn hash_event_batch(events: &[GestureEvent]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(DOMAIN_GESTURE_EVENT_BATCH);
    hasher.write_u64(events.len() as u64);
    for event in events {
        event.write_blake3(&mut hasher);
    }
    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq)]
enum RuleMachineState {
    Idle,
    TapPressing {
        press_tick: u64,
    },
    TapDeferred {
        press_tick: u64,
        release_tick: u64,
    },
    HoldCharging {
        press_tick: u64,
    },
    HoldActive {
        press_tick: u64,
    },
    DoubleTapFirstPress {
        press_tick: u64,
    },
    DoubleTapWaitingSecond {
        first_release_tick: u64,
    },
    DoubleTapSecondPress {
        press_tick: u64,
    },
    ChordPending {
        first_press_tick: u64,
    },
    ChordActive {
        trigger_tick: u64,
    },
    FlickTracking {
        start_tick: u64,
        prev_pos: Vec2,
        peak_speed: f32,
    },
    FlickWaitNeutral {
        cooldown_until_tick: u64,
    },
}

impl RuleMachineState {
    const fn is_active_or_pending(&self) -> bool {
        !matches!(self, Self::Idle | Self::FlickWaitNeutral { .. })
    }

    const fn blocks_lower_priority_tap(&self) -> bool {
        matches!(
            self,
            Self::HoldCharging { .. }
                | Self::HoldActive { .. }
                | Self::DoubleTapFirstPress { .. }
                | Self::DoubleTapWaitingSecond { .. }
                | Self::DoubleTapSecondPress { .. }
                | Self::ChordPending { .. }
                | Self::ChordActive { .. }
        )
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Idle => hasher.write_bytes(&[0]),
            Self::TapPressing { press_tick } => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(press_tick);
            }
            Self::TapDeferred {
                press_tick,
                release_tick,
            } => {
                hasher.write_bytes(&[2]);
                hasher.write_u64(press_tick);
                hasher.write_u64(release_tick);
            }
            Self::HoldCharging { press_tick } => {
                hasher.write_bytes(&[3]);
                hasher.write_u64(press_tick);
            }
            Self::HoldActive { press_tick } => {
                hasher.write_bytes(&[4]);
                hasher.write_u64(press_tick);
            }
            Self::DoubleTapFirstPress { press_tick } => {
                hasher.write_bytes(&[5]);
                hasher.write_u64(press_tick);
            }
            Self::DoubleTapWaitingSecond { first_release_tick } => {
                hasher.write_bytes(&[6]);
                hasher.write_u64(first_release_tick);
            }
            Self::DoubleTapSecondPress { press_tick } => {
                hasher.write_bytes(&[7]);
                hasher.write_u64(press_tick);
            }
            Self::ChordPending { first_press_tick } => {
                hasher.write_bytes(&[8]);
                hasher.write_u64(first_press_tick);
            }
            Self::ChordActive { trigger_tick } => {
                hasher.write_bytes(&[9]);
                hasher.write_u64(trigger_tick);
            }
            Self::FlickTracking {
                start_tick,
                prev_pos,
                peak_speed,
            } => {
                hasher.write_bytes(&[10]);
                hasher.write_u64(start_tick);
                hasher.write_vec2(Vec2::new(
                    canonical_f32(prev_pos.x),
                    canonical_f32(prev_pos.y),
                ));
                hasher.write_f32(canonical_f32(peak_speed));
            }
            Self::FlickWaitNeutral {
                cooldown_until_tick,
            } => {
                hasher.write_bytes(&[11]);
                hasher.write_u64(cooldown_until_tick);
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
struct SlotRuntimeState {
    last_tick: Option<u64>,
    action_press_ticks: BTreeMap<ActionId, u64>,
    consumed_until_release: BTreeSet<ActionId>,
    last_axis_samples: BTreeMap<ActionId, Vec2>,
    machine_states: BTreeMap<GestureId, RuleMachineState>,
}

impl SlotRuntimeState {
    fn is_empty(&self) -> bool {
        self.last_tick.is_none()
            && self.action_press_ticks.is_empty()
            && self.consumed_until_release.is_empty()
            && self.last_axis_samples.is_empty()
            && self.machine_states.is_empty()
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        match self.last_tick {
            Some(tick) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(tick);
            }
            None => hasher.write_bytes(&[0]),
        }
        hasher.write_u64(self.action_press_ticks.len() as u64);
        for (&action, &tick) in &self.action_press_ticks {
            hasher.write_u32(action.0);
            hasher.write_u64(tick);
        }
        hasher.write_u64(self.consumed_until_release.len() as u64);
        for &action in &self.consumed_until_release {
            hasher.write_u32(action.0);
        }
        hasher.write_u64(self.last_axis_samples.len() as u64);
        for (&action, &vec) in &self.last_axis_samples {
            hasher.write_u32(action.0);
            hasher.write_vec2(Vec2::new(canonical_f32(vec.x), canonical_f32(vec.y)));
        }
        hasher.write_u64(self.machine_states.len() as u64);
        for (&gesture_id, state) in &self.machine_states {
            hasher.write_u32(gesture_id.0);
            state.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone)]
struct GestureRecognizerPieSnapshot {
    rules: BTreeMap<GestureId, GestureRule>,
    default_window_scale_permille: u32,
    slot_window_scales: BTreeMap<PlayerSlot, u32>,
}

/// Deterministic, headless input gesture recognizer with per-slot isolation and consumption arbitration.
#[derive(Debug, Clone)]
pub struct GestureRecognizer {
    rules: BTreeMap<GestureId, GestureRule>,
    default_window_scale_permille: u32,
    slot_window_scales: BTreeMap<PlayerSlot, u32>,
    slots: BTreeMap<PlayerSlot, SlotRuntimeState>,
    last_batch_events: Vec<GestureEvent>,
    pie_snapshot: Option<GestureRecognizerPieSnapshot>,
}

impl Default for GestureRecognizer {
    fn default() -> Self {
        Self::new()
    }
}

impl GestureRecognizer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            rules: BTreeMap::new(),
            default_window_scale_permille: DEFAULT_WINDOW_SCALE_PERMILLE,
            slot_window_scales: BTreeMap::new(),
            slots: BTreeMap::new(),
            last_batch_events: Vec::new(),
            pie_snapshot: None,
        }
    }

    /// Registers or replaces a validated [`GestureRule`].
    pub fn register_rule(&mut self, mut rule: GestureRule) -> Result<(), GestureError> {
        rule.spec.validate(rule.id)?;
        rule.spec = rule.spec.canonicalized();
        let id = rule.id;
        self.rules.insert(id, rule);
        // Reset any stale machine state for this rule across slots.
        for slot_state in self.slots.values_mut() {
            slot_state.machine_states.remove(&id);
        }
        Ok(())
    }

    /// Removes a rule by [`GestureId`], clearing any in-flight state for it.
    pub fn unregister_rule(&mut self, id: GestureId) -> Option<GestureRule> {
        for slot_state in self.slots.values_mut() {
            slot_state.machine_states.remove(&id);
        }
        self.rules.remove(&id)
    }

    #[must_use]
    pub fn rule(&self, id: GestureId) -> Option<&GestureRule> {
        self.rules.get(&id)
    }

    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<GestureId, GestureRule> {
        &self.rules
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Sets the global accessibility window scale in integer permille (`1000` = `1.0x`).
    pub fn set_window_scale_permille(&mut self, permille: u32) -> Result<(), GestureError> {
        validate_window_scale(permille)?;
        self.default_window_scale_permille = permille;
        Ok(())
    }

    #[must_use]
    pub const fn window_scale_permille(&self) -> u32 {
        self.default_window_scale_permille
    }

    /// Sets a per-slot accessibility window scale override in integer permille.
    pub fn set_slot_window_scale_permille(
        &mut self,
        slot: PlayerSlot,
        permille: u32,
    ) -> Result<(), GestureError> {
        validate_window_scale(permille)?;
        if permille == self.default_window_scale_permille {
            self.slot_window_scales.remove(&slot);
        } else {
            self.slot_window_scales.insert(slot, permille);
        }
        Ok(())
    }

    pub fn clear_slot_window_scale_permille(&mut self, slot: PlayerSlot) {
        self.slot_window_scales.remove(&slot);
    }

    #[must_use]
    pub fn effective_window_scale_permille(&self, slot: PlayerSlot) -> u32 {
        self.slot_window_scales
            .get(&slot)
            .copied()
            .unwrap_or(self.default_window_scale_permille)
    }

    /// Returns the most recent tick/disconnect event batch.
    #[must_use]
    pub fn last_batch_events(&self) -> &[GestureEvent] {
        &self.last_batch_events
    }

    /// Drains and returns the most recent event batch.
    pub fn drain_last_batch_events(&mut self) -> Vec<GestureEvent> {
        std::mem::take(&mut self.last_batch_events)
    }

    /// Returns true if the given slot has any in-flight pending/ongoing gesture timers.
    #[must_use]
    pub fn has_pending_state(&self, slot: PlayerSlot) -> bool {
        self.slots.get(&slot).is_some_and(|s| {
            s.machine_states
                .values()
                .any(RuleMachineState::is_active_or_pending)
        })
    }

    /// Returns true if any slot has in-flight state or if the last event batch is non-empty.
    #[must_use]
    pub fn has_any_runtime_residual(&self) -> bool {
        !self.last_batch_events.is_empty() || self.slots.values().any(|s| !s.is_empty())
    }

    /// Convenience single-player step on `PlayerSlot(1)`.
    pub fn step(
        &mut self,
        tick: u64,
        snapshot: &ActionSnapshot,
    ) -> Result<&[GestureEvent], GestureError> {
        let slot = PlayerSlot::all()[0];
        self.step_slot(slot, tick, snapshot)
    }

    /// Steps a single [`PlayerSlot`] for logical `tick` using its [`ActionSnapshot`].
    ///
    /// Rejects non-monotonic ticks (`tick <= last_tick`) with [`GestureError::NonMonotonicTick`]
    /// without mutating state.
    pub fn step_slot(
        &mut self,
        slot: PlayerSlot,
        tick: u64,
        snapshot: &ActionSnapshot,
    ) -> Result<&[GestureEvent], GestureError> {
        if let Some(prev) = self.slots.get(&slot).and_then(|s| s.last_tick)
            && tick <= prev
        {
            return Err(GestureError::NonMonotonicTick {
                slot,
                previous_tick: prev,
                current_tick: tick,
            });
        }

        let scale_permille = self.effective_window_scale_permille(slot);
        let ordered_rule_ids = self.arbitration_ordered_rule_ids();
        let mut events = Vec::new();

        {
            let slot_state = self.slots.entry(slot).or_default();
            slot_state.last_tick = Some(tick);

            // 1. Update digital press timestamps for all referenced actions.
            let mut referenced_digital = BTreeSet::new();
            for rule in self.rules.values() {
                match &rule.spec {
                    GestureSpec::Tap { action, .. }
                    | GestureSpec::Hold { action, .. }
                    | GestureSpec::DoubleTap { action, .. } => {
                        referenced_digital.insert(*action);
                    }
                    GestureSpec::Chord { actions, .. } => {
                        for &a in actions {
                            referenced_digital.insert(a);
                        }
                    }
                    GestureSpec::DirectionalFlick { .. } => {}
                }
            }

            for &action in &referenced_digital {
                let d = snapshot.digital(action);
                if d.just_pressed {
                    slot_state.action_press_ticks.insert(action, tick);
                } else if !d.pressed && !d.just_released {
                    slot_state.action_press_ticks.remove(&action);
                }
            }

            // 2. Evaluate rules in strict deterministic arbitration order:
            //    Chord > Hold > DirectionalFlick > DoubleTap > Tap.
            for rule_id in &ordered_rule_ids {
                let Some(rule) = self.rules.get(rule_id) else {
                    continue;
                };
                match &rule.spec {
                    GestureSpec::Chord {
                        actions,
                        window_ticks,
                    } => {
                        let eff_window = scale_window_ticks(*window_ticks, scale_permille);
                        step_chord_rule(
                            slot,
                            tick,
                            rule,
                            actions,
                            eff_window,
                            snapshot,
                            slot_state,
                            &self.rules,
                            &mut events,
                        );
                    }
                    GestureSpec::Hold {
                        action,
                        hold_ticks,
                        emit_ongoing,
                    } => {
                        let eff_hold = scale_window_ticks(*hold_ticks, scale_permille);
                        step_hold_rule(
                            slot,
                            tick,
                            rule,
                            *action,
                            eff_hold,
                            *emit_ongoing,
                            snapshot,
                            slot_state,
                            &self.rules,
                            &mut events,
                        );
                    }
                    GestureSpec::DirectionalFlick {
                        axis_action,
                        window_ticks,
                        deadzone,
                        min_magnitude,
                        min_speed_per_tick,
                        cooldown_ticks,
                        direction,
                    } => {
                        let eff_window = scale_window_ticks(*window_ticks, scale_permille);
                        let eff_cooldown = scale_window_ticks(*cooldown_ticks, scale_permille);
                        step_flick_rule(
                            slot,
                            tick,
                            rule.id,
                            *axis_action,
                            eff_window,
                            *deadzone,
                            *min_magnitude,
                            *min_speed_per_tick,
                            eff_cooldown,
                            *direction,
                            snapshot,
                            slot_state,
                            &mut events,
                        );
                    }
                    GestureSpec::DoubleTap {
                        action,
                        max_tap_ticks,
                        max_gap_ticks,
                    } => {
                        let eff_tap = scale_window_ticks(*max_tap_ticks, scale_permille);
                        let eff_gap = scale_window_ticks(*max_gap_ticks, scale_permille);
                        step_double_tap_rule(
                            slot,
                            tick,
                            rule,
                            *action,
                            eff_tap,
                            eff_gap,
                            snapshot,
                            slot_state,
                            &self.rules,
                            &mut events,
                        );
                    }
                    GestureSpec::Tap {
                        action,
                        max_duration_ticks,
                    } => {
                        let eff_max = scale_window_ticks(*max_duration_ticks, scale_permille);
                        step_tap_rule(
                            slot,
                            tick,
                            rule,
                            *action,
                            eff_max,
                            snapshot,
                            slot_state,
                            &self.rules,
                            &mut events,
                        );
                    }
                }
            }

            // 3. Post-tick cleanup: release consumption locks for actions no longer held.
            for &action in &referenced_digital {
                let d = snapshot.digital(action);
                if !d.pressed {
                    slot_state.action_press_ticks.remove(&action);
                    slot_state.consumed_until_release.remove(&action);
                }
            }

            // Prune Idle machine states so state representation stays canonical.
            slot_state
                .machine_states
                .retain(|_, state| !matches!(state, RuleMachineState::Idle));
        }

        self.last_batch_events = events;
        Ok(&self.last_batch_events)
    }

    /// Steps multiple player slots in canonical [`PlayerSlot`] order for the same logical `tick`.
    pub fn step_slots(
        &mut self,
        tick: u64,
        snapshots: &BTreeMap<PlayerSlot, ActionSnapshot>,
    ) -> Result<&[GestureEvent], GestureError> {
        // Validate monotonicity across all slots before mutating any slot.
        for &slot in snapshots.keys() {
            if let Some(prev) = self.slots.get(&slot).and_then(|s| s.last_tick)
                && tick <= prev
            {
                return Err(GestureError::NonMonotonicTick {
                    slot,
                    previous_tick: prev,
                    current_tick: tick,
                });
            }
        }

        let mut combined = Vec::new();
        for (&slot, snapshot) in snapshots {
            let batch = self.step_slot(slot, tick, snapshot)?;
            combined.extend_from_slice(batch);
        }
        self.last_batch_events = combined;
        Ok(&self.last_batch_events)
    }

    /// Handles a player slot disconnection: cancels all in-flight gestures for `slot`,
    /// emits [`GesturePhase::Canceled`] events with [`GestureCancelReason::SlotDisconnected`],
    /// and clears all runtime state for `slot` without affecting other slots.
    pub fn on_slot_disconnected(&mut self, slot: PlayerSlot, tick: u64) -> Vec<GestureEvent> {
        let mut canceled = Vec::new();
        if let Some(slot_state) = self.slots.remove(&slot) {
            for (gesture_id, machine_state) in slot_state.machine_states {
                if !machine_state.is_active_or_pending() {
                    continue;
                }
                let Some(rule) = self.rules.get(&gesture_id) else {
                    continue;
                };
                let kind = rule.spec.kind();
                let event = if kind == GestureKind::DirectionalFlick {
                    GestureEvent::flick(
                        tick,
                        slot,
                        gesture_id,
                        GesturePhase::Canceled,
                        0,
                        0,
                        Vec2::ZERO,
                        None,
                        0.0,
                        Some(GestureCancelReason::SlotDisconnected),
                    )
                } else {
                    GestureEvent::digital(
                        tick,
                        slot,
                        gesture_id,
                        kind,
                        GesturePhase::Canceled,
                        0,
                        0,
                        Some(GestureCancelReason::SlotDisconnected),
                    )
                };
                canceled.push(event);
            }
        }
        self.last_batch_events.clone_from(&canceled);
        canceled
    }

    /// Clears all in-flight runtime state across all slots while preserving registered rules
    /// and accessibility window scale configuration.
    pub fn reset_runtime_state(&mut self) {
        self.slots.clear();
        self.last_batch_events.clear();
    }

    /// Domain-separated BLAKE3 digest of the full recognizer configuration and runtime state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    /// Domain-separated BLAKE3 digest of the most recent tick's emitted event batch.
    #[must_use]
    pub fn batch_hash(&self) -> [u8; 32] {
        hash_event_batch(&self.last_batch_events)
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(DOMAIN_GESTURE_RECOGNIZER_STATE);
        hasher.write_u32(self.default_window_scale_permille);

        hasher.write_u64(self.slot_window_scales.len() as u64);
        for (&slot, &permille) in &self.slot_window_scales {
            hasher.write_bytes(&[slot.index()]);
            hasher.write_u32(permille);
        }

        hasher.write_u64(self.rules.len() as u64);
        for rule in self.rules.values() {
            rule.write_blake3(hasher);
        }

        hasher.write_u64(self.slots.len() as u64);
        for (&slot, state) in &self.slots {
            hasher.write_bytes(&[slot.index()]);
            state.write_blake3(hasher);
        }

        hasher.write_u64(self.last_batch_events.len() as u64);
        for ev in &self.last_batch_events {
            ev.write_blake3(hasher);
        }
    }

    fn arbitration_ordered_rule_ids(&self) -> Vec<GestureId> {
        let mut items: Vec<(ArbitrationKey, GestureId)> = self
            .rules
            .values()
            .map(|r| (r.arbitration_key(), r.id))
            .collect();
        items.sort_by_key(|(key, _)| *key);
        items.into_iter().map(|(_, id)| id).collect()
    }
}

impl PieParticipant for GestureRecognizer {
    fn participant_name(&self) -> &'static str {
        "gesture_recognizer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(GestureRecognizerPieSnapshot {
            rules: self.rules.clone(),
            default_window_scale_permille: self.default_window_scale_permille,
            slot_window_scales: self.slot_window_scales.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.slots.clear();
        self.last_batch_events.clear();
        if let Some(ref snapshot) = self.pie_snapshot {
            self.rules = snapshot.rules.clone();
            self.default_window_scale_permille = snapshot.default_window_scale_permille;
            self.slot_window_scales = snapshot.slot_window_scales.clone();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.rules = snapshot.rules;
            self.default_window_scale_permille = snapshot.default_window_scale_permille;
            self.slot_window_scales = snapshot.slot_window_scales;
        }
        // Guarantee zero residual hold progress, double-tap timers, or pending event queues on PIE exit.
        self.slots.clear();
        self.last_batch_events.clear();
    }

    fn state_hash(&self) -> [u8; 32] {
        GestureRecognizer::state_hash(self)
    }
}

fn validate_window_scale(permille: u32) -> Result<(), GestureError> {
    if (MIN_WINDOW_SCALE_PERMILLE..=MAX_WINDOW_SCALE_PERMILLE).contains(&permille) {
        Ok(())
    } else {
        Err(GestureError::InvalidWindowScalePermille {
            permille,
            min: MIN_WINDOW_SCALE_PERMILLE,
            max: MAX_WINDOW_SCALE_PERMILLE,
        })
    }
}

fn sanitize_axis_vec2(raw: Vec2) -> Option<Vec2> {
    if raw.x.is_finite() && raw.y.is_finite() {
        Some(Vec2::new(canonical_f32(raw.x), canonical_f32(raw.y)))
    } else {
        None
    }
}

fn compute_progress_permille(elapsed: u64, target: u32) -> u16 {
    if target == 0 {
        return 1000;
    }
    let ratio = elapsed.saturating_mul(1000) / u64::from(target);
    u16::try_from(ratio.min(1000)).unwrap_or(1000)
}

fn cancel_lower_priority_rules_for_actions(
    slot: PlayerSlot,
    tick: u64,
    winner: &GestureRule,
    consumed_actions: &[ActionId],
    rules: &BTreeMap<GestureId, GestureRule>,
    slot_state: &mut SlotRuntimeState,
    events: &mut Vec<GestureEvent>,
) {
    let winner_key = winner.arbitration_key();
    let mut to_cancel: Vec<(GestureId, GestureKind)> = Vec::new();

    for (&other_id, other_rule) in rules {
        if other_id == winner.id {
            continue;
        }
        // Only cancel strictly lower-priority rules (higher sort key).
        if other_rule.arbitration_key() <= winner_key {
            continue;
        }
        let overlaps = consumed_actions
            .iter()
            .any(|&a| other_rule.spec.references_digital_action(a));
        if !overlaps {
            continue;
        }
        if slot_state
            .machine_states
            .get(&other_id)
            .is_some_and(RuleMachineState::is_active_or_pending)
        {
            to_cancel.push((other_id, other_rule.spec.kind()));
        }
    }

    for (other_id, other_kind) in to_cancel {
        slot_state
            .machine_states
            .insert(other_id, RuleMachineState::Idle);
        events.push(GestureEvent::digital(
            tick,
            slot,
            other_id,
            other_kind,
            GesturePhase::Canceled,
            0,
            0,
            Some(GestureCancelReason::ConsumedByHigherPriority),
        ));
    }
}

fn has_higher_priority_pending_exclusive(
    rule: &GestureRule,
    action: ActionId,
    rules: &BTreeMap<GestureId, GestureRule>,
    slot_state: &SlotRuntimeState,
) -> bool {
    let my_key = rule.arbitration_key();
    for (&other_id, other_rule) in rules {
        if other_id == rule.id || !other_rule.exclusive {
            continue;
        }
        // Strictly higher priority has a smaller arbitration_key.
        if other_rule.arbitration_key() >= my_key {
            continue;
        }
        if !other_rule.spec.references_digital_action(action) {
            continue;
        }
        if slot_state
            .machine_states
            .get(&other_id)
            .is_some_and(RuleMachineState::blocks_lower_priority_tap)
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn step_chord_rule(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    actions: &BTreeSet<ActionId>,
    window_ticks: u32,
    snapshot: &ActionSnapshot,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    let current = slot_state
        .machine_states
        .get(&rule.id)
        .cloned()
        .unwrap_or(RuleMachineState::Idle);

    let any_consumed = actions
        .iter()
        .any(|a| slot_state.consumed_until_release.contains(a));
    let all_pressed = actions.iter().all(|&a| snapshot.digital(a).pressed);
    let all_pressed_or_subtick = actions.iter().all(|&a| {
        let d = snapshot.digital(a);
        d.pressed || d.just_pressed
    });
    let any_just_pressed = actions.iter().any(|&a| snapshot.digital(a).just_pressed);
    let any_pressed_count = actions
        .iter()
        .filter(|&&a| snapshot.digital(a).pressed)
        .count();

    match current {
        RuleMachineState::ChordActive { trigger_tick } => {
            if all_pressed {
                let elapsed = u32::try_from(tick.saturating_sub(trigger_tick)).unwrap_or(u32::MAX);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Ongoing,
                    elapsed,
                    1000,
                    None,
                ));
            } else {
                let elapsed = u32::try_from(tick.saturating_sub(trigger_tick)).unwrap_or(u32::MAX);
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Completed,
                    elapsed,
                    1000,
                    None,
                ));
            }
        }
        RuleMachineState::ChordPending { first_press_tick } => {
            if any_consumed {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }

            if all_pressed_or_subtick {
                if let Some((min_t, max_t)) = chord_press_span(actions, slot_state)
                    && max_t.saturating_sub(min_t) <= u64::from(window_ticks)
                {
                    trigger_chord(
                        slot,
                        tick,
                        rule,
                        actions,
                        all_pressed,
                        slot_state,
                        all_rules,
                        events,
                    );
                    return;
                }
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
                return;
            }

            if any_pressed_count == 0 {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ReleasedEarly),
                ));
                return;
            }

            if tick.saturating_sub(first_press_tick) > u64::from(window_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
            }
        }
        RuleMachineState::Idle => {
            if any_consumed || !any_just_pressed {
                return;
            }
            if all_pressed_or_subtick
                && let Some((min_t, max_t)) = chord_press_span(actions, slot_state)
                && max_t.saturating_sub(min_t) <= u64::from(window_ticks)
            {
                trigger_chord(
                    slot,
                    tick,
                    rule,
                    actions,
                    all_pressed,
                    slot_state,
                    all_rules,
                    events,
                );
                return;
            }
            if any_pressed_count > 0 {
                slot_state.machine_states.insert(
                    rule.id,
                    RuleMachineState::ChordPending {
                        first_press_tick: tick,
                    },
                );
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Chord,
                    GesturePhase::Pending,
                    0,
                    0,
                    None,
                ));
            }
        }
        _ => {
            slot_state
                .machine_states
                .insert(rule.id, RuleMachineState::Idle);
        }
    }
}

fn chord_press_span(
    actions: &BTreeSet<ActionId>,
    slot_state: &SlotRuntimeState,
) -> Option<(u64, u64)> {
    let mut min_t = u64::MAX;
    let mut max_t = 0u64;
    for action in actions {
        let &t = slot_state.action_press_ticks.get(action)?;
        if t < min_t {
            min_t = t;
        }
        if t > max_t {
            max_t = t;
        }
    }
    Some((min_t, max_t))
}

#[allow(clippy::too_many_arguments)]
fn trigger_chord(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    actions: &BTreeSet<ActionId>,
    all_still_pressed: bool,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    events.push(GestureEvent::digital(
        tick,
        slot,
        rule.id,
        GestureKind::Chord,
        GesturePhase::Triggered,
        0,
        1000,
        None,
    ));

    if all_still_pressed {
        slot_state.machine_states.insert(
            rule.id,
            RuleMachineState::ChordActive { trigger_tick: tick },
        );
    } else {
        slot_state
            .machine_states
            .insert(rule.id, RuleMachineState::Idle);
        events.push(GestureEvent::digital(
            tick,
            slot,
            rule.id,
            GestureKind::Chord,
            GesturePhase::Completed,
            0,
            1000,
            None,
        ));
    }

    if rule.exclusive {
        let action_vec: Vec<ActionId> = actions.iter().copied().collect();
        for &a in &action_vec {
            slot_state.consumed_until_release.insert(a);
        }
        cancel_lower_priority_rules_for_actions(
            slot,
            tick,
            rule,
            &action_vec,
            all_rules,
            slot_state,
            events,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn step_hold_rule(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    action: ActionId,
    hold_ticks: u32,
    emit_ongoing: bool,
    snapshot: &ActionSnapshot,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    let d = snapshot.digital(action);
    let current = slot_state
        .machine_states
        .get(&rule.id)
        .cloned()
        .unwrap_or(RuleMachineState::Idle);

    match current {
        RuleMachineState::HoldActive { press_tick } => {
            let elapsed = u32::try_from(tick.saturating_sub(press_tick)).unwrap_or(u32::MAX);
            if d.pressed {
                if emit_ongoing {
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::Hold,
                        GesturePhase::Ongoing,
                        elapsed,
                        1000,
                        None,
                    ));
                }
            } else {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Hold,
                    GesturePhase::Completed,
                    elapsed,
                    1000,
                    None,
                ));
            }
        }
        RuleMachineState::HoldCharging { press_tick } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Hold,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            if !d.pressed {
                let elapsed = u32::try_from(tick.saturating_sub(press_tick)).unwrap_or(u32::MAX);
                let progress = compute_progress_permille(u64::from(elapsed), hold_ticks);
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Hold,
                    GesturePhase::Canceled,
                    elapsed,
                    progress,
                    Some(GestureCancelReason::ReleasedEarly),
                ));
                return;
            }
            let elapsed_u64 = tick.saturating_sub(press_tick);
            let elapsed = u32::try_from(elapsed_u64).unwrap_or(u32::MAX);
            if elapsed_u64 >= u64::from(hold_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::HoldActive { press_tick });
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Hold,
                    GesturePhase::Triggered,
                    elapsed,
                    1000,
                    None,
                ));
                if rule.exclusive {
                    slot_state.consumed_until_release.insert(action);
                    cancel_lower_priority_rules_for_actions(
                        slot,
                        tick,
                        rule,
                        &[action],
                        all_rules,
                        slot_state,
                        events,
                    );
                }
            }
        }
        RuleMachineState::Idle => {
            if slot_state.consumed_until_release.contains(&action) {
                return;
            }
            if d.just_pressed && d.pressed {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::HoldCharging { press_tick: tick });
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Hold,
                    GesturePhase::Pending,
                    0,
                    0,
                    None,
                ));
            }
        }
        _ => {
            slot_state
                .machine_states
                .insert(rule.id, RuleMachineState::Idle);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_double_tap_rule(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    action: ActionId,
    max_tap_ticks: u32,
    max_gap_ticks: u32,
    snapshot: &ActionSnapshot,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    let d = snapshot.digital(action);
    let current = slot_state
        .machine_states
        .get(&rule.id)
        .cloned()
        .unwrap_or(RuleMachineState::Idle);

    match current {
        RuleMachineState::DoubleTapFirstPress { press_tick } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            let elapsed = tick.saturating_sub(press_tick);
            if !d.pressed {
                if elapsed <= u64::from(max_tap_ticks) {
                    slot_state.machine_states.insert(
                        rule.id,
                        RuleMachineState::DoubleTapWaitingSecond {
                            first_release_tick: tick,
                        },
                    );
                } else {
                    slot_state
                        .machine_states
                        .insert(rule.id, RuleMachineState::Idle);
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::DoubleTap,
                        GesturePhase::Canceled,
                        u32::try_from(elapsed).unwrap_or(u32::MAX),
                        0,
                        Some(GestureCancelReason::WindowExpired),
                    ));
                }
            } else if elapsed > u64::from(max_tap_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    u32::try_from(elapsed).unwrap_or(u32::MAX),
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
            }
        }
        RuleMachineState::DoubleTapWaitingSecond { first_release_tick } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            let gap = tick.saturating_sub(first_release_tick);
            if d.just_pressed {
                if gap <= u64::from(max_gap_ticks) {
                    if d.just_released && !d.pressed {
                        // Sub-tick second tap completes immediately.
                        trigger_double_tap(
                            slot, tick, rule, action, 0, slot_state, all_rules, events,
                        );
                    } else {
                        slot_state.machine_states.insert(
                            rule.id,
                            RuleMachineState::DoubleTapSecondPress { press_tick: tick },
                        );
                    }
                } else {
                    // Previous double-tap window expired; start a fresh first press.
                    slot_state
                        .machine_states
                        .insert(rule.id, RuleMachineState::Idle);
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::DoubleTap,
                        GesturePhase::Canceled,
                        u32::try_from(gap).unwrap_or(u32::MAX),
                        0,
                        Some(GestureCancelReason::WindowExpired),
                    ));
                    start_double_tap_first_press(slot, tick, rule, d, slot_state, events);
                }
            } else if gap > u64::from(max_gap_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    u32::try_from(gap).unwrap_or(u32::MAX),
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
            }
        }
        RuleMachineState::DoubleTapSecondPress { press_tick } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            let elapsed = tick.saturating_sub(press_tick);
            if !d.pressed {
                if elapsed <= u64::from(max_tap_ticks) {
                    trigger_double_tap(
                        slot,
                        tick,
                        rule,
                        action,
                        u32::try_from(elapsed).unwrap_or(u32::MAX),
                        slot_state,
                        all_rules,
                        events,
                    );
                } else {
                    slot_state
                        .machine_states
                        .insert(rule.id, RuleMachineState::Idle);
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::DoubleTap,
                        GesturePhase::Canceled,
                        u32::try_from(elapsed).unwrap_or(u32::MAX),
                        0,
                        Some(GestureCancelReason::WindowExpired),
                    ));
                }
            } else if elapsed > u64::from(max_tap_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::DoubleTap,
                    GesturePhase::Canceled,
                    u32::try_from(elapsed).unwrap_or(u32::MAX),
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
            }
        }
        RuleMachineState::Idle => {
            if slot_state.consumed_until_release.contains(&action) {
                return;
            }
            if d.just_pressed {
                start_double_tap_first_press(slot, tick, rule, d, slot_state, events);
            }
        }
        _ => {
            slot_state
                .machine_states
                .insert(rule.id, RuleMachineState::Idle);
        }
    }
}

fn start_double_tap_first_press(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    d: crate::types::DigitalState,
    slot_state: &mut SlotRuntimeState,
    events: &mut Vec<GestureEvent>,
) {
    if d.just_released && !d.pressed {
        slot_state.machine_states.insert(
            rule.id,
            RuleMachineState::DoubleTapWaitingSecond {
                first_release_tick: tick,
            },
        );
    } else if d.pressed {
        slot_state.machine_states.insert(
            rule.id,
            RuleMachineState::DoubleTapFirstPress { press_tick: tick },
        );
    } else {
        return;
    }
    events.push(GestureEvent::digital(
        tick,
        slot,
        rule.id,
        GestureKind::DoubleTap,
        GesturePhase::Pending,
        0,
        500,
        None,
    ));
}

#[allow(clippy::too_many_arguments)]
fn trigger_double_tap(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    action: ActionId,
    elapsed_ticks: u32,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    slot_state
        .machine_states
        .insert(rule.id, RuleMachineState::Idle);
    events.push(GestureEvent::digital(
        tick,
        slot,
        rule.id,
        GestureKind::DoubleTap,
        GesturePhase::Triggered,
        elapsed_ticks,
        1000,
        None,
    ));
    if rule.exclusive {
        slot_state.consumed_until_release.insert(action);
        cancel_lower_priority_rules_for_actions(
            slot,
            tick,
            rule,
            &[action],
            all_rules,
            slot_state,
            events,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn step_tap_rule(
    slot: PlayerSlot,
    tick: u64,
    rule: &GestureRule,
    action: ActionId,
    max_duration_ticks: u32,
    snapshot: &ActionSnapshot,
    slot_state: &mut SlotRuntimeState,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    events: &mut Vec<GestureEvent>,
) {
    let d = snapshot.digital(action);
    let current = slot_state
        .machine_states
        .get(&rule.id)
        .cloned()
        .unwrap_or(RuleMachineState::Idle);

    match current {
        RuleMachineState::TapDeferred {
            press_tick,
            release_tick,
        } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Tap,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            if !has_higher_priority_pending_exclusive(rule, action, all_rules, slot_state) {
                let elapsed =
                    u32::try_from(release_tick.saturating_sub(press_tick)).unwrap_or(u32::MAX);
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Tap,
                    GesturePhase::Triggered,
                    elapsed,
                    1000,
                    None,
                ));
                if rule.exclusive {
                    cancel_lower_priority_rules_for_actions(
                        slot,
                        tick,
                        rule,
                        &[action],
                        all_rules,
                        slot_state,
                        events,
                    );
                }
            }
        }
        RuleMachineState::TapPressing { press_tick } => {
            if slot_state.consumed_until_release.contains(&action) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Tap,
                    GesturePhase::Canceled,
                    0,
                    0,
                    Some(GestureCancelReason::ConsumedByHigherPriority),
                ));
                return;
            }
            let elapsed = tick.saturating_sub(press_tick);
            if !d.pressed {
                if elapsed <= u64::from(max_duration_ticks) {
                    resolve_completed_tap(
                        slot, tick, press_tick, rule, action, all_rules, slot_state, events,
                    );
                } else {
                    slot_state
                        .machine_states
                        .insert(rule.id, RuleMachineState::Idle);
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::Tap,
                        GesturePhase::Canceled,
                        u32::try_from(elapsed).unwrap_or(u32::MAX),
                        0,
                        Some(GestureCancelReason::WindowExpired),
                    ));
                }
            } else if elapsed > u64::from(max_duration_ticks) {
                slot_state
                    .machine_states
                    .insert(rule.id, RuleMachineState::Idle);
                events.push(GestureEvent::digital(
                    tick,
                    slot,
                    rule.id,
                    GestureKind::Tap,
                    GesturePhase::Canceled,
                    u32::try_from(elapsed).unwrap_or(u32::MAX),
                    0,
                    Some(GestureCancelReason::WindowExpired),
                ));
            }
        }
        RuleMachineState::Idle => {
            if slot_state.consumed_until_release.contains(&action) {
                return;
            }
            if d.just_pressed {
                if d.just_released && !d.pressed {
                    resolve_completed_tap(
                        slot, tick, tick, rule, action, all_rules, slot_state, events,
                    );
                } else if d.pressed {
                    slot_state
                        .machine_states
                        .insert(rule.id, RuleMachineState::TapPressing { press_tick: tick });
                    events.push(GestureEvent::digital(
                        tick,
                        slot,
                        rule.id,
                        GestureKind::Tap,
                        GesturePhase::Pending,
                        0,
                        0,
                        None,
                    ));
                }
            }
        }
        _ => {
            slot_state
                .machine_states
                .insert(rule.id, RuleMachineState::Idle);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_completed_tap(
    slot: PlayerSlot,
    tick: u64,
    press_tick: u64,
    rule: &GestureRule,
    action: ActionId,
    all_rules: &BTreeMap<GestureId, GestureRule>,
    slot_state: &mut SlotRuntimeState,
    events: &mut Vec<GestureEvent>,
) {
    if has_higher_priority_pending_exclusive(rule, action, all_rules, slot_state) {
        slot_state.machine_states.insert(
            rule.id,
            RuleMachineState::TapDeferred {
                press_tick,
                release_tick: tick,
            },
        );
    } else {
        let elapsed = u32::try_from(tick.saturating_sub(press_tick)).unwrap_or(u32::MAX);
        slot_state
            .machine_states
            .insert(rule.id, RuleMachineState::Idle);
        events.push(GestureEvent::digital(
            tick,
            slot,
            rule.id,
            GestureKind::Tap,
            GesturePhase::Triggered,
            elapsed,
            1000,
            None,
        ));
        if rule.exclusive {
            cancel_lower_priority_rules_for_actions(
                slot,
                tick,
                rule,
                &[action],
                all_rules,
                slot_state,
                events,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn step_flick_rule(
    slot: PlayerSlot,
    tick: u64,
    gesture_id: GestureId,
    axis_action: ActionId,
    window_ticks: u32,
    deadzone: f32,
    min_magnitude: f32,
    min_speed_per_tick: f32,
    cooldown_ticks: u32,
    direction_filter: FlickDirectionFilter,
    snapshot: &ActionSnapshot,
    slot_state: &mut SlotRuntimeState,
    events: &mut Vec<GestureEvent>,
) {
    // Explicit NaN/Inf boundary defense: read raw ActionValue directly so non-finite inputs
    // are detected and safely neutralized without panicking or false-triggering.
    let raw_vec = match snapshot.get(axis_action) {
        Some(crate::types::ActionValue::Axis2D(v)) => *v,
        _ => Vec2::ZERO,
    };
    let Some(cur_pos) = sanitize_axis_vec2(raw_vec) else {
        // Non-finite axis sample: cancel active tracking safely and reset sample to ZERO.
        slot_state.last_axis_samples.insert(axis_action, Vec2::ZERO);
        if matches!(
            slot_state.machine_states.get(&gesture_id),
            Some(RuleMachineState::FlickTracking { .. })
        ) {
            slot_state
                .machine_states
                .insert(gesture_id, RuleMachineState::Idle);
            events.push(GestureEvent::flick(
                tick,
                slot,
                gesture_id,
                GesturePhase::Canceled,
                0,
                0,
                Vec2::ZERO,
                None,
                0.0,
                Some(GestureCancelReason::Reset),
            ));
        }
        return;
    };

    let prev_sample = slot_state
        .last_axis_samples
        .insert(axis_action, cur_pos)
        .unwrap_or(Vec2::ZERO);

    let mag = (cur_pos.x * cur_pos.x + cur_pos.y * cur_pos.y).sqrt();
    let mag = if mag.is_finite() { mag } else { 0.0 };
    let current = slot_state
        .machine_states
        .get(&gesture_id)
        .cloned()
        .unwrap_or(RuleMachineState::Idle);

    match current {
        RuleMachineState::FlickWaitNeutral {
            cooldown_until_tick,
        } => {
            if mag <= deadzone && tick >= cooldown_until_tick {
                slot_state
                    .machine_states
                    .insert(gesture_id, RuleMachineState::Idle);
            }
        }
        RuleMachineState::FlickTracking {
            start_tick,
            prev_pos,
            mut peak_speed,
        } => {
            let delta = Vec2::new(cur_pos.x - prev_pos.x, cur_pos.y - prev_pos.y);
            let step_speed = (delta.x * delta.x + delta.y * delta.y).sqrt();
            if step_speed.is_finite() && step_speed > peak_speed {
                peak_speed = step_speed;
            }
            let elapsed = tick.saturating_sub(start_tick);

            if mag <= deadzone {
                slot_state
                    .machine_states
                    .insert(gesture_id, RuleMachineState::Idle);
                events.push(GestureEvent::flick(
                    tick,
                    slot,
                    gesture_id,
                    GesturePhase::Canceled,
                    u32::try_from(elapsed).unwrap_or(u32::MAX),
                    0,
                    Vec2::ZERO,
                    None,
                    peak_speed,
                    Some(GestureCancelReason::ReleasedEarly),
                ));
                return;
            }

            if elapsed > u64::from(window_ticks) {
                slot_state.machine_states.insert(
                    gesture_id,
                    RuleMachineState::FlickWaitNeutral {
                        cooldown_until_tick: tick,
                    },
                );
                events.push(GestureEvent::flick(
                    tick,
                    slot,
                    gesture_id,
                    GesturePhase::Canceled,
                    u32::try_from(elapsed).unwrap_or(u32::MAX),
                    0,
                    Vec2::ZERO,
                    None,
                    peak_speed,
                    Some(GestureCancelReason::WindowExpired),
                ));
                return;
            }

            if mag >= min_magnitude && peak_speed >= min_speed_per_tick {
                try_complete_flick(
                    slot,
                    tick,
                    gesture_id,
                    cur_pos,
                    mag,
                    elapsed,
                    peak_speed,
                    cooldown_ticks,
                    direction_filter,
                    slot_state,
                    events,
                );
            } else {
                slot_state.machine_states.insert(
                    gesture_id,
                    RuleMachineState::FlickTracking {
                        start_tick,
                        prev_pos: cur_pos,
                        peak_speed: canonical_f32(peak_speed),
                    },
                );
            }
        }
        RuleMachineState::Idle => {
            if mag <= deadzone {
                return;
            }
            let delta = Vec2::new(cur_pos.x - prev_sample.x, cur_pos.y - prev_sample.y);
            let step_speed = (delta.x * delta.x + delta.y * delta.y).sqrt();
            let step_speed = if step_speed.is_finite() {
                canonical_f32(step_speed)
            } else {
                0.0
            };

            if mag >= min_magnitude && step_speed >= min_speed_per_tick {
                try_complete_flick(
                    slot,
                    tick,
                    gesture_id,
                    cur_pos,
                    mag,
                    0,
                    step_speed,
                    cooldown_ticks,
                    direction_filter,
                    slot_state,
                    events,
                );
            } else {
                slot_state.machine_states.insert(
                    gesture_id,
                    RuleMachineState::FlickTracking {
                        start_tick: tick,
                        prev_pos: cur_pos,
                        peak_speed: step_speed,
                    },
                );
                events.push(GestureEvent::flick(
                    tick,
                    slot,
                    gesture_id,
                    GesturePhase::Pending,
                    0,
                    0,
                    Vec2::ZERO,
                    None,
                    step_speed,
                    None,
                ));
            }
        }
        _ => {
            slot_state
                .machine_states
                .insert(gesture_id, RuleMachineState::Idle);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_complete_flick(
    slot: PlayerSlot,
    tick: u64,
    gesture_id: GestureId,
    cur_pos: Vec2,
    mag: f32,
    elapsed: u64,
    peak_speed: f32,
    cooldown_ticks: u32,
    direction_filter: FlickDirectionFilter,
    slot_state: &mut SlotRuntimeState,
    events: &mut Vec<GestureEvent>,
) {
    let norm = if mag > f32::EPSILON {
        Vec2::new(
            canonical_f32(cur_pos.x / mag),
            canonical_f32(cur_pos.y / mag),
        )
    } else {
        Vec2::ZERO
    };
    let quantized = FlickDirection::from_vec2(norm);
    slot_state.machine_states.insert(
        gesture_id,
        RuleMachineState::FlickWaitNeutral {
            cooldown_until_tick: tick.saturating_add(u64::from(cooldown_ticks)),
        },
    );

    if let Some(dir) = quantized
        && direction_filter.matches(dir)
    {
        events.push(GestureEvent::flick(
            tick,
            slot,
            gesture_id,
            GesturePhase::Triggered,
            u32::try_from(elapsed).unwrap_or(u32::MAX),
            1000,
            norm,
            Some(dir),
            peak_speed,
            None,
        ));
    } else {
        events.push(GestureEvent::flick(
            tick,
            slot,
            gesture_id,
            GesturePhase::Canceled,
            u32::try_from(elapsed).unwrap_or(u32::MAX),
            0,
            norm,
            quantized,
            peak_speed,
            Some(GestureCancelReason::WindowExpired),
        ));
    }
}

/// Validates that a `PlayerSlot` index lies within the crate's supported `[MIN_PLAYER_SLOTS, MAX_PLAYER_SLOTS]` range.
#[must_use]
pub const fn is_valid_player_slot(slot: PlayerSlot) -> bool {
    let idx = slot.index();
    idx >= MIN_PLAYER_SLOTS && idx <= MAX_PLAYER_SLOTS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ActionValue, DigitalState, InputSourceKind};

    fn digital_snap(tick: u64, entries: &[(ActionId, bool, bool, bool)]) -> ActionSnapshot {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        for &(action, pressed, just_pressed, just_released) in entries {
            snap.set(
                action,
                ActionValue::Digital(DigitalState {
                    pressed,
                    just_pressed,
                    just_released,
                }),
            );
        }
        snap
    }

    #[test]
    fn scale_window_ticks_uses_ceiling_integer_permille() {
        assert_eq!(scale_window_ticks(10, 1000), 10);
        assert_eq!(scale_window_ticks(10, 1500), 15);
        assert_eq!(scale_window_ticks(1, 250), 1);
        assert_eq!(scale_window_ticks(0, 1500), 0);
    }

    #[test]
    fn rejects_zero_windows_and_non_finite_flick_configs() {
        let a = ActionId::from_name("a");
        let b = ActionId::from_name("b");
        let mut rec = GestureRecognizer::new();

        assert!(matches!(
            rec.register_rule(GestureRule::new(
                GestureId(1),
                GestureSpec::tap_with_max_ticks(a, 0)
            )),
            Err(GestureError::ZeroWindow {
                field: "max_duration_ticks",
                ..
            })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(GestureId(2), GestureSpec::hold(a, 0))),
            Err(GestureError::ZeroWindow {
                field: "hold_ticks",
                ..
            })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(
                GestureId(3),
                GestureSpec::double_tap(a, 0, 10)
            )),
            Err(GestureError::ZeroWindow {
                field: "max_tap_ticks",
                ..
            })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(
                GestureId(4),
                GestureSpec::double_tap(a, 10, 0)
            )),
            Err(GestureError::ZeroWindow {
                field: "max_gap_ticks",
                ..
            })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(GestureId(5), GestureSpec::chord([a], 6))),
            Err(GestureError::InsufficientChordActions { count: 1, .. })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(
                GestureId(6),
                GestureSpec::chord([a, b], 0)
            )),
            Err(GestureError::ZeroWindow {
                field: "window_ticks",
                ..
            })
        ));
        assert!(matches!(
            rec.register_rule(GestureRule::new(
                GestureId(7),
                GestureSpec::DirectionalFlick {
                    axis_action: a,
                    window_ticks: 6,
                    deadzone: f32::NAN,
                    min_magnitude: 0.75,
                    min_speed_per_tick: 0.25,
                    cooldown_ticks: 5,
                    direction: FlickDirectionFilter::Any,
                }
            )),
            Err(GestureError::InvalidFloatParameter {
                field: "deadzone",
                ..
            })
        ));
    }

    #[test]
    fn non_monotonic_tick_is_rejected_without_mutating_state() {
        let a = ActionId::from_name("a");
        let mut rec = GestureRecognizer::new();
        rec.register_rule(GestureRule::new(GestureId(1), GestureSpec::tap(a)))
            .expect("valid tap");

        let s10 = digital_snap(10, &[(a, true, true, false)]);
        rec.step(10, &s10).expect("tick 10 ok");
        let hash_before = rec.state_hash();

        let s9 = digital_snap(9, &[(a, false, false, true)]);
        let err = rec.step(9, &s9).expect_err("reverse tick must fail");
        assert!(matches!(
            err,
            GestureError::NonMonotonicTick {
                previous_tick: 10,
                current_tick: 9,
                ..
            }
        ));
        assert_eq!(rec.state_hash(), hash_before);
    }
}

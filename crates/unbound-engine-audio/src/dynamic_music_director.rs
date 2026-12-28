//! Deterministic adaptive interactive music director supporting Vertical Remixing
//! (intensity-driven stem fading) and Horizontal Re-sequencing (beat/bar/exit-cue
//! quantized segment transitions, transition bridges, and stingers).
//!
//! # SSOT
//! [`MusicQuantizeGrid`] and the vertical-stem / horizontal-transition contracts in this
//! module are the single source of truth (SSOT) for adaptive music quantization constants
//! and fixed-point beat arithmetic in `unbound-engine-audio`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Fixed-point sub-beat resolution: 1,000,000 micro-beats equal 1 musical beat.
pub const MICRO_BEATS_PER_BEAT: u64 = 1_000_000;

/// Fixed-point BPM scaling factor: 1,000 milli-BPM equal 1 BPM (e.g., 120 BPM = 120_000).
pub const BPM_MILLI_SCALE: u64 = 1_000;

/// Maximum fixed-point weight in basis points (10,000 bps = 1.0000 gain).
pub const WEIGHT_BPS_MAX: u16 = 10_000;

/// Maximum fixed-point intensity in basis points (10,000 bps = 1.0000 intensity).
pub const INTENSITY_BPS_MAX: u16 = 10_000;

/// Default tempo in milli-BPM (120.000 BPM).
pub const DEFAULT_DIRECTOR_BPM_MILLI: u32 = 120_000;

/// Minimum valid tempo in milli-BPM (1.000 BPM).
pub const MIN_DIRECTOR_BPM_MILLI: u32 = 1_000;

/// Maximum valid tempo in milli-BPM (600.000 BPM).
pub const MAX_DIRECTOR_BPM_MILLI: u32 = 600_000;

/// Default fixed simulation tick rate in Hz.
pub const DEFAULT_DIRECTOR_TICK_RATE_HZ: u32 = 60;

/// Maximum supported simulation tick rate in Hz.
pub const MAX_DIRECTOR_TICK_RATE_HZ: u32 = 10_000;

/// Default stem fade duration in ticks (0.5 seconds at 60 Hz).
pub const DEFAULT_STEM_FADE_TICKS: u32 = 30;

const DIRECTOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-audio::dynamic_music_director::state::v1";
const DIRECTOR_COMMAND_HASH_DOMAIN: &[u8] =
    b"unbound-engine-audio::dynamic_music_director::commands::v1";

/// Strongly typed identifier for a musical segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MusicSegmentId(pub u32);

impl MusicSegmentId {
    /// Creates a new [`MusicSegmentId`].
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw integer identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Strongly typed identifier for a vertical stem track within a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MusicStemId(pub u32);

impl MusicStemId {
    /// Creates a new [`MusicStemId`].
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw integer identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Strongly typed identifier for a horizontal stinger one-shot cue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StingerId(pub u32);

impl StingerId {
    /// Creates a new [`StingerId`].
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw integer identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Validation and scheduling errors returned by [`DynamicMusicDirector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicDirectorError {
    /// Tempo in milli-BPM is zero or outside `[MIN_DIRECTOR_BPM_MILLI, MAX_DIRECTOR_BPM_MILLI]`.
    InvalidBpm { bpm_milli: u32 },
    /// Time signature has zero beats per bar or a beat unit that is not a valid power of two in `1..=32`.
    InvalidTimeSignature { beats_per_bar: u8, beat_unit: u8 },
    /// Tick rate in Hz is zero or exceeds [`MAX_DIRECTOR_TICK_RATE_HZ`].
    InvalidTickRate { tick_rate_hz: u32 },
    /// Segment bar count must be at least 1.
    InvalidBarCount { bar_count: u32 },
    /// Exit cue beat index exceeds the total beats in the segment.
    InvalidExitCue { cue_beat: u32, total_beats: u32 },
    /// Referenced music segment ID is not registered.
    UnknownSegment { segment_id: MusicSegmentId },
    /// Referenced transition bridge segment ID is not registered.
    UnknownTransitionSegment { segment_id: MusicSegmentId },
    /// Stem intensity window has `min_intensity_bps > max_intensity_bps`.
    InvalidStemIntensityRange {
        stem_id: MusicStemId,
        min_intensity_bps: u16,
        max_intensity_bps: u16,
    },
    /// Floating-point intensity input was `NaN` or infinite.
    NonFiniteIntensity,
}

impl fmt::Display for MusicDirectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBpm { bpm_milli } => write!(
                f,
                "invalid BPM milli value {bpm_milli} (expected {MIN_DIRECTOR_BPM_MILLI}..={MAX_DIRECTOR_BPM_MILLI})"
            ),
            Self::InvalidTimeSignature {
                beats_per_bar,
                beat_unit,
            } => write!(
                f,
                "invalid time signature {beats_per_bar}/{beat_unit} (beats_per_bar >= 1, beat_unit in {{1,2,4,8,16,32}})"
            ),
            Self::InvalidTickRate { tick_rate_hz } => write!(
                f,
                "invalid tick rate {tick_rate_hz} Hz (expected 1..={MAX_DIRECTOR_TICK_RATE_HZ})"
            ),
            Self::InvalidBarCount { bar_count } => {
                write!(f, "invalid segment bar count {bar_count} (expected >= 1)")
            }
            Self::InvalidExitCue {
                cue_beat,
                total_beats,
            } => write!(
                f,
                "invalid exit cue beat {cue_beat} (exceeds segment total beats {total_beats})"
            ),
            Self::UnknownSegment { segment_id } => {
                write!(f, "unknown music segment id {}", segment_id.0)
            }
            Self::UnknownTransitionSegment { segment_id } => {
                write!(f, "unknown transition bridge segment id {}", segment_id.0)
            }
            Self::InvalidStemIntensityRange {
                stem_id,
                min_intensity_bps,
                max_intensity_bps,
            } => write!(
                f,
                "invalid intensity range [{min_intensity_bps}, {max_intensity_bps}] for stem {}",
                stem_id.0
            ),
            Self::NonFiniteIntensity => {
                write!(f, "non-finite floating-point intensity (NaN or Inf)")
            }
        }
    }
}

impl std::error::Error for MusicDirectorError {}

/// Single source of truth (SSOT) for integer-quantized musical beat grid and tempo math.
///
/// Uses exact rational remainder accumulation in `u128` so that advancing by fixed ticks
/// incurs zero floating-point drift over arbitrarily long sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MusicQuantizeGrid {
    bpm_milli: u32,
    beats_per_bar: u8,
    beat_unit: u8,
    tick_rate_hz: u32,
}

impl Default for MusicQuantizeGrid {
    fn default() -> Self {
        Self {
            bpm_milli: DEFAULT_DIRECTOR_BPM_MILLI,
            beats_per_bar: 4,
            beat_unit: 4,
            tick_rate_hz: DEFAULT_DIRECTOR_TICK_RATE_HZ,
        }
    }
}

impl MusicQuantizeGrid {
    /// Constructs and validates a [`MusicQuantizeGrid`].
    ///
    /// Rejects zero or out-of-range BPM, invalid time signatures, and zero/oversized tick rates.
    pub fn new(
        bpm_milli: u32,
        beats_per_bar: u8,
        beat_unit: u8,
        tick_rate_hz: u32,
    ) -> Result<Self, MusicDirectorError> {
        if !(MIN_DIRECTOR_BPM_MILLI..=MAX_DIRECTOR_BPM_MILLI).contains(&bpm_milli) {
            return Err(MusicDirectorError::InvalidBpm { bpm_milli });
        }
        if beats_per_bar == 0 || !matches!(beat_unit, 1 | 2 | 4 | 8 | 16 | 32) {
            return Err(MusicDirectorError::InvalidTimeSignature {
                beats_per_bar,
                beat_unit,
            });
        }
        if tick_rate_hz == 0 || tick_rate_hz > MAX_DIRECTOR_TICK_RATE_HZ {
            return Err(MusicDirectorError::InvalidTickRate { tick_rate_hz });
        }
        Ok(Self {
            bpm_milli,
            beats_per_bar,
            beat_unit,
            tick_rate_hz,
        })
    }

    /// Tempo in milli-BPM (e.g., `120_000` for 120 BPM).
    #[must_use]
    pub const fn bpm_milli(self) -> u32 {
        self.bpm_milli
    }

    /// Numerator of the time signature (beats per bar).
    #[must_use]
    pub const fn beats_per_bar(self) -> u8 {
        self.beats_per_bar
    }

    /// Denominator of the time signature (note value representing one beat).
    #[must_use]
    pub const fn beat_unit(self) -> u8 {
        self.beat_unit
    }

    /// Fixed simulation tick rate in Hz.
    #[must_use]
    pub const fn tick_rate_hz(self) -> u32 {
        self.tick_rate_hz
    }

    /// Number of micro-beats in one musical beat.
    #[must_use]
    pub const fn micro_beats_per_beat(self) -> u64 {
        MICRO_BEATS_PER_BEAT
    }

    /// Number of micro-beats in one musical bar.
    #[must_use]
    pub const fn micro_beats_per_bar(self) -> u64 {
        (self.beats_per_bar as u64).saturating_mul(MICRO_BEATS_PER_BEAT)
    }

    /// Total beats in a segment of `bar_count` bars.
    #[must_use]
    pub const fn beats_in_segment(self, bar_count: u32) -> u32 {
        bar_count.saturating_mul(self.beats_per_bar as u32)
    }

    /// Total micro-beats in a segment of `bar_count` bars.
    #[must_use]
    pub const fn micro_beats_in_segment(self, bar_count: u32) -> u64 {
        (bar_count as u64).saturating_mul(self.micro_beats_per_bar())
    }

    /// Exact rational `(numerator, denominator)` representing micro-beats advanced per tick.
    #[must_use]
    pub const fn micro_beats_per_tick_rational(self) -> (u128, u128) {
        let numerator = (self.bpm_milli as u128) * (MICRO_BEATS_PER_BEAT as u128);
        let denominator = 60_u128 * (BPM_MILLI_SCALE as u128) * (self.tick_rate_hz as u128);
        (numerator, denominator)
    }

    /// Advances the exact integer remainder accumulator by one fixed tick and returns
    /// the integer micro-beats elapsed on this tick (zero cumulative drift).
    #[must_use]
    pub fn advance_one_tick(self, remainder: &mut u128) -> u64 {
        let (numerator, denominator) = self.micro_beats_per_tick_rational();
        let total = remainder.saturating_add(numerator);
        let delta = total / denominator;
        *remainder = total % denominator;
        u64::try_from(delta).unwrap_or(u64::MAX)
    }

    /// Converts a segment-local micro-beat cursor into a structured [`MusicGridPosition`].
    #[must_use]
    pub const fn position_at(self, segment_micro_beat: u64) -> MusicGridPosition {
        let total_beats = segment_micro_beat / MICRO_BEATS_PER_BEAT;
        let micro_beat_in_beat = segment_micro_beat % MICRO_BEATS_PER_BEAT;
        let bpb = self.beats_per_bar as u64;
        let bar = (total_beats / bpb) as u32;
        let beat_in_bar = (total_beats % bpb) as u8;
        let segment_beat = total_beats as u32;
        MusicGridPosition {
            bar,
            beat_in_bar,
            micro_beat_in_beat,
            segment_beat,
            segment_micro_beat,
        }
    }

    /// Returns `true` if stepping from `prev_micro` to `next_micro` crossed a beat boundary.
    #[must_use]
    pub const fn crossed_beat(self, prev_micro: u64, next_micro: u64) -> bool {
        (next_micro / MICRO_BEATS_PER_BEAT) > (prev_micro / MICRO_BEATS_PER_BEAT)
    }

    /// Returns `true` if stepping from `prev_micro` to `next_micro` crossed a bar boundary.
    #[must_use]
    pub const fn crossed_bar(self, prev_micro: u64, next_micro: u64) -> bool {
        let bar_micro = self.micro_beats_per_bar();
        (next_micro / bar_micro) > (prev_micro / bar_micro)
    }

    /// Checks whether stepping from `prev_micro` to `next_micro` crossed any registered
    /// exit cue beat index within a segment of length `total_micro`.
    #[must_use]
    pub fn crossed_exit_cue(
        self,
        prev_micro: u64,
        next_micro: u64,
        exit_cues_beats: &BTreeSet<u32>,
        total_micro: u64,
    ) -> Option<u32> {
        if exit_cues_beats.is_empty() {
            if next_micro >= total_micro {
                return Some((total_micro / MICRO_BEATS_PER_BEAT) as u32);
            }
            return None;
        }
        let total_beats = (total_micro / MICRO_BEATS_PER_BEAT) as u32;
        for &cue_beat in exit_cues_beats {
            let cue_micro = if cue_beat == 0 {
                total_micro
            } else {
                u64::from(cue_beat).saturating_mul(MICRO_BEATS_PER_BEAT)
            };
            if prev_micro < cue_micro && next_micro >= cue_micro {
                return Some(if cue_beat == 0 { total_beats } else { cue_beat });
            }
        }
        None
    }
}

/// Deterministic integer musical position within the active segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MusicGridPosition {
    /// Zero-based bar index inside the segment.
    pub bar: u32,
    /// Zero-based beat index within the current bar (`0..beats_per_bar`).
    pub beat_in_bar: u8,
    /// Sub-beat position in micro-beats (`0..MICRO_BEATS_PER_BEAT`).
    pub micro_beat_in_beat: u64,
    /// Zero-based beat index from the start of the segment.
    pub segment_beat: u32,
    /// Total micro-beats elapsed within the current segment iteration.
    pub segment_micro_beat: u64,
}

/// Quantization boundary for horizontal segment switches and stinger triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SegmentQuantizeBoundary {
    /// Execute immediately on the next tick.
    Immediate,
    /// Execute on the next musical beat boundary.
    NextBeat,
    /// Execute on the next musical bar boundary.
    NextBar,
    /// Execute on the next registered exit cue (or segment end if no exit cues are defined).
    ExitCue,
}

impl SegmentQuantizeBoundary {
    const fn tag(self) -> u8 {
        match self {
            Self::Immediate => 0,
            Self::NextBeat => 1,
            Self::NextBar => 2,
            Self::ExitCue => 3,
        }
    }
}

/// Coarse qualitative intensity tier derived from or paired with [`IntensityState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntensityTier {
    /// 0..2_000 bps.
    Calm,
    /// 2_000..4_500 bps.
    Exploration,
    /// 4_500..7_000 bps.
    Tension,
    /// 7_000..9_000 bps.
    Combat,
    /// 9_000..=10_000 bps.
    Climax,
}

impl IntensityTier {
    /// Derives the canonical tier from a basis-point intensity level.
    #[must_use]
    pub const fn from_bps(level_bps: u16) -> Self {
        if level_bps < 2_000 {
            Self::Calm
        } else if level_bps < 4_500 {
            Self::Exploration
        } else if level_bps < 7_000 {
            Self::Tension
        } else if level_bps < 9_000 {
            Self::Combat
        } else {
            Self::Climax
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Calm => 0,
            Self::Exploration => 1,
            Self::Tension => 2,
            Self::Combat => 3,
            Self::Climax => 4,
        }
    }
}

/// Game intensity parameter driving vertical stem remixing.
///
/// Internally represented as pure fixed-point basis points (`0..=10_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntensityState {
    level_bps: u16,
    tier: IntensityTier,
}

impl Default for IntensityState {
    fn default() -> Self {
        Self::from_bps(0)
    }
}

impl IntensityState {
    /// Constructs an [`IntensityState`] from integer basis points (clamped to `0..=INTENSITY_BPS_MAX`).
    #[must_use]
    pub const fn from_bps(level_bps: u16) -> Self {
        let clamped = if level_bps > INTENSITY_BPS_MAX {
            INTENSITY_BPS_MAX
        } else {
            level_bps
        };
        Self {
            level_bps: clamped,
            tier: IntensityTier::from_bps(clamped),
        }
    }

    /// Strictly converts a normalized `f32` in `[0.0, 1.0]` to [`IntensityState`].
    ///
    /// Returns [`MusicDirectorError::NonFiniteIntensity`] if `level` is `NaN` or infinite.
    /// Finite values outside `[0.0, 1.0]` are clamped deterministically.
    pub fn try_from_f32(level: f32) -> Result<Self, MusicDirectorError> {
        if !level.is_finite() {
            return Err(MusicDirectorError::NonFiniteIntensity);
        }
        let clamped = level.clamp(0.0, 1.0);
        let scaled = (f64::from(clamped) * f64::from(INTENSITY_BPS_MAX) + 0.5) as u16;
        Ok(Self::from_bps(scaled))
    }

    /// Sanitizes a normalized `f32` intensity input, mapping `NaN`/`Inf` to `0` bps (never panics).
    #[must_use]
    pub fn from_f32_sanitized(level: f32) -> Self {
        Self::try_from_f32(level).unwrap_or_default()
    }

    /// Returns the intensity level in fixed-point basis points (`0..=10_000`).
    #[must_use]
    pub const fn level_bps(self) -> u16 {
        self.level_bps
    }

    /// Returns the qualitative [`IntensityTier`].
    #[must_use]
    pub const fn tier(self) -> IntensityTier {
        self.tier
    }
}

/// Definition of a single vertical stem track inside a [`MusicSegmentDef`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StemTrackDef {
    /// Unique identifier of this stem within the segment.
    pub stem_id: MusicStemId,
    /// Asset key or logical clip name emitted in audio commands.
    pub asset_key: String,
    /// Inclusive lower bound of intensity (bps) where this stem becomes active.
    pub min_intensity_bps: u16,
    /// Inclusive upper bound of intensity (bps) where this stem remains active.
    pub max_intensity_bps: u16,
    /// Target gain weight (bps, `0..=WEIGHT_BPS_MAX`) when active.
    pub target_weight_bps: u16,
    /// Number of ticks to ramp linearly when fading in (`0` = instant).
    pub fade_in_ticks: u32,
    /// Number of ticks to ramp linearly when fading out (`0` = instant).
    pub fade_out_ticks: u32,
}

impl StemTrackDef {
    /// Creates a new [`StemTrackDef`] with default fade durations.
    #[must_use]
    pub fn new(
        stem_id: MusicStemId,
        asset_key: impl Into<String>,
        min_intensity_bps: u16,
        max_intensity_bps: u16,
        target_weight_bps: u16,
    ) -> Self {
        Self {
            stem_id,
            asset_key: asset_key.into(),
            min_intensity_bps: min_intensity_bps.min(INTENSITY_BPS_MAX),
            max_intensity_bps: max_intensity_bps.min(INTENSITY_BPS_MAX),
            target_weight_bps: target_weight_bps.min(WEIGHT_BPS_MAX),
            fade_in_ticks: DEFAULT_STEM_FADE_TICKS,
            fade_out_ticks: DEFAULT_STEM_FADE_TICKS,
        }
    }

    /// Overrides the fade-in and fade-out tick counts.
    #[must_use]
    pub const fn with_fade_ticks(mut self, fade_in_ticks: u32, fade_out_ticks: u32) -> Self {
        self.fade_in_ticks = fade_in_ticks;
        self.fade_out_ticks = fade_out_ticks;
        self
    }

    /// Evaluates the desired target weight (bps) for the given [`IntensityState`].
    #[must_use]
    pub const fn desired_weight_bps(&self, intensity: IntensityState) -> u16 {
        let level = intensity.level_bps();
        if level >= self.min_intensity_bps && level <= self.max_intensity_bps {
            if self.target_weight_bps > WEIGHT_BPS_MAX {
                WEIGHT_BPS_MAX
            } else {
                self.target_weight_bps
            }
        } else {
            0
        }
    }
}

/// Complete definition of a musical segment registered with [`DynamicMusicDirector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusicSegmentDef {
    /// Unique segment identifier.
    pub id: MusicSegmentId,
    /// Human-readable segment name.
    pub name: String,
    /// Quantization grid (tempo, time signature, tick rate).
    pub grid: MusicQuantizeGrid,
    /// Length of the segment in musical bars (`>= 1`).
    pub bar_count: u32,
    /// Whether the segment loops back to bar 0 upon reaching its end.
    pub looping: bool,
    /// Valid exit cue beat indices (`0..=bar_count * beats_per_bar`).
    pub exit_cues_beats: BTreeSet<u32>,
    /// Vertical stem tracks keyed by [`MusicStemId`] in deterministic `BTreeMap` order.
    pub stems: BTreeMap<MusicStemId, StemTrackDef>,
}

impl MusicSegmentDef {
    /// Constructs a validated [`MusicSegmentDef`].
    pub fn new(
        id: MusicSegmentId,
        name: impl Into<String>,
        grid: MusicQuantizeGrid,
        bar_count: u32,
        looping: bool,
    ) -> Result<Self, MusicDirectorError> {
        if bar_count == 0 {
            return Err(MusicDirectorError::InvalidBarCount { bar_count });
        }
        Ok(Self {
            id,
            name: name.into(),
            grid,
            bar_count,
            looping,
            exit_cues_beats: BTreeSet::new(),
            stems: BTreeMap::new(),
        })
    }

    /// Adds a validated exit cue beat index.
    pub fn add_exit_cue(&mut self, cue_beat: u32) -> Result<&mut Self, MusicDirectorError> {
        let total_beats = self.grid.beats_in_segment(self.bar_count);
        if cue_beat > total_beats {
            return Err(MusicDirectorError::InvalidExitCue {
                cue_beat,
                total_beats,
            });
        }
        self.exit_cues_beats.insert(cue_beat);
        Ok(self)
    }

    /// Adds or replaces a vertical stem track after validating its intensity window.
    pub fn add_stem(&mut self, stem: StemTrackDef) -> Result<&mut Self, MusicDirectorError> {
        if stem.min_intensity_bps > stem.max_intensity_bps {
            return Err(MusicDirectorError::InvalidStemIntensityRange {
                stem_id: stem.stem_id,
                min_intensity_bps: stem.min_intensity_bps,
                max_intensity_bps: stem.max_intensity_bps,
            });
        }
        self.stems.insert(stem.stem_id, stem);
        Ok(self)
    }

    /// Validates all invariants of the segment definition.
    pub fn validate(&self) -> Result<(), MusicDirectorError> {
        let _ = MusicQuantizeGrid::new(
            self.grid.bpm_milli(),
            self.grid.beats_per_bar(),
            self.grid.beat_unit(),
            self.grid.tick_rate_hz(),
        )?;
        if self.bar_count == 0 {
            return Err(MusicDirectorError::InvalidBarCount {
                bar_count: self.bar_count,
            });
        }
        let total_beats = self.grid.beats_in_segment(self.bar_count);
        for &cue_beat in &self.exit_cues_beats {
            if cue_beat > total_beats {
                return Err(MusicDirectorError::InvalidExitCue {
                    cue_beat,
                    total_beats,
                });
            }
        }
        for (&stem_id, stem) in &self.stems {
            if stem.min_intensity_bps > stem.max_intensity_bps {
                return Err(MusicDirectorError::InvalidStemIntensityRange {
                    stem_id,
                    min_intensity_bps: stem.min_intensity_bps,
                    max_intensity_bps: stem.max_intensity_bps,
                });
            }
        }
        Ok(())
    }
}

/// Request to fire a horizontal musical stinger quantized to a beat/bar/exit-cue boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StingerTrigger {
    /// Unique identifier for the stinger cue.
    pub stinger_id: StingerId,
    /// Asset key for the stinger audio clip.
    pub asset_key: String,
    /// Quantization boundary at which the stinger should fire.
    pub quantize: SegmentQuantizeBoundary,
    /// Playback gain in basis points (`0..=WEIGHT_BPS_MAX`).
    pub gain_bps: u16,
    /// Optional music bus ducking amount in basis points (`0..=WEIGHT_BPS_MAX`).
    pub duck_music_bps: u16,
}

impl StingerTrigger {
    /// Creates a new [`StingerTrigger`] with gain clamped to `0..=WEIGHT_BPS_MAX`.
    #[must_use]
    pub fn new(
        stinger_id: StingerId,
        asset_key: impl Into<String>,
        quantize: SegmentQuantizeBoundary,
        gain_bps: u16,
        duck_music_bps: u16,
    ) -> Self {
        Self {
            stinger_id,
            asset_key: asset_key.into(),
            quantize,
            gain_bps: gain_bps.min(WEIGHT_BPS_MAX),
            duck_music_bps: duck_music_bps.min(WEIGHT_BPS_MAX),
        }
    }
}

/// Pending horizontal segment transition request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSegmentTransition {
    /// Final target segment to enter.
    pub target_segment: MusicSegmentId,
    /// Optional intermediate transition bridge segment played before entering `target_segment`.
    pub transition_segment: Option<MusicSegmentId>,
    /// Quantization boundary on which the transition begins.
    pub quantize: SegmentQuantizeBoundary,
}

/// Runtime vertical stem smoothing state (pure integer linear ramp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StemMixRuntime {
    current_weight_bps: u16,
    ramp_start_bps: u16,
    ramp_target_bps: u16,
    ramp_elapsed_ticks: u32,
    ramp_duration_ticks: u32,
}

impl StemMixRuntime {
    const fn new(initial_weight_bps: u16) -> Self {
        Self {
            current_weight_bps: initial_weight_bps,
            ramp_start_bps: initial_weight_bps,
            ramp_target_bps: initial_weight_bps,
            ramp_elapsed_ticks: 0,
            ramp_duration_ticks: 0,
        }
    }

    fn update_target(&mut self, desired_bps: u16, fade_in_ticks: u32, fade_out_ticks: u32) {
        if desired_bps == self.ramp_target_bps {
            return;
        }
        let duration = if desired_bps > self.current_weight_bps {
            fade_in_ticks
        } else {
            fade_out_ticks
        };
        self.ramp_start_bps = self.current_weight_bps;
        self.ramp_target_bps = desired_bps;
        self.ramp_elapsed_ticks = 0;
        self.ramp_duration_ticks = duration;
        if duration == 0 {
            self.current_weight_bps = desired_bps;
        }
    }

    /// Advances the ramp by one tick and returns `true` if `current_weight_bps` changed.
    fn step_one_tick(&mut self) -> bool {
        if self.ramp_elapsed_ticks >= self.ramp_duration_ticks {
            return false;
        }
        self.ramp_elapsed_ticks = self.ramp_elapsed_ticks.saturating_add(1);
        let prev = self.current_weight_bps;
        if self.ramp_elapsed_ticks >= self.ramp_duration_ticks {
            self.current_weight_bps = self.ramp_target_bps;
        } else {
            let start = i64::from(self.ramp_start_bps);
            let target = i64::from(self.ramp_target_bps);
            let delta = target - start;
            let num = delta.saturating_mul(i64::from(self.ramp_elapsed_ticks));
            let den = i64::from(self.ramp_duration_ticks);
            let interp = start + (num / den);
            self.current_weight_bps = interp.clamp(0, i64::from(WEIGHT_BPS_MAX)) as u16;
        }
        self.current_weight_bps != prev
    }
}

/// Canonical per-tick audio scheduling command emitted by [`DynamicMusicDirector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicDirectorCommand {
    /// Switch active musical segment (either directly or into a transition bridge).
    SwitchSegment {
        from_segment: Option<MusicSegmentId>,
        to_segment: MusicSegmentId,
        is_transition_bridge: bool,
        boundary: SegmentQuantizeBoundary,
        position: MusicGridPosition,
    },
    /// Set the normalized fixed-point weight (`0..=WEIGHT_BPS_MAX`) of a vertical stem track.
    SetStemWeight {
        segment_id: MusicSegmentId,
        stem_id: MusicStemId,
        asset_key: String,
        weight_bps: u16,
    },
    /// Fire a quantized horizontal stinger cue.
    TriggerStinger {
        stinger_id: StingerId,
        asset_key: String,
        gain_bps: u16,
        duck_music_bps: u16,
        boundary: SegmentQuantizeBoundary,
        position: MusicGridPosition,
    },
    /// Beat or bar synchronization marker for downstream gameplay/visual hooks.
    BeatMarker {
        segment_id: MusicSegmentId,
        position: MusicGridPosition,
        is_bar_start: bool,
    },
}

/// Deterministic output produced by a single [`DynamicMusicDirector::tick`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusicDirectorTickOutput {
    /// Monotonic simulation tick index after advancing.
    pub tick: u64,
    /// Currently playing segment after this tick.
    pub active_segment: Option<MusicSegmentId>,
    /// Musical grid position inside `active_segment`, if any.
    pub position: Option<MusicGridPosition>,
    /// Current intensity state.
    pub intensity: IntensityState,
    /// Canonical ordered list of audio commands emitted on this tick.
    pub commands: Vec<MusicDirectorCommand>,
    /// Domain-separated BLAKE3 hash of `commands`.
    pub command_hash: [u8; 32],
    /// Domain-separated BLAKE3 hash of the director's post-tick state.
    pub state_hash: [u8; 32],
}

/// Computes the domain-separated BLAKE3 hash of a slice of [`MusicDirectorCommand`]s.
#[must_use]
pub fn hash_director_commands(commands: &[MusicDirectorCommand]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(DIRECTOR_COMMAND_HASH_DOMAIN);
    hasher.write_u64(commands.len() as u64);
    for cmd in commands {
        match cmd {
            MusicDirectorCommand::SwitchSegment {
                from_segment,
                to_segment,
                is_transition_bridge,
                boundary,
                position,
            } => {
                hasher.write_u32(1);
                write_opt_u32(&mut hasher, from_segment.map(MusicSegmentId::raw));
                hasher.write_u32(to_segment.raw());
                hasher.write_bool(*is_transition_bridge);
                hasher.write_u32(u32::from(boundary.tag()));
                write_position(&mut hasher, *position);
            }
            MusicDirectorCommand::SetStemWeight {
                segment_id,
                stem_id,
                asset_key,
                weight_bps,
            } => {
                hasher.write_u32(2);
                hasher.write_u32(segment_id.raw());
                hasher.write_u32(stem_id.raw());
                hasher.write_str(asset_key);
                hasher.write_u32(u32::from(*weight_bps));
            }
            MusicDirectorCommand::TriggerStinger {
                stinger_id,
                asset_key,
                gain_bps,
                duck_music_bps,
                boundary,
                position,
            } => {
                hasher.write_u32(3);
                hasher.write_u32(stinger_id.raw());
                hasher.write_str(asset_key);
                hasher.write_u32(u32::from(*gain_bps));
                hasher.write_u32(u32::from(*duck_music_bps));
                hasher.write_u32(u32::from(boundary.tag()));
                write_position(&mut hasher, *position);
            }
            MusicDirectorCommand::BeatMarker {
                segment_id,
                position,
                is_bar_start,
            } => {
                hasher.write_u32(4);
                hasher.write_u32(segment_id.raw());
                write_position(&mut hasher, *position);
                hasher.write_bool(*is_bar_start);
            }
        }
    }
    hasher.finalize()
}

fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_u32(1);
            hasher.write_u32(v);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn write_position(hasher: &mut Blake3Hasher, pos: MusicGridPosition) {
    hasher.write_u32(pos.bar);
    hasher.write_u32(u32::from(pos.beat_in_bar));
    hasher.write_u64(pos.micro_beat_in_beat);
    hasher.write_u32(pos.segment_beat);
    hasher.write_u64(pos.segment_micro_beat);
}

#[derive(Debug, Clone)]
struct DynamicMusicDirectorPieSnapshot {
    segments: BTreeMap<MusicSegmentId, MusicSegmentDef>,
    active_segment: Option<MusicSegmentId>,
    segment_micro_beats: u64,
    micro_beat_remainder: u128,
    current_tick: u64,
    intensity: IntensityState,
    pending_transition: Option<PendingSegmentTransition>,
    post_transition_target: Option<MusicSegmentId>,
    stem_runtimes: BTreeMap<MusicStemId, StemMixRuntime>,
    pending_stingers: BTreeMap<u64, StingerTrigger>,
    next_stinger_seq: u64,
    last_command_hash: [u8; 32],
}

/// Headless deterministic adaptive interactive music director.
///
/// Combines:
/// - Pure integer micro-beat clock advancement with exact rational remainder accumulation.
/// - Vertical Remixing via intensity-driven per-stem smooth linear fade ramps.
/// - Horizontal Re-sequencing with `Immediate` / `NextBeat` / `NextBar` / `ExitCue`
///   quantization, optional transition bridge segments, and pending request override.
/// - Quantized horizontal stinger cues.
/// - Domain-separated BLAKE3 `state_hash()` and `command_hash()`.
/// - Zero-residue [`PieParticipant`] snapshot/reset/restore lifecycle.
#[derive(Debug, Clone)]
pub struct DynamicMusicDirector {
    segments: BTreeMap<MusicSegmentId, MusicSegmentDef>,
    active_segment: Option<MusicSegmentId>,
    segment_micro_beats: u64,
    micro_beat_remainder: u128,
    current_tick: u64,
    intensity: IntensityState,
    pending_transition: Option<PendingSegmentTransition>,
    post_transition_target: Option<MusicSegmentId>,
    stem_runtimes: BTreeMap<MusicStemId, StemMixRuntime>,
    pending_stingers: BTreeMap<u64, StingerTrigger>,
    next_stinger_seq: u64,
    last_command_hash: [u8; 32],
    pie_snapshot: Option<DynamicMusicDirectorPieSnapshot>,
}

impl Default for DynamicMusicDirector {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicMusicDirector {
    /// Creates an empty [`DynamicMusicDirector`] with zero active segment and calm intensity.
    #[must_use]
    pub fn new() -> Self {
        Self {
            segments: BTreeMap::new(),
            active_segment: None,
            segment_micro_beats: 0,
            micro_beat_remainder: 0,
            current_tick: 0,
            intensity: IntensityState::default(),
            pending_transition: None,
            post_transition_target: None,
            stem_runtimes: BTreeMap::new(),
            pending_stingers: BTreeMap::new(),
            next_stinger_seq: 0,
            last_command_hash: hash_director_commands(&[]),
            pie_snapshot: None,
        }
    }

    /// Registers or updates a validated [`MusicSegmentDef`].
    ///
    /// Stored in a `BTreeMap` keyed by [`MusicSegmentId`] so registration order never
    /// affects simulation output or [`Self::state_hash`].
    pub fn register_segment(&mut self, segment: MusicSegmentDef) -> Result<(), MusicDirectorError> {
        segment.validate()?;
        self.segments.insert(segment.id, segment);
        Ok(())
    }

    /// Returns a registered segment definition by ID.
    #[must_use]
    pub fn segment(&self, id: MusicSegmentId) -> Option<&MusicSegmentDef> {
        self.segments.get(&id)
    }

    /// Returns the number of registered segments.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Starts playback immediately on `segment_id` at bar 0, beat 0.
    ///
    /// Returns [`MusicDirectorError::UnknownSegment`] if `segment_id` is not registered.
    pub fn start_segment(
        &mut self,
        segment_id: MusicSegmentId,
    ) -> Result<Vec<MusicDirectorCommand>, MusicDirectorError> {
        if !self.segments.contains_key(&segment_id) {
            return Err(MusicDirectorError::UnknownSegment { segment_id });
        }
        let from = self.active_segment;
        self.pending_transition = None;
        self.post_transition_target = None;
        let commands =
            self.activate_segment(from, segment_id, false, SegmentQuantizeBoundary::Immediate);
        self.last_command_hash = hash_director_commands(&commands);
        Ok(commands)
    }

    /// Stops playback and clears active segment, pending transitions, and stem runtimes.
    pub fn stop(&mut self) {
        self.active_segment = None;
        self.segment_micro_beats = 0;
        self.micro_beat_remainder = 0;
        self.pending_transition = None;
        self.post_transition_target = None;
        self.stem_runtimes.clear();
        self.pending_stingers.clear();
        self.last_command_hash = hash_director_commands(&[]);
    }

    /// Updates the vertical remixing intensity using a pure fixed-point [`IntensityState`].
    pub fn set_intensity(&mut self, intensity: IntensityState) {
        self.intensity = intensity;
        self.sync_stem_targets();
    }

    /// Updates the vertical remixing intensity from a floating-point value in `[0.0, 1.0]`.
    ///
    /// Explicitly rejects `NaN` and infinite inputs with [`MusicDirectorError::NonFiniteIntensity`]
    /// without mutating state.
    pub fn set_intensity_f32(&mut self, level: f32) -> Result<IntensityState, MusicDirectorError> {
        let state = IntensityState::try_from_f32(level)?;
        self.set_intensity(state);
        Ok(state)
    }

    /// Updates the vertical remixing intensity from a floating-point value, sanitizing
    /// `NaN` or infinite inputs to `0` bps (never panics).
    pub fn set_intensity_f32_sanitized(&mut self, level: f32) -> IntensityState {
        let state = IntensityState::from_f32_sanitized(level);
        self.set_intensity(state);
        state
    }

    /// Schedules a horizontal transition to `target_segment` at `quantize`, optionally
    /// routing through an intermediate `transition_segment` bridge.
    ///
    /// Any previously pending transition request is cleanly overwritten by the new request.
    pub fn request_transition(
        &mut self,
        target_segment: MusicSegmentId,
        quantize: SegmentQuantizeBoundary,
        transition_segment: Option<MusicSegmentId>,
    ) -> Result<(), MusicDirectorError> {
        if !self.segments.contains_key(&target_segment) {
            return Err(MusicDirectorError::UnknownSegment {
                segment_id: target_segment,
            });
        }
        if let Some(bridge_id) = transition_segment
            && !self.segments.contains_key(&bridge_id)
        {
            return Err(MusicDirectorError::UnknownTransitionSegment {
                segment_id: bridge_id,
            });
        }
        self.pending_transition = Some(PendingSegmentTransition {
            target_segment,
            transition_segment,
            quantize,
        });
        Ok(())
    }

    /// Cancels any pending horizontal segment transition.
    pub fn cancel_pending_transition(&mut self) {
        self.pending_transition = None;
    }

    /// Queues a horizontal stinger cue to fire on its requested quantization boundary.
    pub fn trigger_stinger(&mut self, trigger: StingerTrigger) -> u64 {
        let seq = self.next_stinger_seq;
        self.next_stinger_seq = self.next_stinger_seq.saturating_add(1);
        self.pending_stingers.insert(seq, trigger);
        seq
    }

    /// Returns the currently active segment ID, if playing.
    #[must_use]
    pub const fn active_segment(&self) -> Option<MusicSegmentId> {
        self.active_segment
    }

    /// Returns the currently pending horizontal transition, if any.
    #[must_use]
    pub const fn pending_transition(&self) -> Option<PendingSegmentTransition> {
        self.pending_transition
    }

    /// Returns the post-bridge target segment if a transition bridge is currently playing.
    #[must_use]
    pub const fn post_transition_target(&self) -> Option<MusicSegmentId> {
        self.post_transition_target
    }

    /// Returns the current intensity state.
    #[must_use]
    pub const fn intensity(&self) -> IntensityState {
        self.intensity
    }

    /// Returns the monotonic simulation tick counter.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the current musical grid position inside the active segment, if playing.
    #[must_use]
    pub fn current_position(&self) -> Option<MusicGridPosition> {
        let seg_id = self.active_segment?;
        let seg = self.segments.get(&seg_id)?;
        Some(seg.grid.position_at(self.segment_micro_beats))
    }

    /// Returns the current fixed-point weight (bps) of a stem in the active segment.
    #[must_use]
    pub fn stem_weight_bps(&self, stem_id: MusicStemId) -> Option<u16> {
        self.stem_runtimes
            .get(&stem_id)
            .map(|rt| rt.current_weight_bps)
    }

    /// Returns a snapshot of all current stem weights (bps) in deterministic `BTreeMap` order.
    #[must_use]
    pub fn stem_weights_bps(&self) -> BTreeMap<MusicStemId, u16> {
        self.stem_runtimes
            .iter()
            .map(|(&id, rt)| (id, rt.current_weight_bps))
            .collect()
    }

    /// Returns the number of queued stingers awaiting their quantization boundary.
    #[must_use]
    pub fn pending_stinger_count(&self) -> usize {
        self.pending_stingers.len()
    }

    /// Returns the domain-separated BLAKE3 hash of the most recent tick's command list.
    #[must_use]
    pub const fn command_hash(&self) -> [u8; 32] {
        self.last_command_hash
    }

    /// Advances the director by one fixed simulation tick, updating the integer beat clock,
    /// firing quantized transitions and stingers, and stepping vertical stem fades.
    pub fn tick(&mut self) -> MusicDirectorTickOutput {
        self.current_tick = self.current_tick.saturating_add(1);
        let mut commands = Vec::new();

        // If no segment is active yet but a transition is pending, start it immediately.
        if self.active_segment.is_none()
            && let Some(pending) = self.pending_transition.take()
        {
            let initial_target = pending.transition_segment.unwrap_or(pending.target_segment);
            let is_bridge = pending.transition_segment.is_some();
            if is_bridge {
                self.post_transition_target = Some(pending.target_segment);
            }
            let mut switch_cmds =
                self.activate_segment(None, initial_target, is_bridge, pending.quantize);
            commands.append(&mut switch_cmds);
        }

        if let Some(active_id) = self.active_segment {
            let Some(active_seg) = self.segments.get(&active_id).cloned() else {
                // Defensive guard against inconsistent state; never panic.
                self.stop();
                let cmd_hash = hash_director_commands(&commands);
                self.last_command_hash = cmd_hash;
                return MusicDirectorTickOutput {
                    tick: self.current_tick,
                    active_segment: None,
                    position: None,
                    intensity: self.intensity,
                    commands,
                    command_hash: cmd_hash,
                    state_hash: self.state_hash(),
                };
            };

            let grid = active_seg.grid;
            let total_micro = grid.micro_beats_in_segment(active_seg.bar_count);
            let prev_micro = self.segment_micro_beats;
            let delta_micro = grid.advance_one_tick(&mut self.micro_beat_remainder);
            let next_micro = prev_micro.saturating_add(delta_micro);

            let crossed_beat = grid.crossed_beat(prev_micro, next_micro);
            let crossed_bar = grid.crossed_bar(prev_micro, next_micro);
            let crossed_exit = grid
                .crossed_exit_cue(
                    prev_micro,
                    next_micro,
                    &active_seg.exit_cues_beats,
                    total_micro,
                )
                .is_some();
            let reached_end = next_micro >= total_micro;

            // 1. Fire quantized stingers whose boundary occurred on this tick.
            let stinger_pos = grid.position_at(if reached_end { 0 } else { next_micro });
            let fired_stinger_keys: Vec<u64> = self
                .pending_stingers
                .iter()
                .filter(|(_, trigger)| {
                    boundary_matched(trigger.quantize, crossed_beat, crossed_bar, crossed_exit)
                })
                .map(|(&seq, _)| seq)
                .collect();
            for seq in fired_stinger_keys {
                if let Some(trigger) = self.pending_stingers.remove(&seq) {
                    commands.push(MusicDirectorCommand::TriggerStinger {
                        stinger_id: trigger.stinger_id,
                        asset_key: trigger.asset_key,
                        gain_bps: trigger.gain_bps,
                        duck_music_bps: trigger.duck_music_bps,
                        boundary: trigger.quantize,
                        position: stinger_pos,
                    });
                }
            }

            // 2. Check horizontal segment transition (pending request or bridge completion).
            let mut switched = false;
            if let Some(pending) = self.pending_transition {
                if boundary_matched(pending.quantize, crossed_beat, crossed_bar, crossed_exit) {
                    self.pending_transition = None;
                    if let Some(bridge_id) = pending.transition_segment {
                        self.post_transition_target = Some(pending.target_segment);
                        let mut switch_cmds = self.activate_segment(
                            Some(active_id),
                            bridge_id,
                            true,
                            pending.quantize,
                        );
                        commands.append(&mut switch_cmds);
                    } else {
                        self.post_transition_target = None;
                        let mut switch_cmds = self.activate_segment(
                            Some(active_id),
                            pending.target_segment,
                            false,
                            pending.quantize,
                        );
                        commands.append(&mut switch_cmds);
                    }
                    switched = true;
                }
            } else if reached_end && let Some(post_target) = self.post_transition_target.take() {
                let mut switch_cmds = self.activate_segment(
                    Some(active_id),
                    post_target,
                    false,
                    SegmentQuantizeBoundary::NextBar,
                );
                commands.append(&mut switch_cmds);
                switched = true;
            }

            // 3. Advance clock & step vertical stems if we stayed on the same segment.
            if !switched {
                if reached_end {
                    if active_seg.looping && total_micro > 0 {
                        self.segment_micro_beats = next_micro % total_micro;
                    } else {
                        self.segment_micro_beats = total_micro;
                    }
                } else {
                    self.segment_micro_beats = next_micro;
                }

                if crossed_beat {
                    let pos = grid.position_at(self.segment_micro_beats);
                    commands.push(MusicDirectorCommand::BeatMarker {
                        segment_id: active_id,
                        position: pos,
                        is_bar_start: crossed_bar || pos.beat_in_bar == 0,
                    });
                }

                // Step vertical stem fades deterministically in BTreeMap order.
                for (&stem_id, stem_def) in &active_seg.stems {
                    let desired = stem_def.desired_weight_bps(self.intensity);
                    let rt = self
                        .stem_runtimes
                        .entry(stem_id)
                        .or_insert_with(|| StemMixRuntime::new(desired));
                    rt.update_target(desired, stem_def.fade_in_ticks, stem_def.fade_out_ticks);
                    if rt.step_one_tick() {
                        commands.push(MusicDirectorCommand::SetStemWeight {
                            segment_id: active_id,
                            stem_id,
                            asset_key: stem_def.asset_key.clone(),
                            weight_bps: rt.current_weight_bps,
                        });
                    }
                }
            }
        }

        let command_hash = hash_director_commands(&commands);
        self.last_command_hash = command_hash;
        let state_hash = self.state_hash();

        MusicDirectorTickOutput {
            tick: self.current_tick,
            active_segment: self.active_segment,
            position: self.current_position(),
            intensity: self.intensity,
            commands,
            command_hash,
            state_hash,
        }
    }

    fn activate_segment(
        &mut self,
        from_segment: Option<MusicSegmentId>,
        to_segment: MusicSegmentId,
        is_transition_bridge: bool,
        boundary: SegmentQuantizeBoundary,
    ) -> Vec<MusicDirectorCommand> {
        self.active_segment = Some(to_segment);
        self.segment_micro_beats = 0;
        self.micro_beat_remainder = 0;
        self.stem_runtimes.clear();

        let mut commands = Vec::new();
        let pos = MusicGridPosition {
            bar: 0,
            beat_in_bar: 0,
            micro_beat_in_beat: 0,
            segment_beat: 0,
            segment_micro_beat: 0,
        };
        commands.push(MusicDirectorCommand::SwitchSegment {
            from_segment,
            to_segment,
            is_transition_bridge,
            boundary,
            position: pos,
        });

        if let Some(seg) = self.segments.get(&to_segment) {
            for (&stem_id, stem_def) in &seg.stems {
                let desired = stem_def.desired_weight_bps(self.intensity);
                self.stem_runtimes
                    .insert(stem_id, StemMixRuntime::new(desired));
                commands.push(MusicDirectorCommand::SetStemWeight {
                    segment_id: to_segment,
                    stem_id,
                    asset_key: stem_def.asset_key.clone(),
                    weight_bps: desired,
                });
            }
        }
        commands
    }

    fn sync_stem_targets(&mut self) {
        let Some(active_id) = self.active_segment else {
            return;
        };
        let Some(seg) = self.segments.get(&active_id) else {
            return;
        };
        for (&stem_id, stem_def) in &seg.stems {
            let desired = stem_def.desired_weight_bps(self.intensity);
            let rt = self
                .stem_runtimes
                .entry(stem_id)
                .or_insert_with(|| StemMixRuntime::new(0));
            rt.update_target(desired, stem_def.fade_in_ticks, stem_def.fade_out_ticks);
        }
    }

    /// Computes a domain-separated BLAKE3 digest of the entire director state.
    ///
    /// Order-independent with respect to segment and stem registration order because all
    /// collections use `BTreeMap` / `BTreeSet`.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DIRECTOR_STATE_HASH_DOMAIN);

        // Registered segments (canonical BTreeMap order).
        hasher.write_u64(self.segments.len() as u64);
        for (&seg_id, seg) in &self.segments {
            hasher.write_u32(seg_id.raw());
            hasher.write_str(&seg.name);
            hasher.write_u32(seg.grid.bpm_milli());
            hasher.write_u32(u32::from(seg.grid.beats_per_bar()));
            hasher.write_u32(u32::from(seg.grid.beat_unit()));
            hasher.write_u32(seg.grid.tick_rate_hz());
            hasher.write_u32(seg.bar_count);
            hasher.write_bool(seg.looping);

            hasher.write_u64(seg.exit_cues_beats.len() as u64);
            for &cue in &seg.exit_cues_beats {
                hasher.write_u32(cue);
            }

            hasher.write_u64(seg.stems.len() as u64);
            for (&stem_id, stem) in &seg.stems {
                hasher.write_u32(stem_id.raw());
                hasher.write_str(&stem.asset_key);
                hasher.write_u32(u32::from(stem.min_intensity_bps));
                hasher.write_u32(u32::from(stem.max_intensity_bps));
                hasher.write_u32(u32::from(stem.target_weight_bps));
                hasher.write_u32(stem.fade_in_ticks);
                hasher.write_u32(stem.fade_out_ticks);
            }
        }

        // Runtime transport and intensity state.
        write_opt_u32(&mut hasher, self.active_segment.map(MusicSegmentId::raw));
        hasher.write_u64(self.segment_micro_beats);
        hasher.write_bytes(&self.micro_beat_remainder.to_le_bytes());
        hasher.write_u64(self.current_tick);
        hasher.write_u32(u32::from(self.intensity.level_bps()));
        hasher.write_u32(u32::from(self.intensity.tier().tag()));

        // Pending transitions.
        match self.pending_transition {
            Some(pending) => {
                hasher.write_u32(1);
                hasher.write_u32(pending.target_segment.raw());
                write_opt_u32(
                    &mut hasher,
                    pending.transition_segment.map(MusicSegmentId::raw),
                );
                hasher.write_u32(u32::from(pending.quantize.tag()));
            }
            None => hasher.write_u32(0),
        }
        write_opt_u32(
            &mut hasher,
            self.post_transition_target.map(MusicSegmentId::raw),
        );

        // Active stem smoothing runtimes.
        hasher.write_u64(self.stem_runtimes.len() as u64);
        for (&stem_id, rt) in &self.stem_runtimes {
            hasher.write_u32(stem_id.raw());
            hasher.write_u32(u32::from(rt.current_weight_bps));
            hasher.write_u32(u32::from(rt.ramp_start_bps));
            hasher.write_u32(u32::from(rt.ramp_target_bps));
            hasher.write_u32(rt.ramp_elapsed_ticks);
            hasher.write_u32(rt.ramp_duration_ticks);
        }

        // Pending stingers.
        hasher.write_u64(self.pending_stingers.len() as u64);
        for (&seq, stinger) in &self.pending_stingers {
            hasher.write_u64(seq);
            hasher.write_u32(stinger.stinger_id.raw());
            hasher.write_str(&stinger.asset_key);
            hasher.write_u32(u32::from(stinger.quantize.tag()));
            hasher.write_u32(u32::from(stinger.gain_bps));
            hasher.write_u32(u32::from(stinger.duck_music_bps));
        }
        hasher.write_u64(self.next_stinger_seq);
        hasher.write_bytes(&self.last_command_hash);

        hasher.finalize()
    }
}

const fn boundary_matched(
    boundary: SegmentQuantizeBoundary,
    crossed_beat: bool,
    crossed_bar: bool,
    crossed_exit: bool,
) -> bool {
    match boundary {
        SegmentQuantizeBoundary::Immediate => true,
        SegmentQuantizeBoundary::NextBeat => crossed_beat,
        SegmentQuantizeBoundary::NextBar => crossed_bar,
        SegmentQuantizeBoundary::ExitCue => crossed_exit,
    }
}

impl PieParticipant for DynamicMusicDirector {
    fn participant_name(&self) -> &'static str {
        "dynamic_music_director"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DynamicMusicDirectorPieSnapshot {
            segments: self.segments.clone(),
            active_segment: self.active_segment,
            segment_micro_beats: self.segment_micro_beats,
            micro_beat_remainder: self.micro_beat_remainder,
            current_tick: self.current_tick,
            intensity: self.intensity,
            pending_transition: self.pending_transition,
            post_transition_target: self.post_transition_target,
            stem_runtimes: self.stem_runtimes.clone(),
            pending_stingers: self.pending_stingers.clone(),
            next_stinger_seq: self.next_stinger_seq,
            last_command_hash: self.last_command_hash,
        });
    }

    fn reset_pie_state(&mut self) {
        self.active_segment = None;
        self.segment_micro_beats = 0;
        self.micro_beat_remainder = 0;
        self.current_tick = 0;
        self.intensity = IntensityState::default();
        self.pending_transition = None;
        self.post_transition_target = None;
        self.stem_runtimes.clear();
        self.pending_stingers.clear();
        self.next_stinger_seq = 0;
        self.last_command_hash = hash_director_commands(&[]);
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.segments = snapshot.segments;
            self.active_segment = snapshot.active_segment;
            self.segment_micro_beats = snapshot.segment_micro_beats;
            self.micro_beat_remainder = snapshot.micro_beat_remainder;
            self.current_tick = snapshot.current_tick;
            self.intensity = snapshot.intensity;
            self.pending_transition = snapshot.pending_transition;
            self.post_transition_target = snapshot.post_transition_target;
            self.stem_runtimes = snapshot.stem_runtimes;
            self.pending_stingers = snapshot.pending_stingers;
            self.next_stinger_seq = snapshot.next_stinger_seq;
            self.last_command_hash = snapshot.last_command_hash;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_grid_120bpm_4_4_60hz() -> MusicQuantizeGrid {
        MusicQuantizeGrid::new(120_000, 4, 4, 60).expect("valid 120 BPM 4/4 @ 60Hz grid")
    }

    #[test]
    fn quantize_grid_rejects_invalid_parameters() {
        assert_eq!(
            MusicQuantizeGrid::new(0, 4, 4, 60),
            Err(MusicDirectorError::InvalidBpm { bpm_milli: 0 })
        );
        assert_eq!(
            MusicQuantizeGrid::new(120_000, 0, 4, 60),
            Err(MusicDirectorError::InvalidTimeSignature {
                beats_per_bar: 0,
                beat_unit: 4,
            })
        );
        assert_eq!(
            MusicQuantizeGrid::new(120_000, 4, 3, 60),
            Err(MusicDirectorError::InvalidTimeSignature {
                beats_per_bar: 4,
                beat_unit: 3,
            })
        );
        assert_eq!(
            MusicQuantizeGrid::new(120_000, 4, 4, 0),
            Err(MusicDirectorError::InvalidTickRate { tick_rate_hz: 0 })
        );
    }

    #[test]
    fn integer_beat_clock_has_zero_drift_over_long_run() {
        let grid = sample_grid_120bpm_4_4_60hz();
        let mut remainder = 0_u128;
        let mut total_micro = 0_u64;
        // 120 BPM = 2 beats/sec. At 60 Hz, 3000 ticks = 50 seconds = 100 beats exactly.
        for _ in 0..3_000 {
            total_micro += grid.advance_one_tick(&mut remainder);
        }
        assert_eq!(total_micro, 100 * MICRO_BEATS_PER_BEAT);
        assert_eq!(remainder, 0);
    }

    #[test]
    fn intensity_rejects_and_sanitizes_non_finite_values() {
        assert_eq!(
            IntensityState::try_from_f32(f32::NAN),
            Err(MusicDirectorError::NonFiniteIntensity)
        );
        assert_eq!(
            IntensityState::try_from_f32(f32::INFINITY),
            Err(MusicDirectorError::NonFiniteIntensity)
        );
        assert_eq!(
            IntensityState::try_from_f32(f32::NEG_INFINITY),
            Err(MusicDirectorError::NonFiniteIntensity)
        );
        assert_eq!(IntensityState::from_f32_sanitized(f32::NAN).level_bps(), 0);
        assert_eq!(
            IntensityState::from_f32_sanitized(f32::INFINITY).level_bps(),
            0
        );
        assert_eq!(
            IntensityState::from_f32_sanitized(1.5).level_bps(),
            INTENSITY_BPS_MAX
        );
    }

    #[test]
    fn pie_participant_roundtrip_zero_residue() {
        let grid = sample_grid_120bpm_4_4_60hz();
        let mut seg = MusicSegmentDef::new(MusicSegmentId::new(1), "explore", grid, 4, true)
            .expect("valid segment");
        seg.add_stem(
            StemTrackDef::new(MusicStemId::new(1), "pad", 0, 10_000, 10_000)
                .with_fade_ticks(10, 10),
        )
        .expect("valid stem");
        let mut director = DynamicMusicDirector::new();
        director.register_segment(seg).expect("register");
        director
            .start_segment(MusicSegmentId::new(1))
            .expect("start");
        for _ in 0..15 {
            let _ = director.tick();
        }
        let pre_hash = director.state_hash();

        director.capture_pie_snapshot();
        director.set_intensity(IntensityState::from_bps(9_000));
        director.trigger_stinger(StingerTrigger::new(
            StingerId::new(9),
            "hit",
            SegmentQuantizeBoundary::NextBar,
            8_000,
            2_000,
        ));
        for _ in 0..45 {
            let _ = director.tick();
        }
        assert_ne!(director.state_hash(), pre_hash);

        director.reset_pie_state();
        assert_eq!(director.active_segment(), None);
        assert_eq!(director.pending_stinger_count(), 0);

        director.restore_pie_snapshot();
        assert_eq!(director.state_hash(), pre_hash);
    }
}

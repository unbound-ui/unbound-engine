use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const ANIM_EVENT_MARKER_WINDOW_EVALUATOR_HASH_DOMAIN: &[u8] =
    b"unbound.animation.anim_event_marker_window_evaluator.v1";

pub const EVENT_WINDOW_WEIGHT_BPS_SCALE: u32 = 10_000;
pub const EVENT_WINDOW_DEFAULT_MAX_TRACKS: usize = 256;
pub const EVENT_WINDOW_DEFAULT_MAX_CLIPS: usize = 256;
pub const EVENT_WINDOW_DEFAULT_MAX_MARKERS_PER_CLIP: usize = 512;
pub const EVENT_WINDOW_DEFAULT_MAX_LOOPS_PER_STEP: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventTrackId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventClipId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventMarkerId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventTagId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventPlaybackMode {
    Loop,
    Clamp,
}

impl EventPlaybackMode {
    #[inline]
    #[must_use]
    const fn as_u32(self) -> u32 {
        match self {
            Self::Loop => 0,
            Self::Clamp => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventPlaybackDirection {
    Forward,
    Reverse,
    Stationary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventTriggerPhase {
    WindowExit,
    Instant,
    WindowEnter,
    WindowActive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventMarkerKind {
    Instant { trigger_tick: u64 },
    Window { start_tick: u64, end_tick: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventMarkerSpec {
    pub marker_id: EventMarkerId,
    pub tag_id: EventTagId,
    pub payload_code: i64,
    pub priority: i32,
    pub min_weight_bps: u32,
    pub kind: EventMarkerKind,
    pub allow_reverse_trigger: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventClipSpec {
    pub clip_id: EventClipId,
    pub duration_ticks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventTrackConfig {
    pub track_id: EventTrackId,
    pub clip_id: EventClipId,
    pub playback_mode: EventPlaybackMode,
    pub initial_tick: u64,
    pub blend_weight_bps: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventTrackStep {
    pub track_id: EventTrackId,
    pub delta_ticks: i64,
    pub blend_weight_bps: u32,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventTrackState {
    pub track_id: EventTrackId,
    pub clip_id: EventClipId,
    pub playback_mode: EventPlaybackMode,
    pub cursor_tick: u64,
    pub cycle_index: i64,
    pub blend_weight_bps: u32,
    pub enabled: bool,
    pub active_windows: Vec<EventMarkerId>,
    pub fired_instant_in_cycle: Vec<EventMarkerId>,
    pub entered_window_in_cycle: Vec<EventMarkerId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggeredAnimEvent {
    pub track_id: EventTrackId,
    pub clip_id: EventClipId,
    pub marker_id: EventMarkerId,
    pub tag_id: EventTagId,
    pub payload_code: i64,
    pub priority: i32,
    pub phase: EventTriggerPhase,
    pub direction: EventPlaybackDirection,
    pub cycle_index: i64,
    pub trigger_tick: u64,
    pub blend_weight_bps: u32,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EventEvalStepOutput {
    pub tick_index: u64,
    pub events: Vec<TriggeredAnimEvent>,
    pub evaluated_track_count: usize,
    pub suppressed_by_weight_count: u64,
    pub deduplicated_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventWindowEvaluatorConfig {
    pub max_tracks: usize,
    pub max_clips: usize,
    pub max_markers_per_clip: usize,
    pub max_loops_per_step: u32,
}

impl Default for EventWindowEvaluatorConfig {
    fn default() -> Self {
        Self {
            max_tracks: EVENT_WINDOW_DEFAULT_MAX_TRACKS,
            max_clips: EVENT_WINDOW_DEFAULT_MAX_CLIPS,
            max_markers_per_clip: EVENT_WINDOW_DEFAULT_MAX_MARKERS_PER_CLIP,
            max_loops_per_step: EVENT_WINDOW_DEFAULT_MAX_LOOPS_PER_STEP,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventWindowEvaluatorError {
    InvalidConfig(&'static str),
    ClipCapacityExceeded {
        max_clips: usize,
    },
    TrackCapacityExceeded {
        max_tracks: usize,
    },
    MarkerCapacityExceeded {
        clip_id: EventClipId,
        max_markers: usize,
    },
    InvalidClipDuration {
        clip_id: EventClipId,
        duration_ticks: u64,
    },
    ClipNotFound(EventClipId),
    TrackNotFound(EventTrackId),
    DuplicateMarkerId {
        clip_id: EventClipId,
        marker_id: EventMarkerId,
    },
    InvalidMarkerRange {
        clip_id: EventClipId,
        marker_id: EventMarkerId,
        start_tick: u64,
        end_tick: u64,
        duration_ticks: u64,
    },
    InvalidWeightBps {
        weight_bps: u32,
    },
    InvalidInitialTick {
        tick: u64,
        duration_ticks: u64,
    },
    LoopStepLimitExceeded {
        track_id: EventTrackId,
        loops_crossed: u64,
        max_loops_per_step: u32,
    },
}

impl fmt::Display for EventWindowEvaluatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "invalid event marker window evaluator config: {reason}")
            }
            Self::ClipCapacityExceeded { max_clips } => {
                write!(f, "clip capacity exceeded (max_clips={max_clips})")
            }
            Self::TrackCapacityExceeded { max_tracks } => {
                write!(f, "track capacity exceeded (max_tracks={max_tracks})")
            }
            Self::MarkerCapacityExceeded {
                clip_id,
                max_markers,
            } => {
                write!(
                    f,
                    "marker capacity exceeded for clip {} (max_markers={max_markers})",
                    clip_id.0
                )
            }
            Self::InvalidClipDuration {
                clip_id,
                duration_ticks,
            } => {
                write!(
                    f,
                    "invalid clip {} duration_ticks={duration_ticks}",
                    clip_id.0
                )
            }
            Self::ClipNotFound(clip_id) => write!(f, "clip {} is not registered", clip_id.0),
            Self::TrackNotFound(track_id) => write!(f, "track {} is not registered", track_id.0),
            Self::DuplicateMarkerId { clip_id, marker_id } => {
                write!(f, "duplicate marker {} in clip {}", marker_id.0, clip_id.0)
            }
            Self::InvalidMarkerRange {
                clip_id,
                marker_id,
                start_tick,
                end_tick,
                duration_ticks,
            } => {
                write!(
                    f,
                    "invalid marker {} range [{start_tick}, {end_tick}] for clip {} (duration={duration_ticks})",
                    marker_id.0, clip_id.0
                )
            }
            Self::InvalidWeightBps { weight_bps } => {
                write!(
                    f,
                    "invalid weight_bps {weight_bps} (max {EVENT_WINDOW_WEIGHT_BPS_SCALE})"
                )
            }
            Self::InvalidInitialTick {
                tick,
                duration_ticks,
            } => {
                write!(
                    f,
                    "invalid initial_tick {tick} (duration_ticks={duration_ticks})"
                )
            }
            Self::LoopStepLimitExceeded {
                track_id,
                loops_crossed,
                max_loops_per_step,
            } => {
                write!(
                    f,
                    "track {} crossed {loops_crossed} loops in one step (max {max_loops_per_step})",
                    track_id.0
                )
            }
        }
    }
}

impl std::error::Error for EventWindowEvaluatorError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClipRuntime {
    duration_ticks: u64,
    markers: BTreeMap<EventMarkerId, EventMarkerSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackRuntime {
    clip_id: EventClipId,
    playback_mode: EventPlaybackMode,
    cursor_tick: u64,
    cycle_index: i64,
    blend_weight_bps: u32,
    enabled: bool,
    active_windows: BTreeSet<EventMarkerId>,
    fired_instant_in_cycle: BTreeSet<EventMarkerId>,
    entered_window_in_cycle: BTreeSet<EventMarkerId>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct EvaluatorRuntimeState {
    clips: BTreeMap<EventClipId, ClipRuntime>,
    tracks: BTreeMap<EventTrackId, TrackRuntime>,
    tick_counter: u64,
    total_emitted_events: u64,
    total_suppressed_by_weight: u64,
    total_deduplicated: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SweepSegment {
    cycle_index: i64,
    lo_tick: u64,
    hi_tick: u64,
    end_tick: u64,
    direction: EventPlaybackDirection,
    wrapped_after: bool,
}

#[derive(Debug, Clone)]
pub struct AnimEventMarkerWindowEvaluator {
    config: EventWindowEvaluatorConfig,
    runtime: EvaluatorRuntimeState,
    pie_snapshot: Option<EvaluatorRuntimeState>,
}

impl AnimEventMarkerWindowEvaluator {
    pub fn new(config: EventWindowEvaluatorConfig) -> Result<Self, EventWindowEvaluatorError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            runtime: EvaluatorRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    #[inline]
    #[must_use]
    pub fn config(&self) -> &EventWindowEvaluatorConfig {
        &self.config
    }

    #[inline]
    #[must_use]
    pub fn clip_count(&self) -> usize {
        self.runtime.clips.len()
    }

    #[inline]
    #[must_use]
    pub fn track_count(&self) -> usize {
        self.runtime.tracks.len()
    }

    #[inline]
    #[must_use]
    pub fn tick_counter(&self) -> u64 {
        self.runtime.tick_counter
    }

    #[inline]
    #[must_use]
    pub fn total_emitted_events(&self) -> u64 {
        self.runtime.total_emitted_events
    }

    #[inline]
    #[must_use]
    pub fn total_suppressed_by_weight(&self) -> u64 {
        self.runtime.total_suppressed_by_weight
    }

    #[inline]
    #[must_use]
    pub fn total_deduplicated(&self) -> u64 {
        self.runtime.total_deduplicated
    }

    #[must_use]
    pub fn clip_ids(&self) -> Vec<EventClipId> {
        self.runtime.clips.keys().copied().collect()
    }

    #[must_use]
    pub fn track_ids(&self) -> Vec<EventTrackId> {
        self.runtime.tracks.keys().copied().collect()
    }

    pub fn register_clip(&mut self, spec: EventClipSpec) -> Result<(), EventWindowEvaluatorError> {
        if spec.duration_ticks == 0 {
            return Err(EventWindowEvaluatorError::InvalidClipDuration {
                clip_id: spec.clip_id,
                duration_ticks: spec.duration_ticks,
            });
        }
        if !self.runtime.clips.contains_key(&spec.clip_id)
            && self.runtime.clips.len() >= self.config.max_clips
        {
            return Err(EventWindowEvaluatorError::ClipCapacityExceeded {
                max_clips: self.config.max_clips,
            });
        }
        self.runtime.clips.insert(
            spec.clip_id,
            ClipRuntime {
                duration_ticks: spec.duration_ticks,
                markers: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn unregister_clip(&mut self, clip_id: EventClipId) -> bool {
        self.runtime.clips.remove(&clip_id).is_some()
    }

    pub fn register_marker(
        &mut self,
        clip_id: EventClipId,
        marker: EventMarkerSpec,
    ) -> Result<(), EventWindowEvaluatorError> {
        validate_weight_bps(marker.min_weight_bps)?;
        let Some(clip) = self.runtime.clips.get_mut(&clip_id) else {
            return Err(EventWindowEvaluatorError::ClipNotFound(clip_id));
        };
        if clip.markers.contains_key(&marker.marker_id) {
            return Err(EventWindowEvaluatorError::DuplicateMarkerId {
                clip_id,
                marker_id: marker.marker_id,
            });
        }
        if clip.markers.len() >= self.config.max_markers_per_clip {
            return Err(EventWindowEvaluatorError::MarkerCapacityExceeded {
                clip_id,
                max_markers: self.config.max_markers_per_clip,
            });
        }
        validate_marker_range(clip_id, &marker, clip.duration_ticks)?;
        clip.markers.insert(marker.marker_id, marker);
        Ok(())
    }

    pub fn unregister_marker(
        &mut self,
        clip_id: EventClipId,
        marker_id: EventMarkerId,
    ) -> Result<bool, EventWindowEvaluatorError> {
        let Some(clip) = self.runtime.clips.get_mut(&clip_id) else {
            return Err(EventWindowEvaluatorError::ClipNotFound(clip_id));
        };
        let removed = clip.markers.remove(&marker_id).is_some();
        if removed {
            for track in self.runtime.tracks.values_mut() {
                if track.clip_id == clip_id {
                    track.active_windows.remove(&marker_id);
                    track.fired_instant_in_cycle.remove(&marker_id);
                    track.entered_window_in_cycle.remove(&marker_id);
                }
            }
        }
        Ok(removed)
    }

    #[must_use]
    pub fn marker_count(&self, clip_id: EventClipId) -> Option<usize> {
        self.runtime.clips.get(&clip_id).map(|c| c.markers.len())
    }

    pub fn register_track(
        &mut self,
        config: EventTrackConfig,
    ) -> Result<(), EventWindowEvaluatorError> {
        validate_weight_bps(config.blend_weight_bps)?;
        let Some(clip) = self.runtime.clips.get(&config.clip_id) else {
            return Err(EventWindowEvaluatorError::ClipNotFound(config.clip_id));
        };
        let duration_ticks = clip.duration_ticks;
        if config.initial_tick > duration_ticks {
            return Err(EventWindowEvaluatorError::InvalidInitialTick {
                tick: config.initial_tick,
                duration_ticks,
            });
        }
        if !self.runtime.tracks.contains_key(&config.track_id)
            && self.runtime.tracks.len() >= self.config.max_tracks
        {
            return Err(EventWindowEvaluatorError::TrackCapacityExceeded {
                max_tracks: self.config.max_tracks,
            });
        }
        let cursor_tick = match config.playback_mode {
            EventPlaybackMode::Loop => {
                if config.initial_tick == duration_ticks {
                    0
                } else {
                    config.initial_tick
                }
            }
            EventPlaybackMode::Clamp => config.initial_tick,
        };
        self.runtime.tracks.insert(
            config.track_id,
            TrackRuntime {
                clip_id: config.clip_id,
                playback_mode: config.playback_mode,
                cursor_tick,
                cycle_index: 0,
                blend_weight_bps: config.blend_weight_bps,
                enabled: config.enabled,
                active_windows: BTreeSet::new(),
                fired_instant_in_cycle: BTreeSet::new(),
                entered_window_in_cycle: BTreeSet::new(),
            },
        );
        Ok(())
    }

    pub fn unregister_track(&mut self, track_id: EventTrackId) -> bool {
        self.runtime.tracks.remove(&track_id).is_some()
    }

    pub fn set_track_weight_bps(
        &mut self,
        track_id: EventTrackId,
        blend_weight_bps: u32,
    ) -> Result<(), EventWindowEvaluatorError> {
        validate_weight_bps(blend_weight_bps)?;
        let Some(track) = self.runtime.tracks.get_mut(&track_id) else {
            return Err(EventWindowEvaluatorError::TrackNotFound(track_id));
        };
        track.blend_weight_bps = blend_weight_bps;
        Ok(())
    }

    pub fn set_track_enabled(
        &mut self,
        track_id: EventTrackId,
        enabled: bool,
    ) -> Result<(), EventWindowEvaluatorError> {
        let Some(track) = self.runtime.tracks.get_mut(&track_id) else {
            return Err(EventWindowEvaluatorError::TrackNotFound(track_id));
        };
        track.enabled = enabled;
        Ok(())
    }

    pub fn seek_track(
        &mut self,
        track_id: EventTrackId,
        target_tick: u64,
        target_cycle: i64,
        clear_cycle_dedup: bool,
    ) -> Result<(), EventWindowEvaluatorError> {
        let Some(track) = self.runtime.tracks.get_mut(&track_id) else {
            return Err(EventWindowEvaluatorError::TrackNotFound(track_id));
        };
        let Some(clip) = self.runtime.clips.get(&track.clip_id) else {
            return Err(EventWindowEvaluatorError::ClipNotFound(track.clip_id));
        };
        if target_tick > clip.duration_ticks {
            return Err(EventWindowEvaluatorError::InvalidInitialTick {
                tick: target_tick,
                duration_ticks: clip.duration_ticks,
            });
        }
        let normalized_tick = match track.playback_mode {
            EventPlaybackMode::Loop if target_tick == clip.duration_ticks => 0,
            _ => target_tick,
        };
        if clear_cycle_dedup || track.cycle_index != target_cycle {
            track.fired_instant_in_cycle.clear();
            track.entered_window_in_cycle.clear();
        }
        track.cursor_tick = normalized_tick;
        track.cycle_index = target_cycle;
        Ok(())
    }

    #[must_use]
    pub fn track_state(&self, track_id: EventTrackId) -> Option<EventTrackState> {
        let track = self.runtime.tracks.get(&track_id)?;
        Some(EventTrackState {
            track_id,
            clip_id: track.clip_id,
            playback_mode: track.playback_mode,
            cursor_tick: track.cursor_tick,
            cycle_index: track.cycle_index,
            blend_weight_bps: track.blend_weight_bps,
            enabled: track.enabled,
            active_windows: track.active_windows.iter().copied().collect(),
            fired_instant_in_cycle: track.fired_instant_in_cycle.iter().copied().collect(),
            entered_window_in_cycle: track.entered_window_in_cycle.iter().copied().collect(),
        })
    }

    pub fn evaluate_step(
        &mut self,
        steps: &[EventTrackStep],
    ) -> Result<EventEvalStepOutput, EventWindowEvaluatorError> {
        let mut merged_steps: BTreeMap<EventTrackId, EventTrackStep> = BTreeMap::new();
        for &step in steps {
            validate_weight_bps(step.blend_weight_bps)?;
            let Some(track) = self.runtime.tracks.get(&step.track_id) else {
                return Err(EventWindowEvaluatorError::TrackNotFound(step.track_id));
            };
            let Some(clip) = self.runtime.clips.get(&track.clip_id) else {
                return Err(EventWindowEvaluatorError::ClipNotFound(track.clip_id));
            };
            validate_step_loop_budget(
                step.track_id,
                track.playback_mode,
                track.cursor_tick,
                step.delta_ticks,
                clip.duration_ticks,
                self.config.max_loops_per_step,
            )?;
            merged_steps.insert(step.track_id, step);
        }

        let mut events = Vec::new();
        let mut suppressed_by_weight_count: u64 = 0;
        let mut deduplicated_count: u64 = 0;

        for (track_id, step) in &merged_steps {
            let Some(track) = self.runtime.tracks.get_mut(track_id) else {
                return Err(EventWindowEvaluatorError::TrackNotFound(*track_id));
            };
            let Some(clip) = self.runtime.clips.get(&track.clip_id) else {
                return Err(EventWindowEvaluatorError::ClipNotFound(track.clip_id));
            };

            track.blend_weight_bps = step.blend_weight_bps;
            track.enabled = step.enabled;

            let (segments, final_cursor, final_cycle) = build_sweep_segments(
                track.playback_mode,
                track.cursor_tick,
                track.cycle_index,
                step.delta_ticks,
                clip.duration_ticks,
            );

            if !track.enabled {
                let exit_direction = direction_from_delta(step.delta_ticks);
                let active_ids: Vec<EventMarkerId> = track.active_windows.iter().copied().collect();
                for marker_id in active_ids {
                    if let Some(marker) = clip.markers.get(&marker_id) {
                        events.push(TriggeredAnimEvent {
                            track_id: *track_id,
                            clip_id: track.clip_id,
                            marker_id: marker.marker_id,
                            tag_id: marker.tag_id,
                            payload_code: marker.payload_code,
                            priority: marker.priority,
                            phase: EventTriggerPhase::WindowExit,
                            direction: exit_direction,
                            cycle_index: track.cycle_index,
                            trigger_tick: track.cursor_tick,
                            blend_weight_bps: track.blend_weight_bps,
                        });
                    }
                    track.active_windows.remove(&marker_id);
                }
                track.cursor_tick = final_cursor;
                if final_cycle != track.cycle_index {
                    track.cycle_index = final_cycle;
                    track.fired_instant_in_cycle.clear();
                    track.entered_window_in_cycle.clear();
                }
                continue;
            }

            for seg in segments {
                track.cycle_index = seg.cycle_index;
                evaluate_segment(
                    *track_id,
                    track,
                    clip,
                    seg,
                    &mut events,
                    &mut suppressed_by_weight_count,
                    &mut deduplicated_count,
                );
                if seg.wrapped_after {
                    let active_ids: Vec<EventMarkerId> =
                        track.active_windows.iter().copied().collect();
                    for marker_id in active_ids {
                        if let Some(marker) = clip.markers.get(&marker_id) {
                            events.push(TriggeredAnimEvent {
                                track_id: *track_id,
                                clip_id: track.clip_id,
                                marker_id: marker.marker_id,
                                tag_id: marker.tag_id,
                                payload_code: marker.payload_code,
                                priority: marker.priority,
                                phase: EventTriggerPhase::WindowExit,
                                direction: seg.direction,
                                cycle_index: seg.cycle_index,
                                trigger_tick: seg.end_tick,
                                blend_weight_bps: track.blend_weight_bps,
                            });
                        }
                        track.active_windows.remove(&marker_id);
                    }
                    track.fired_instant_in_cycle.clear();
                    track.entered_window_in_cycle.clear();
                }
            }

            track.cursor_tick = final_cursor;
            if final_cycle != track.cycle_index {
                track.cycle_index = final_cycle;
                track.fired_instant_in_cycle.clear();
                track.entered_window_in_cycle.clear();
            }
        }

        events.sort_by_key(|ev| {
            (
                Reverse(ev.priority),
                ev.marker_id,
                ev.track_id,
                ev.cycle_index,
                ev.phase,
                ev.trigger_tick,
            )
        });

        self.runtime.tick_counter = self.runtime.tick_counter.saturating_add(1);
        self.runtime.total_emitted_events = self
            .runtime
            .total_emitted_events
            .saturating_add(events.len() as u64);
        self.runtime.total_suppressed_by_weight = self
            .runtime
            .total_suppressed_by_weight
            .saturating_add(suppressed_by_weight_count);
        self.runtime.total_deduplicated = self
            .runtime
            .total_deduplicated
            .saturating_add(deduplicated_count);

        Ok(EventEvalStepOutput {
            tick_index: self.runtime.tick_counter,
            events,
            evaluated_track_count: merged_steps.len(),
            suppressed_by_weight_count,
            deduplicated_count,
        })
    }

    pub fn reset_for_pie(&mut self) {
        self.runtime = EvaluatorRuntimeState::default();
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ANIM_EVENT_MARKER_WINDOW_EVALUATOR_HASH_DOMAIN);

        hasher.write_u64(self.config.max_tracks as u64);
        hasher.write_u64(self.config.max_clips as u64);
        hasher.write_u64(self.config.max_markers_per_clip as u64);
        hasher.write_u32(self.config.max_loops_per_step);

        hasher.write_u64(self.runtime.tick_counter);
        hasher.write_u64(self.runtime.total_emitted_events);
        hasher.write_u64(self.runtime.total_suppressed_by_weight);
        hasher.write_u64(self.runtime.total_deduplicated);

        hasher.write_u64(self.runtime.clips.len() as u64);
        for (clip_id, clip) in &self.runtime.clips {
            hasher.write_u64(clip_id.0);
            hasher.write_u64(clip.duration_ticks);
            hasher.write_u64(clip.markers.len() as u64);
            for (marker_id, marker) in &clip.markers {
                hasher.write_u64(marker_id.0);
                hasher.write_u64(marker.tag_id.0);
                hasher.write_i64(marker.payload_code);
                hasher.write_i64(i64::from(marker.priority));
                hasher.write_u32(marker.min_weight_bps);
                hasher.write_u32(u32::from(marker.allow_reverse_trigger));
                match marker.kind {
                    EventMarkerKind::Instant { trigger_tick } => {
                        hasher.write_u32(0);
                        hasher.write_u64(trigger_tick);
                    }
                    EventMarkerKind::Window {
                        start_tick,
                        end_tick,
                    } => {
                        hasher.write_u32(1);
                        hasher.write_u64(start_tick);
                        hasher.write_u64(end_tick);
                    }
                }
            }
        }

        hasher.write_u64(self.runtime.tracks.len() as u64);
        for (track_id, track) in &self.runtime.tracks {
            hasher.write_u64(track_id.0);
            hasher.write_u64(track.clip_id.0);
            hasher.write_u32(track.playback_mode.as_u32());
            hasher.write_u64(track.cursor_tick);
            hasher.write_i64(track.cycle_index);
            hasher.write_u32(track.blend_weight_bps);
            hasher.write_u32(u32::from(track.enabled));

            hasher.write_u64(track.active_windows.len() as u64);
            for id in &track.active_windows {
                hasher.write_u64(id.0);
            }

            hasher.write_u64(track.fired_instant_in_cycle.len() as u64);
            for id in &track.fired_instant_in_cycle {
                hasher.write_u64(id.0);
            }

            hasher.write_u64(track.entered_window_in_cycle.len() as u64);
            for id in &track.entered_window_in_cycle {
                hasher.write_u64(id.0);
            }
        }

        hasher.finalize()
    }

    #[inline]
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

impl PieParticipant for AnimEventMarkerWindowEvaluator {
    fn participant_name(&self) -> &'static str {
        "anim_event_marker_window_evaluator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.runtime.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.runtime = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn validate_config(config: &EventWindowEvaluatorConfig) -> Result<(), EventWindowEvaluatorError> {
    if config.max_tracks == 0 {
        return Err(EventWindowEvaluatorError::InvalidConfig(
            "max_tracks must be > 0",
        ));
    }
    if config.max_clips == 0 {
        return Err(EventWindowEvaluatorError::InvalidConfig(
            "max_clips must be > 0",
        ));
    }
    if config.max_markers_per_clip == 0 {
        return Err(EventWindowEvaluatorError::InvalidConfig(
            "max_markers_per_clip must be > 0",
        ));
    }
    if config.max_loops_per_step == 0 {
        return Err(EventWindowEvaluatorError::InvalidConfig(
            "max_loops_per_step must be > 0",
        ));
    }
    Ok(())
}

fn validate_weight_bps(weight_bps: u32) -> Result<(), EventWindowEvaluatorError> {
    if weight_bps > EVENT_WINDOW_WEIGHT_BPS_SCALE {
        return Err(EventWindowEvaluatorError::InvalidWeightBps { weight_bps });
    }
    Ok(())
}

fn validate_marker_range(
    clip_id: EventClipId,
    marker: &EventMarkerSpec,
    duration_ticks: u64,
) -> Result<(), EventWindowEvaluatorError> {
    match marker.kind {
        EventMarkerKind::Instant { trigger_tick } => {
            if trigger_tick > duration_ticks {
                return Err(EventWindowEvaluatorError::InvalidMarkerRange {
                    clip_id,
                    marker_id: marker.marker_id,
                    start_tick: trigger_tick,
                    end_tick: trigger_tick,
                    duration_ticks,
                });
            }
        }
        EventMarkerKind::Window {
            start_tick,
            end_tick,
        } => {
            if start_tick >= end_tick || end_tick > duration_ticks {
                return Err(EventWindowEvaluatorError::InvalidMarkerRange {
                    clip_id,
                    marker_id: marker.marker_id,
                    start_tick,
                    end_tick,
                    duration_ticks,
                });
            }
        }
    }
    Ok(())
}

#[inline]
#[must_use]
const fn direction_from_delta(delta_ticks: i64) -> EventPlaybackDirection {
    if delta_ticks > 0 {
        EventPlaybackDirection::Forward
    } else if delta_ticks < 0 {
        EventPlaybackDirection::Reverse
    } else {
        EventPlaybackDirection::Stationary
    }
}

fn validate_step_loop_budget(
    track_id: EventTrackId,
    mode: EventPlaybackMode,
    cursor_tick: u64,
    delta_ticks: i64,
    duration_ticks: u64,
    max_loops_per_step: u32,
) -> Result<(), EventWindowEvaluatorError> {
    if mode != EventPlaybackMode::Loop || delta_ticks == 0 {
        return Ok(());
    }
    let dur = u128::from(duration_ticks);
    let loops_crossed: u128 = if delta_ticks > 0 {
        let abs_end = u128::from(cursor_tick) + u128::from(delta_ticks as u64);
        abs_end / dur
    } else {
        let abs_delta = u128::from(delta_ticks.unsigned_abs());
        let cur = u128::from(cursor_tick);
        if abs_delta <= cur {
            0
        } else {
            let rem_after_zero = abs_delta - cur;
            1 + (rem_after_zero - 1) / dur
        }
    };
    if loops_crossed > u128::from(max_loops_per_step) {
        let capped = if loops_crossed > u128::from(u64::MAX) {
            u64::MAX
        } else {
            loops_crossed as u64
        };
        return Err(EventWindowEvaluatorError::LoopStepLimitExceeded {
            track_id,
            loops_crossed: capped,
            max_loops_per_step,
        });
    }
    Ok(())
}

fn build_sweep_segments(
    mode: EventPlaybackMode,
    cursor_tick: u64,
    cycle_index: i64,
    delta_ticks: i64,
    duration_ticks: u64,
) -> (Vec<SweepSegment>, u64, i64) {
    if delta_ticks == 0 {
        return (
            vec![SweepSegment {
                cycle_index,
                lo_tick: cursor_tick,
                hi_tick: cursor_tick,
                end_tick: cursor_tick,
                direction: EventPlaybackDirection::Stationary,
                wrapped_after: false,
            }],
            cursor_tick,
            cycle_index,
        );
    }

    match mode {
        EventPlaybackMode::Clamp => {
            if delta_ticks > 0 {
                let end_tick = cursor_tick
                    .saturating_add(delta_ticks as u64)
                    .min(duration_ticks);
                (
                    vec![SweepSegment {
                        cycle_index,
                        lo_tick: cursor_tick,
                        hi_tick: end_tick,
                        end_tick,
                        direction: EventPlaybackDirection::Forward,
                        wrapped_after: false,
                    }],
                    end_tick,
                    cycle_index,
                )
            } else {
                let end_tick = cursor_tick.saturating_sub(delta_ticks.unsigned_abs());
                (
                    vec![SweepSegment {
                        cycle_index,
                        lo_tick: end_tick,
                        hi_tick: cursor_tick,
                        end_tick,
                        direction: EventPlaybackDirection::Reverse,
                        wrapped_after: false,
                    }],
                    end_tick,
                    cycle_index,
                )
            }
        }
        EventPlaybackMode::Loop => {
            let dur = u128::from(duration_ticks);
            let mut segments = Vec::new();
            let mut cur_cycle = cycle_index;

            if delta_ticks > 0 {
                let abs_end = u128::from(cursor_tick) + u128::from(delta_ticks as u64);
                let loops = abs_end / dur;
                let rem = (abs_end % dur) as u64;

                if loops == 0 {
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: cursor_tick,
                        hi_tick: rem,
                        end_tick: rem,
                        direction: EventPlaybackDirection::Forward,
                        wrapped_after: false,
                    });
                    return (segments, rem, cur_cycle);
                }

                segments.push(SweepSegment {
                    cycle_index: cur_cycle,
                    lo_tick: cursor_tick,
                    hi_tick: duration_ticks,
                    end_tick: duration_ticks,
                    direction: EventPlaybackDirection::Forward,
                    wrapped_after: true,
                });
                cur_cycle = cur_cycle.saturating_add(1);

                for _ in 1..loops {
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: 0,
                        hi_tick: duration_ticks,
                        end_tick: duration_ticks,
                        direction: EventPlaybackDirection::Forward,
                        wrapped_after: true,
                    });
                    cur_cycle = cur_cycle.saturating_add(1);
                }

                if rem > 0 {
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: 0,
                        hi_tick: rem,
                        end_tick: rem,
                        direction: EventPlaybackDirection::Forward,
                        wrapped_after: false,
                    });
                }

                (segments, rem, cur_cycle)
            } else {
                let abs_delta = u128::from(delta_ticks.unsigned_abs());
                let cur_u128 = u128::from(cursor_tick);

                if abs_delta <= cur_u128 {
                    let end_tick = (cur_u128 - abs_delta) as u64;
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: end_tick,
                        hi_tick: cursor_tick,
                        end_tick,
                        direction: EventPlaybackDirection::Reverse,
                        wrapped_after: false,
                    });
                    return (segments, end_tick, cur_cycle);
                }

                let mut remaining = abs_delta;
                if cursor_tick > 0 {
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: 0,
                        hi_tick: cursor_tick,
                        end_tick: 0,
                        direction: EventPlaybackDirection::Reverse,
                        wrapped_after: true,
                    });
                    remaining -= cur_u128;
                }
                cur_cycle = cur_cycle.saturating_sub(1);

                while remaining > dur {
                    segments.push(SweepSegment {
                        cycle_index: cur_cycle,
                        lo_tick: 0,
                        hi_tick: duration_ticks,
                        end_tick: 0,
                        direction: EventPlaybackDirection::Reverse,
                        wrapped_after: true,
                    });
                    remaining -= dur;
                    cur_cycle = cur_cycle.saturating_sub(1);
                }

                let end_tick = (dur - remaining) as u64;
                segments.push(SweepSegment {
                    cycle_index: cur_cycle,
                    lo_tick: end_tick,
                    hi_tick: duration_ticks,
                    end_tick,
                    direction: EventPlaybackDirection::Reverse,
                    wrapped_after: false,
                });

                (segments, end_tick, cur_cycle)
            }
        }
    }
}

fn evaluate_segment(
    track_id: EventTrackId,
    track: &mut TrackRuntime,
    clip: &ClipRuntime,
    seg: SweepSegment,
    events: &mut Vec<TriggeredAnimEvent>,
    suppressed_by_weight_count: &mut u64,
    deduplicated_count: &mut u64,
) {
    for marker in clip.markers.values() {
        let reverse_blocked =
            seg.direction == EventPlaybackDirection::Reverse && !marker.allow_reverse_trigger;
        let weight_ok = track.blend_weight_bps >= marker.min_weight_bps;

        match marker.kind {
            EventMarkerKind::Instant { trigger_tick } => {
                if seg.direction == EventPlaybackDirection::Stationary {
                    continue;
                }
                let hit = trigger_tick >= seg.lo_tick && trigger_tick <= seg.hi_tick;
                if !hit || reverse_blocked {
                    continue;
                }
                if !weight_ok {
                    *suppressed_by_weight_count = suppressed_by_weight_count.saturating_add(1);
                    continue;
                }
                if !track.fired_instant_in_cycle.insert(marker.marker_id) {
                    *deduplicated_count = deduplicated_count.saturating_add(1);
                    continue;
                }
                events.push(TriggeredAnimEvent {
                    track_id,
                    clip_id: track.clip_id,
                    marker_id: marker.marker_id,
                    tag_id: marker.tag_id,
                    payload_code: marker.payload_code,
                    priority: marker.priority,
                    phase: EventTriggerPhase::Instant,
                    direction: seg.direction,
                    cycle_index: seg.cycle_index,
                    trigger_tick,
                    blend_weight_bps: track.blend_weight_bps,
                });
            }
            EventMarkerKind::Window {
                start_tick,
                end_tick,
            } => {
                let was_active = track.active_windows.contains(&marker.marker_id);
                let (touched, inside_after, enter_tick, exit_tick) = match seg.direction {
                    EventPlaybackDirection::Forward => {
                        let inside = seg.end_tick >= start_tick && seg.end_tick < end_tick;
                        let overlap = seg.hi_tick >= start_tick && seg.lo_tick < end_tick;
                        let crossed_nonempty = overlap && (seg.hi_tick > seg.lo_tick || inside);
                        (crossed_nonempty, inside, start_tick, end_tick)
                    }
                    EventPlaybackDirection::Reverse => {
                        let inside = seg.end_tick > start_tick && seg.end_tick <= end_tick;
                        let overlap = seg.hi_tick > start_tick && seg.lo_tick <= end_tick;
                        let crossed_nonempty = overlap && (seg.hi_tick > seg.lo_tick || inside);
                        (crossed_nonempty, inside, end_tick, start_tick)
                    }
                    EventPlaybackDirection::Stationary => {
                        let inside = seg.end_tick >= start_tick && seg.end_tick < end_tick;
                        (inside, inside, seg.end_tick, seg.end_tick)
                    }
                };

                if !weight_ok || reverse_blocked {
                    if touched && !weight_ok {
                        *suppressed_by_weight_count = suppressed_by_weight_count.saturating_add(1);
                    }
                    if was_active {
                        track.active_windows.remove(&marker.marker_id);
                        events.push(TriggeredAnimEvent {
                            track_id,
                            clip_id: track.clip_id,
                            marker_id: marker.marker_id,
                            tag_id: marker.tag_id,
                            payload_code: marker.payload_code,
                            priority: marker.priority,
                            phase: EventTriggerPhase::WindowExit,
                            direction: seg.direction,
                            cycle_index: seg.cycle_index,
                            trigger_tick: seg.end_tick,
                            blend_weight_bps: track.blend_weight_bps,
                        });
                    }
                    continue;
                }

                if touched {
                    if was_active {
                        if inside_after {
                            events.push(TriggeredAnimEvent {
                                track_id,
                                clip_id: track.clip_id,
                                marker_id: marker.marker_id,
                                tag_id: marker.tag_id,
                                payload_code: marker.payload_code,
                                priority: marker.priority,
                                phase: EventTriggerPhase::WindowActive,
                                direction: seg.direction,
                                cycle_index: seg.cycle_index,
                                trigger_tick: seg.end_tick,
                                blend_weight_bps: track.blend_weight_bps,
                            });
                        } else {
                            track.active_windows.remove(&marker.marker_id);
                            events.push(TriggeredAnimEvent {
                                track_id,
                                clip_id: track.clip_id,
                                marker_id: marker.marker_id,
                                tag_id: marker.tag_id,
                                payload_code: marker.payload_code,
                                priority: marker.priority,
                                phase: EventTriggerPhase::WindowExit,
                                direction: seg.direction,
                                cycle_index: seg.cycle_index,
                                trigger_tick: exit_tick,
                                blend_weight_bps: track.blend_weight_bps,
                            });
                        }
                    } else if track.entered_window_in_cycle.insert(marker.marker_id) {
                        events.push(TriggeredAnimEvent {
                            track_id,
                            clip_id: track.clip_id,
                            marker_id: marker.marker_id,
                            tag_id: marker.tag_id,
                            payload_code: marker.payload_code,
                            priority: marker.priority,
                            phase: EventTriggerPhase::WindowEnter,
                            direction: seg.direction,
                            cycle_index: seg.cycle_index,
                            trigger_tick: enter_tick,
                            blend_weight_bps: track.blend_weight_bps,
                        });
                        if inside_after {
                            track.active_windows.insert(marker.marker_id);
                        } else {
                            events.push(TriggeredAnimEvent {
                                track_id,
                                clip_id: track.clip_id,
                                marker_id: marker.marker_id,
                                tag_id: marker.tag_id,
                                payload_code: marker.payload_code,
                                priority: marker.priority,
                                phase: EventTriggerPhase::WindowExit,
                                direction: seg.direction,
                                cycle_index: seg.cycle_index,
                                trigger_tick: exit_tick,
                                blend_weight_bps: track.blend_weight_bps,
                            });
                        }
                    } else {
                        *deduplicated_count = deduplicated_count.saturating_add(1);
                    }
                } else if was_active {
                    track.active_windows.remove(&marker.marker_id);
                    events.push(TriggeredAnimEvent {
                        track_id,
                        clip_id: track.clip_id,
                        marker_id: marker.marker_id,
                        tag_id: marker.tag_id,
                        payload_code: marker.payload_code,
                        priority: marker.priority,
                        phase: EventTriggerPhase::WindowExit,
                        direction: seg.direction,
                        cycle_index: seg.cycle_index,
                        trigger_tick: seg.end_tick,
                        blend_weight_bps: track.blend_weight_bps,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_zero_limits() {
        let bad = EventWindowEvaluatorConfig {
            max_tracks: 0,
            ..Default::default()
        };
        assert!(matches!(
            AnimEventMarkerWindowEvaluator::new(bad),
            Err(EventWindowEvaluatorError::InvalidConfig(_))
        ));
    }

    #[test]
    fn marker_and_weight_validation_rejects_invalid_inputs() {
        let mut eval =
            AnimEventMarkerWindowEvaluator::new(EventWindowEvaluatorConfig::default()).unwrap();
        let clip_id = EventClipId(1);
        assert!(matches!(
            eval.register_clip(EventClipSpec {
                clip_id,
                duration_ticks: 0,
            }),
            Err(EventWindowEvaluatorError::InvalidClipDuration { .. })
        ));
        eval.register_clip(EventClipSpec {
            clip_id,
            duration_ticks: 100,
        })
        .unwrap();

        let bad_window = EventMarkerSpec {
            marker_id: EventMarkerId(1),
            tag_id: EventTagId(10),
            payload_code: 0,
            priority: 0,
            min_weight_bps: 0,
            kind: EventMarkerKind::Window {
                start_tick: 50,
                end_tick: 50,
            },
            allow_reverse_trigger: true,
        };
        assert!(matches!(
            eval.register_marker(clip_id, bad_window),
            Err(EventWindowEvaluatorError::InvalidMarkerRange { .. })
        ));

        let bad_weight = EventMarkerSpec {
            marker_id: EventMarkerId(2),
            tag_id: EventTagId(10),
            payload_code: 0,
            priority: 0,
            min_weight_bps: EVENT_WINDOW_WEIGHT_BPS_SCALE + 1,
            kind: EventMarkerKind::Instant { trigger_tick: 25 },
            allow_reverse_trigger: true,
        };
        assert!(matches!(
            eval.register_marker(clip_id, bad_weight),
            Err(EventWindowEvaluatorError::InvalidWeightBps { .. })
        ));
    }

    #[test]
    fn forward_and_reverse_clamp_boundaries_do_not_duplicate_in_same_cycle() {
        let mut eval =
            AnimEventMarkerWindowEvaluator::new(EventWindowEvaluatorConfig::default()).unwrap();
        let clip_id = EventClipId(1);
        let track_id = EventTrackId(1);
        eval.register_clip(EventClipSpec {
            clip_id,
            duration_ticks: 100,
        })
        .unwrap();
        eval.register_marker(
            clip_id,
            EventMarkerSpec {
                marker_id: EventMarkerId(1),
                tag_id: EventTagId(1),
                payload_code: 10,
                priority: 5,
                min_weight_bps: 5_000,
                kind: EventMarkerKind::Instant { trigger_tick: 0 },
                allow_reverse_trigger: true,
            },
        )
        .unwrap();
        eval.register_marker(
            clip_id,
            EventMarkerSpec {
                marker_id: EventMarkerId(2),
                tag_id: EventTagId(2),
                payload_code: 20,
                priority: 5,
                min_weight_bps: 5_000,
                kind: EventMarkerKind::Instant { trigger_tick: 100 },
                allow_reverse_trigger: true,
            },
        )
        .unwrap();
        eval.register_track(EventTrackConfig {
            track_id,
            clip_id,
            playback_mode: EventPlaybackMode::Clamp,
            initial_tick: 0,
            blend_weight_bps: 10_000,
            enabled: true,
        })
        .unwrap();

        let step1 = eval
            .evaluate_step(&[EventTrackStep {
                track_id,
                delta_ticks: 120,
                blend_weight_bps: 10_000,
                enabled: true,
            }])
            .unwrap();
        assert_eq!(step1.events.len(), 2);
        assert_eq!(step1.events[0].marker_id, EventMarkerId(1));
        assert_eq!(step1.events[1].marker_id, EventMarkerId(2));

        let step2 = eval
            .evaluate_step(&[EventTrackStep {
                track_id,
                delta_ticks: 50,
                blend_weight_bps: 10_000,
                enabled: true,
            }])
            .unwrap();
        assert!(step2.events.is_empty());
        assert_eq!(step2.deduplicated_count, 1);

        let step3 = eval
            .evaluate_step(&[EventTrackStep {
                track_id,
                delta_ticks: -120,
                blend_weight_bps: 10_000,
                enabled: true,
            }])
            .unwrap();
        assert!(step3.events.is_empty());
        assert_eq!(step3.deduplicated_count, 2);
    }
}

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, PieParticipant};

const MAX_CYCLES_PER_STEP: u64 = 10_000;

#[inline]
fn sanitize_non_negative_f32(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_signed_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn canonical_f32_bits(bits: u32) -> u32 {
    sanitize_signed_f32(f32::from_bits(bits)).to_bits()
}

#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnimEventPayload {
    #[default]
    None,
    Tag(String),
    Int(i64),
    FloatBits(u32),
    Vec3Bits([u32; 3]),
    Pairs(Vec<(String, String)>),
}

impl AnimEventPayload {
    #[must_use]
    pub fn tag(value: impl Into<String>) -> Self {
        Self::Tag(value.into())
    }

    #[must_use]
    pub const fn int(value: i64) -> Self {
        Self::Int(value)
    }

    #[must_use]
    pub fn from_f32(value: f32) -> Self {
        Self::FloatBits(sanitize_signed_f32(value).to_bits())
    }

    #[must_use]
    pub fn from_vec3(value: [f32; 3]) -> Self {
        Self::Vec3Bits([
            sanitize_signed_f32(value[0]).to_bits(),
            sanitize_signed_f32(value[1]).to_bits(),
            sanitize_signed_f32(value[2]).to_bits(),
        ])
    }

    #[must_use]
    pub fn pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut entries: Vec<(String, String)> = iter
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Self::Pairs(entries)
    }

    #[must_use]
    pub fn canonicalized(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Tag(tag) => Self::Tag(tag.clone()),
            Self::Int(value) => Self::Int(*value),
            Self::FloatBits(bits) => Self::FloatBits(canonical_f32_bits(*bits)),
            Self::Vec3Bits(bits) => Self::Vec3Bits([
                canonical_f32_bits(bits[0]),
                canonical_f32_bits(bits[1]),
                canonical_f32_bits(bits[2]),
            ]),
            Self::Pairs(entries) => {
                let mut sorted = entries.clone();
                sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                Self::Pairs(sorted)
            }
        }
    }

    #[must_use]
    pub fn as_f32(&self) -> Option<f32> {
        match self {
            Self::FloatBits(bits) => Some(f32::from_bits(canonical_f32_bits(*bits))),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_vec3(&self) -> Option<[f32; 3]> {
        match self {
            Self::Vec3Bits(bits) => Some([
                f32::from_bits(canonical_f32_bits(bits[0])),
                f32::from_bits(canonical_f32_bits(bits[1])),
                f32::from_bits(canonical_f32_bits(bits[2])),
            ]),
            _ => None,
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::None => hasher.write_u32(0),
            Self::Tag(tag) => {
                hasher.write_u32(1);
                hasher.write_str(tag);
            }
            Self::Int(value) => {
                hasher.write_u32(2);
                hasher.write_i64(*value);
            }
            Self::FloatBits(bits) => {
                hasher.write_u32(3);
                hasher.write_u32(canonical_f32_bits(*bits));
            }
            Self::Vec3Bits(bits) => {
                hasher.write_u32(4);
                hasher.write_u32(canonical_f32_bits(bits[0]));
                hasher.write_u32(canonical_f32_bits(bits[1]));
                hasher.write_u32(canonical_f32_bits(bits[2]));
            }
            Self::Pairs(entries) => {
                let mut sorted = entries.clone();
                sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                hasher.write_u32(5);
                hasher.write_u64(sorted.len() as u64);
                for (key, value) in &sorted {
                    hasher.write_str(key);
                    hasher.write_str(value);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotifyEndReason {
    Completed,
    Cancelled,
    Seeked,
    StateExited,
    LoopWrapped,
}

impl NotifyEndReason {
    #[inline]
    const fn hash_tag(self) -> u32 {
        match self {
            Self::Completed => 0,
            Self::Cancelled => 1,
            Self::Seeked => 2,
            Self::StateExited => 3,
            Self::LoopWrapped => 4,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub enum AnimNotifyPhase {
    #[default]
    Instant,
    Begin {
        notify_id: u64,
    },
    Tick {
        notify_id: u64,
        elapsed: f32,
        duration: f32,
        alpha: f32,
    },
    End {
        notify_id: u64,
        reason: NotifyEndReason,
    },
}

impl AnimNotifyPhase {
    #[must_use]
    pub fn canonicalized(self) -> Self {
        match self {
            Self::Instant => Self::Instant,
            Self::Begin { notify_id } => Self::Begin { notify_id },
            Self::Tick {
                notify_id,
                elapsed,
                duration,
                alpha,
            } => Self::Tick {
                notify_id,
                elapsed: sanitize_non_negative_f32(elapsed),
                duration: sanitize_non_negative_f32(duration),
                alpha: sanitize_non_negative_f32(alpha).min(1.0),
            },
            Self::End { notify_id, reason } => Self::End { notify_id, reason },
        }
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Instant => hasher.write_u32(0),
            Self::Begin { notify_id } => {
                hasher.write_u32(1);
                hasher.write_u64(notify_id);
            }
            Self::Tick {
                notify_id,
                elapsed,
                duration,
                alpha,
            } => {
                hasher.write_u32(2);
                hasher.write_u64(notify_id);
                hasher.write_u32(sanitize_non_negative_f32(elapsed).to_bits());
                hasher.write_u32(sanitize_non_negative_f32(duration).to_bits());
                hasher.write_u32(sanitize_non_negative_f32(alpha).min(1.0).to_bits());
            }
            Self::End { notify_id, reason } => {
                hasher.write_u32(3);
                hasher.write_u64(notify_id);
                hasher.write_u32(reason.hash_tag());
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationEvent {
    timestamp_bits: u32,
    pub registration_order: u64,
    pub name: String,
    pub payload: AnimEventPayload,
    pub phase: AnimNotifyPhase,
}

impl AnimationEvent {
    #[must_use]
    pub fn new(time: f32, name: impl Into<String>) -> Self {
        let clean_time = sanitize_non_negative_f32(time);
        Self {
            timestamp_bits: clean_time.to_bits(),
            registration_order: 0,
            name: name.into(),
            payload: AnimEventPayload::None,
            phase: AnimNotifyPhase::Instant,
        }
    }

    #[must_use]
    pub(crate) fn from_raw_parts(
        timestamp_bits: u32,
        registration_order: u64,
        name: String,
        payload: AnimEventPayload,
        phase: AnimNotifyPhase,
    ) -> Self {
        let clean_time = sanitize_non_negative_f32(f32::from_bits(timestamp_bits));
        Self {
            timestamp_bits: clean_time.to_bits(),
            registration_order,
            name,
            payload: payload.canonicalized(),
            phase: phase.canonicalized(),
        }
    }

    #[must_use]
    pub fn with_payload(mut self, payload: AnimEventPayload) -> Self {
        self.payload = payload.canonicalized();
        self
    }

    #[must_use]
    pub fn with_phase(mut self, phase: AnimNotifyPhase) -> Self {
        self.phase = phase.canonicalized();
        self
    }

    #[must_use]
    pub fn time(&self) -> f32 {
        f32::from_bits(self.timestamp_bits)
    }

    #[must_use]
    pub const fn timestamp_bits(&self) -> u32 {
        self.timestamp_bits
    }

    #[must_use]
    pub const fn sort_key(&self) -> (u32, u64) {
        (self.timestamp_bits, self.registration_order)
    }

    pub fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.timestamp_bits);
        hasher.write_u64(self.registration_order);
        hasher.write_str(&self.name);
        self.payload.hash_into(hasher);
        self.phase.hash_into(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimationNotifyState {
    pub notify_id: u64,
    start_time_bits: u32,
    end_time_bits: u32,
    pub name: String,
    pub payload: AnimEventPayload,
}

impl AnimationNotifyState {
    #[must_use]
    pub fn new(notify_id: u64, start_time: f32, end_time: f32, name: impl Into<String>) -> Self {
        let clean_start = sanitize_non_negative_f32(start_time);
        let clean_end = sanitize_non_negative_f32(end_time).max(clean_start);
        Self {
            notify_id,
            start_time_bits: clean_start.to_bits(),
            end_time_bits: clean_end.to_bits(),
            name: name.into(),
            payload: AnimEventPayload::None,
        }
    }

    #[must_use]
    pub fn with_payload(mut self, payload: AnimEventPayload) -> Self {
        self.payload = payload.canonicalized();
        self
    }

    #[must_use]
    pub fn start_time(&self) -> f32 {
        f32::from_bits(self.start_time_bits)
    }

    #[must_use]
    pub fn end_time(&self) -> f32 {
        f32::from_bits(self.end_time_bits)
    }

    #[must_use]
    pub fn duration(&self) -> f32 {
        sanitize_non_negative_f32(self.end_time() - self.start_time())
    }

    fn clamped_to_track(mut self, track_duration: f32) -> Self {
        let dur = sanitize_non_negative_f32(track_duration);
        let start = if dur > 0.0 {
            sanitize_non_negative_f32(self.start_time()).min(dur)
        } else {
            0.0
        };
        let end = if dur > 0.0 {
            sanitize_non_negative_f32(self.end_time())
                .min(dur)
                .max(start)
        } else {
            0.0
        };
        self.start_time_bits = sanitize_non_negative_f32(start).to_bits();
        self.end_time_bits = sanitize_non_negative_f32(end).to_bits();
        self.payload = self.payload.canonicalized();
        self
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.notify_id);
        hasher.write_u32(self.start_time_bits);
        hasher.write_u32(self.end_time_bits);
        hasher.write_str(&self.name);
        self.payload.hash_into(hasher);
    }
}

#[derive(Debug, Clone, PartialEq)]
struct EventTrackPieSnapshot {
    duration_bits: u32,
    events: Vec<AnimationEvent>,
    notify_states: BTreeMap<u64, AnimationNotifyState>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationEventTrack {
    duration: f32,
    events: Vec<AnimationEvent>,
    notify_states: BTreeMap<u64, AnimationNotifyState>,
    pie_snapshot: Option<EventTrackPieSnapshot>,
}

impl AnimationEventTrack {
    #[must_use]
    pub fn new(duration: f32) -> Self {
        Self {
            duration: sanitize_non_negative_f32(duration),
            events: Vec::new(),
            notify_states: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn duration(&self) -> f32 {
        self.duration
    }

    #[must_use]
    pub fn events(&self) -> &[AnimationEvent] {
        &self.events
    }

    #[must_use]
    pub const fn notify_states(&self) -> &BTreeMap<u64, AnimationNotifyState> {
        &self.notify_states
    }

    #[must_use]
    pub fn notify_state(&self, notify_id: u64) -> Option<&AnimationNotifyState> {
        self.notify_states.get(&notify_id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.notify_states.is_empty()
    }

    pub fn add_event(&mut self, mut event: AnimationEvent) -> &mut Self {
        let raw_time = sanitize_non_negative_f32(event.time());
        let clamped = if self.duration > 0.0 {
            raw_time.min(self.duration)
        } else {
            0.0
        };
        let ts_bits = sanitize_non_negative_f32(clamped).to_bits();
        let bucket_order = self
            .events
            .iter()
            .filter(|existing| existing.timestamp_bits == ts_bits)
            .count() as u64;

        event.timestamp_bits = ts_bits;
        event.registration_order = bucket_order;
        event.payload = event.payload.canonicalized();
        event.phase = event.phase.canonicalized();
        self.events.push(event);
        self.events.sort_by_key(AnimationEvent::sort_key);
        self
    }

    pub fn add_notify_state(&mut self, notify: AnimationNotifyState) -> &mut Self {
        let clamped = notify.clamped_to_track(self.duration);
        self.notify_states.insert(clamped.notify_id, clamped);
        self
    }

    pub fn push(&mut self, time: f32, name: impl Into<String>) -> &mut Self {
        self.add_event(AnimationEvent::new(time, name))
    }

    pub fn extend_events<I>(&mut self, iter: I) -> &mut Self
    where
        I: IntoIterator<Item = AnimationEvent>,
    {
        for event in iter {
            self.add_event(event);
        }
        self
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        <Self as PieParticipant>::state_hash(self)
    }

    fn collect_forward(
        &self,
        lower: f32,
        include_lower: bool,
        upper: f32,
        include_upper: bool,
        out: &mut Vec<AnimationEvent>,
    ) {
        let lower_bits = sanitize_non_negative_f32(lower).to_bits();
        let upper_bits = sanitize_non_negative_f32(upper).to_bits();
        if lower_bits > upper_bits {
            return;
        }
        if lower_bits == upper_bits && !(include_lower && include_upper) {
            return;
        }
        for event in &self.events {
            let ts = event.timestamp_bits;
            let after_lower = if include_lower {
                ts >= lower_bits
            } else {
                ts > lower_bits
            };
            let before_upper = if include_upper {
                ts <= upper_bits
            } else {
                ts < upper_bits
            };
            if after_lower && before_upper {
                out.push(event.clone());
            }
        }
    }

    fn collect_backward(
        &self,
        lower: f32,
        include_lower: bool,
        upper: f32,
        include_upper: bool,
        out: &mut Vec<AnimationEvent>,
    ) {
        let lower_bits = sanitize_non_negative_f32(lower).to_bits();
        let upper_bits = sanitize_non_negative_f32(upper).to_bits();
        if lower_bits > upper_bits {
            return;
        }
        if lower_bits == upper_bits && !(include_lower && include_upper) {
            return;
        }
        let start_len = out.len();
        for event in &self.events {
            let ts = event.timestamp_bits;
            let after_lower = if include_lower {
                ts >= lower_bits
            } else {
                ts > lower_bits
            };
            let before_upper = if include_upper {
                ts <= upper_bits
            } else {
                ts < upper_bits
            };
            if after_lower && before_upper {
                out.push(event.clone());
            }
        }
        out[start_len..].sort_by(|a, b| {
            b.timestamp_bits
                .cmp(&a.timestamp_bits)
                .then_with(|| a.registration_order.cmp(&b.registration_order))
        });
    }
}

impl PieParticipant for AnimationEventTrack {
    fn participant_name(&self) -> &'static str {
        "animation_event_track"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EventTrackPieSnapshot {
            duration_bits: sanitize_non_negative_f32(self.duration).to_bits(),
            events: self.events.clone(),
            notify_states: self.notify_states.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.events.clear();
        self.notify_states.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.duration = f32::from_bits(snapshot.duration_bits);
            self.events = snapshot.events;
            self.notify_states = snapshot.notify_states;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(sanitize_non_negative_f32(self.duration).to_bits());
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            event.hash_into(&mut hasher);
        }
        hasher.write_u64(self.notify_states.len() as u64);
        for notify in self.notify_states.values() {
            notify.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EventTriggerCursorRawParts {
    pub current_time_bits: u32,
    pub looping: bool,
    pub start_boundary_pending: bool,
    pub end_boundary_pending: bool,
    pub zero_duration_fired: bool,
    pub total_triggered_count: u64,
    pub wrap_count: u64,
    pub active_notifies: BTreeSet<u64>,
    pub last_fired: Vec<AnimationEvent>,
}

#[derive(Debug, Clone, PartialEq)]
struct EventCursorPieSnapshot {
    current_time_bits: u32,
    looping: bool,
    start_boundary_pending: bool,
    end_boundary_pending: bool,
    zero_duration_fired: bool,
    total_triggered_count: u64,
    wrap_count: u64,
    active_notifies: BTreeSet<u64>,
    last_fired: Vec<AnimationEvent>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventTriggerCursor {
    current_time: f32,
    looping: bool,
    start_boundary_pending: bool,
    end_boundary_pending: bool,
    zero_duration_fired: bool,
    total_triggered_count: u64,
    wrap_count: u64,
    active_notifies: BTreeSet<u64>,
    last_fired: Vec<AnimationEvent>,
    pie_snapshot: Option<EventCursorPieSnapshot>,
}

impl Default for EventTriggerCursor {
    fn default() -> Self {
        Self::new(false)
    }
}

impl EventTriggerCursor {
    #[must_use]
    pub fn new(looping: bool) -> Self {
        Self {
            current_time: 0.0,
            looping,
            start_boundary_pending: true,
            end_boundary_pending: false,
            zero_duration_fired: false,
            total_triggered_count: 0,
            wrap_count: 0,
            active_notifies: BTreeSet::new(),
            last_fired: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub(crate) fn raw_parts(&self) -> EventTriggerCursorRawParts {
        EventTriggerCursorRawParts {
            current_time_bits: sanitize_non_negative_f32(self.current_time).to_bits(),
            looping: self.looping,
            start_boundary_pending: self.start_boundary_pending,
            end_boundary_pending: self.end_boundary_pending,
            zero_duration_fired: self.zero_duration_fired,
            total_triggered_count: self.total_triggered_count,
            wrap_count: self.wrap_count,
            active_notifies: self.active_notifies.clone(),
            last_fired: self.last_fired.clone(),
        }
    }

    pub(crate) fn restore_raw_parts(&mut self, parts: EventTriggerCursorRawParts) {
        self.current_time = sanitize_non_negative_f32(f32::from_bits(parts.current_time_bits));
        self.looping = parts.looping;
        self.start_boundary_pending = parts.start_boundary_pending;
        self.end_boundary_pending = parts.end_boundary_pending;
        self.zero_duration_fired = parts.zero_duration_fired;
        self.total_triggered_count = parts.total_triggered_count;
        self.wrap_count = parts.wrap_count;
        self.active_notifies = parts.active_notifies;
        self.last_fired = parts.last_fired;
    }

    #[must_use]
    pub const fn current_time(&self) -> f32 {
        self.current_time
    }

    #[must_use]
    pub const fn is_looping(&self) -> bool {
        self.looping
    }

    pub fn set_looping(&mut self, looping: bool) {
        self.looping = looping;
    }

    #[must_use]
    pub const fn total_triggered_count(&self) -> u64 {
        self.total_triggered_count
    }

    #[must_use]
    pub const fn wrap_count(&self) -> u64 {
        self.wrap_count
    }

    #[must_use]
    pub const fn active_notifies(&self) -> &BTreeSet<u64> {
        &self.active_notifies
    }

    #[must_use]
    pub fn last_fired(&self) -> &[AnimationEvent] {
        &self.last_fired
    }

    pub fn flush_active_notifies_into(
        &mut self,
        track: &AnimationEventTrack,
        reason: NotifyEndReason,
        out: &mut Vec<AnimationEvent>,
    ) {
        out.clear();
        self.drain_active_notifies(track, self.current_time, reason, out);
        if !out.is_empty() {
            self.record_fired(out);
        }
    }

    pub fn flush_active_notifies(
        &mut self,
        track: &AnimationEventTrack,
        reason: NotifyEndReason,
    ) -> Vec<AnimationEvent> {
        let mut ended = Vec::new();
        self.flush_active_notifies_into(track, reason, &mut ended);
        ended
    }

    pub fn notify_state_exited_into(
        &mut self,
        track: &AnimationEventTrack,
        out: &mut Vec<AnimationEvent>,
    ) {
        self.flush_active_notifies_into(track, NotifyEndReason::StateExited, out);
    }

    pub fn notify_state_exited(&mut self, track: &AnimationEventTrack) -> Vec<AnimationEvent> {
        self.flush_active_notifies(track, NotifyEndReason::StateExited)
    }

    pub fn reset_pie_state_collecting(
        &mut self,
        track: &AnimationEventTrack,
    ) -> Vec<AnimationEvent> {
        let mut ended = Vec::new();
        self.drain_active_notifies(
            track,
            self.current_time,
            NotifyEndReason::Cancelled,
            &mut ended,
        );
        <Self as PieParticipant>::reset_pie_state(self);
        ended
    }

    pub fn seek(&mut self, track: &AnimationEventTrack, target_time: f32) -> Vec<AnimationEvent> {
        let mut ended = Vec::new();
        self.drain_active_notifies(
            track,
            self.current_time,
            NotifyEndReason::Seeked,
            &mut ended,
        );

        let duration = track.duration();
        let clean = sanitize_non_negative_f32(target_time);
        let clamped = if duration > 0.0 {
            clean.min(duration)
        } else {
            0.0
        };
        self.current_time = sanitize_non_negative_f32(clamped);
        self.start_boundary_pending = self.current_time == 0.0;
        self.end_boundary_pending = duration > 0.0 && self.current_time == duration;
        self.zero_duration_fired = false;
        if ended.is_empty() {
            self.last_fired.clear();
        } else {
            self.record_fired(&ended);
        }
        ended
    }

    pub fn advance_into(
        &mut self,
        track: &AnimationEventTrack,
        delta_seconds: f32,
        out: &mut Vec<AnimationEvent>,
    ) {
        out.clear();
        let delta = sanitize_signed_f32(delta_seconds);

        if delta == 0.0 {
            self.last_fired.clear();
            return;
        }

        let duration = track.duration();
        if duration <= 0.0 {
            self.current_time = 0.0;
            if !self.zero_duration_fired {
                if delta > 0.0 {
                    track.collect_forward(0.0, true, 0.0, true, out);
                } else {
                    track.collect_backward(0.0, true, 0.0, true, out);
                }
                for notify in track.notify_states.values() {
                    out.push(Self::make_notify_event(
                        0.0,
                        notify,
                        AnimNotifyPhase::Begin {
                            notify_id: notify.notify_id,
                        },
                    ));
                    out.push(Self::make_notify_event(
                        0.0,
                        notify,
                        AnimNotifyPhase::End {
                            notify_id: notify.notify_id,
                            reason: NotifyEndReason::Completed,
                        },
                    ));
                }
                self.zero_duration_fired = true;
            }
            self.record_fired(out);
            return;
        }

        self.current_time = sanitize_non_negative_f32(self.current_time).min(duration);

        if delta > 0.0 {
            self.advance_forward(track, duration, f64::from(delta), out);
        } else {
            self.advance_backward(track, duration, f64::from(-delta), out);
        }

        self.record_fired(out);
    }

    pub fn advance(
        &mut self,
        track: &AnimationEventTrack,
        delta_seconds: f32,
    ) -> Vec<AnimationEvent> {
        let mut fired = Vec::new();
        self.advance_into(track, delta_seconds, &mut fired);
        fired
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        <Self as PieParticipant>::state_hash(self)
    }

    fn make_notify_event(
        time: f32,
        notify: &AnimationNotifyState,
        phase: AnimNotifyPhase,
    ) -> AnimationEvent {
        AnimationEvent::new(time, notify.name.clone())
            .with_payload(notify.payload.clone())
            .with_phase(phase)
    }

    fn drain_active_notifies(
        &mut self,
        track: &AnimationEventTrack,
        time: f32,
        reason: NotifyEndReason,
        out: &mut Vec<AnimationEvent>,
    ) {
        if self.active_notifies.is_empty() {
            return;
        }
        let active = std::mem::take(&mut self.active_notifies);
        let clean_time = sanitize_non_negative_f32(time);
        for notify_id in active {
            let (name, payload) = match track.notify_states.get(&notify_id) {
                Some(ns) => (ns.name.clone(), ns.payload.clone()),
                None => (String::new(), AnimEventPayload::None),
            };
            out.push(
                AnimationEvent::new(clean_time, name)
                    .with_payload(payload)
                    .with_phase(AnimNotifyPhase::End { notify_id, reason }),
            );
        }
    }

    fn step_notifies_forward(
        &mut self,
        track: &AnimationEventTrack,
        prev: f32,
        include_lower: bool,
        next: f32,
        loop_wrap_duration: Option<f32>,
        out: &mut Vec<AnimationEvent>,
    ) {
        let clean_prev = sanitize_non_negative_f32(prev);
        let clean_next = sanitize_non_negative_f32(next);
        if clean_prev > clean_next {
            return;
        }
        if clean_prev == clean_next && !include_lower {
            if loop_wrap_duration.is_some() {
                self.drain_active_notifies(track, clean_next, NotifyEndReason::LoopWrapped, out);
            }
            return;
        }

        for (&notify_id, ns) in &track.notify_states {
            let start = ns.start_time();
            let end = ns.end_time();
            let span_dur = ns.duration();

            if self.active_notifies.contains(&notify_id) {
                if clean_next >= end {
                    self.active_notifies.remove(&notify_id);
                    let reason = match loop_wrap_duration {
                        Some(duration) if end >= duration => NotifyEndReason::LoopWrapped,
                        _ => NotifyEndReason::Completed,
                    };
                    out.push(Self::make_notify_event(
                        end,
                        ns,
                        AnimNotifyPhase::End { notify_id, reason },
                    ));
                } else {
                    let elapsed = sanitize_non_negative_f32(clean_next - start).min(span_dur);
                    let alpha = if span_dur > 0.0 {
                        (elapsed / span_dur).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    out.push(Self::make_notify_event(
                        clean_next,
                        ns,
                        AnimNotifyPhase::Tick {
                            notify_id,
                            elapsed,
                            duration: span_dur,
                            alpha,
                        },
                    ));
                }
            } else {
                let entered = (clean_prev < start || (include_lower && clean_prev == start))
                    && clean_next >= start;
                if !entered {
                    continue;
                }
                out.push(Self::make_notify_event(
                    start,
                    ns,
                    AnimNotifyPhase::Begin { notify_id },
                ));
                if clean_next >= end || span_dur <= 0.0 {
                    let reason = match loop_wrap_duration {
                        Some(duration) if end >= duration => NotifyEndReason::LoopWrapped,
                        _ => NotifyEndReason::Completed,
                    };
                    out.push(Self::make_notify_event(
                        end,
                        ns,
                        AnimNotifyPhase::End { notify_id, reason },
                    ));
                } else {
                    self.active_notifies.insert(notify_id);
                    if clean_next > start {
                        let elapsed = sanitize_non_negative_f32(clean_next - start).min(span_dur);
                        let alpha = (elapsed / span_dur).clamp(0.0, 1.0);
                        out.push(Self::make_notify_event(
                            clean_next,
                            ns,
                            AnimNotifyPhase::Tick {
                                notify_id,
                                elapsed,
                                duration: span_dur,
                                alpha,
                            },
                        ));
                    }
                }
            }
        }

        if loop_wrap_duration.is_some() {
            self.drain_active_notifies(track, clean_next, NotifyEndReason::LoopWrapped, out);
        }
    }

    fn step_notifies_backward(
        &mut self,
        track: &AnimationEventTrack,
        next: f32,
        prev: f32,
        include_upper: bool,
        at_loop_wrap: bool,
        out: &mut Vec<AnimationEvent>,
    ) {
        let clean_next = sanitize_non_negative_f32(next);
        let clean_prev = sanitize_non_negative_f32(prev);
        if clean_next > clean_prev {
            return;
        }
        if clean_next == clean_prev && !include_upper {
            if at_loop_wrap {
                self.drain_active_notifies(track, clean_next, NotifyEndReason::LoopWrapped, out);
            }
            return;
        }

        for (&notify_id, ns) in &track.notify_states {
            let start = ns.start_time();
            let end = ns.end_time();
            let span_dur = ns.duration();

            if self.active_notifies.contains(&notify_id) {
                if clean_next <= start {
                    self.active_notifies.remove(&notify_id);
                    let reason = if at_loop_wrap && start <= 0.0 {
                        NotifyEndReason::LoopWrapped
                    } else {
                        NotifyEndReason::Completed
                    };
                    out.push(Self::make_notify_event(
                        start,
                        ns,
                        AnimNotifyPhase::End { notify_id, reason },
                    ));
                } else {
                    let elapsed = sanitize_non_negative_f32(clean_next - start).min(span_dur);
                    let alpha = if span_dur > 0.0 {
                        (elapsed / span_dur).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    out.push(Self::make_notify_event(
                        clean_next,
                        ns,
                        AnimNotifyPhase::Tick {
                            notify_id,
                            elapsed,
                            duration: span_dur,
                            alpha,
                        },
                    ));
                }
            } else {
                let entered =
                    (clean_prev > end || (include_upper && clean_prev == end)) && clean_next <= end;
                if !entered {
                    continue;
                }
                out.push(Self::make_notify_event(
                    end,
                    ns,
                    AnimNotifyPhase::Begin { notify_id },
                ));
                if clean_next <= start || span_dur <= 0.0 {
                    let reason = if at_loop_wrap && start <= 0.0 {
                        NotifyEndReason::LoopWrapped
                    } else {
                        NotifyEndReason::Completed
                    };
                    out.push(Self::make_notify_event(
                        start,
                        ns,
                        AnimNotifyPhase::End { notify_id, reason },
                    ));
                } else {
                    self.active_notifies.insert(notify_id);
                    if clean_next < end {
                        let elapsed = sanitize_non_negative_f32(clean_next - start).min(span_dur);
                        let alpha = (elapsed / span_dur).clamp(0.0, 1.0);
                        out.push(Self::make_notify_event(
                            clean_next,
                            ns,
                            AnimNotifyPhase::Tick {
                                notify_id,
                                elapsed,
                                duration: span_dur,
                                alpha,
                            },
                        ));
                    }
                }
            }
        }

        if at_loop_wrap {
            self.drain_active_notifies(track, clean_next, NotifyEndReason::LoopWrapped, out);
        }
    }

    fn record_fired(&mut self, fired: &[AnimationEvent]) {
        self.total_triggered_count = self
            .total_triggered_count
            .saturating_add(fired.len() as u64);
        self.last_fired.clear();
        self.last_fired.extend(fired.iter().cloned());
    }

    fn advance_forward(
        &mut self,
        track: &AnimationEventTrack,
        duration: f32,
        delta: f64,
        out: &mut Vec<AnimationEvent>,
    ) {
        let dur = f64::from(duration);
        if !self.looping {
            let prev = self.current_time;
            if prev >= duration && !self.start_boundary_pending {
                self.current_time = duration;
                self.end_boundary_pending = false;
                return;
            }
            let next = (f64::from(prev) + delta).min(dur) as f32;
            let include_lower = self.start_boundary_pending && prev == 0.0;
            track.collect_forward(prev, include_lower, next, true, out);
            self.step_notifies_forward(track, prev, include_lower, next, None, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        let mut prev = f64::from(self.current_time);
        let mut include_start = self.start_boundary_pending && self.current_time == 0.0;
        if prev >= dur {
            prev = 0.0;
            include_start = true;
        }

        let snap_eps = 1e-5_f64 * dur.max(1.0);
        let mut raw_next = prev + delta;
        if raw_next < dur && delta > snap_eps * 2.0 && (dur - raw_next) <= snap_eps {
            raw_next = dur;
        }

        if raw_next < dur {
            let next = raw_next as f32;
            track.collect_forward(prev as f32, include_start, next, true, out);
            self.step_notifies_forward(track, prev as f32, include_start, next, None, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        track.collect_forward(prev as f32, include_start, duration, true, out);
        self.step_notifies_forward(
            track,
            prev as f32,
            include_start,
            duration,
            Some(duration),
            out,
        );

        let raw_cycles = (raw_next / dur).floor();
        let mut cycles_crossed = if raw_cycles.is_finite() && raw_cycles >= 1.0 {
            (raw_cycles as u64).min(MAX_CYCLES_PER_STEP)
        } else {
            1
        };
        let mut rem = (raw_next - (cycles_crossed as f64) * dur).clamp(0.0, dur);
        if delta > snap_eps * 2.0 {
            if rem <= snap_eps {
                rem = 0.0;
            } else if (dur - rem) <= snap_eps {
                cycles_crossed = cycles_crossed.saturating_add(1).min(MAX_CYCLES_PER_STEP);
                rem = 0.0;
            }
        }
        self.wrap_count = self.wrap_count.saturating_add(cycles_crossed);

        let full_middle_cycles = cycles_crossed.saturating_sub(1);
        for _ in 0..full_middle_cycles {
            track.collect_forward(0.0, true, duration, true, out);
            self.step_notifies_forward(track, 0.0, true, duration, Some(duration), out);
        }

        if rem > 0.0 {
            let next = rem as f32;
            track.collect_forward(0.0, true, next, true, out);
            self.step_notifies_forward(track, 0.0, true, next, None, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
        } else {
            self.current_time = 0.0;
            self.start_boundary_pending = true;
            self.end_boundary_pending = false;
        }
    }

    fn advance_backward(
        &mut self,
        track: &AnimationEventTrack,
        duration: f32,
        abs_delta: f64,
        out: &mut Vec<AnimationEvent>,
    ) {
        let dur = f64::from(duration);
        if !self.looping {
            let prev = self.current_time;
            if prev <= 0.0 && !self.end_boundary_pending {
                self.current_time = 0.0;
                self.start_boundary_pending = false;
                return;
            }
            let next = (f64::from(prev) - abs_delta).max(0.0) as f32;
            let include_upper = self.end_boundary_pending && prev == duration;
            track.collect_backward(next, true, prev, include_upper, out);
            self.step_notifies_backward(track, next, prev, include_upper, false, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        let mut prev = f64::from(self.current_time);
        let mut include_end = self.end_boundary_pending && self.current_time == duration;
        if prev <= 0.0 {
            prev = dur;
            include_end = true;
        }

        if abs_delta < prev {
            let next = (prev - abs_delta) as f32;
            track.collect_backward(next, true, prev as f32, include_end, out);
            self.step_notifies_backward(track, next, prev as f32, include_end, false, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        track.collect_backward(0.0, true, prev as f32, include_end, out);
        self.step_notifies_backward(track, 0.0, prev as f32, include_end, true, out);
        let excess = (abs_delta - prev).max(0.0);

        if excess == 0.0 {
            self.wrap_count = self.wrap_count.saturating_add(1);
            self.current_time = duration;
            self.start_boundary_pending = false;
            self.end_boundary_pending = true;
            return;
        }

        let raw_full = (excess / dur).floor();
        let full_cycles = if raw_full.is_finite() && raw_full >= 0.0 {
            (raw_full as u64).min(MAX_CYCLES_PER_STEP)
        } else {
            0
        };
        let rem = (excess - (full_cycles as f64) * dur).clamp(0.0, dur);
        self.wrap_count = self
            .wrap_count
            .saturating_add(full_cycles.saturating_add(1));

        for _ in 0..full_cycles {
            track.collect_backward(0.0, true, duration, true, out);
            self.step_notifies_backward(track, 0.0, duration, true, true, out);
        }

        if rem > 0.0 {
            let next = (dur - rem).clamp(0.0, dur) as f32;
            track.collect_backward(next, true, duration, true, out);
            self.step_notifies_backward(track, next, duration, true, false, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
        } else {
            self.current_time = duration;
            self.start_boundary_pending = false;
            self.end_boundary_pending = true;
        }
    }
}

impl PieParticipant for EventTriggerCursor {
    fn participant_name(&self) -> &'static str {
        "animation_event_trigger_cursor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EventCursorPieSnapshot {
            current_time_bits: sanitize_non_negative_f32(self.current_time).to_bits(),
            looping: self.looping,
            start_boundary_pending: self.start_boundary_pending,
            end_boundary_pending: self.end_boundary_pending,
            zero_duration_fired: self.zero_duration_fired,
            total_triggered_count: self.total_triggered_count,
            wrap_count: self.wrap_count,
            active_notifies: self.active_notifies.clone(),
            last_fired: self.last_fired.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.current_time = 0.0;
        self.start_boundary_pending = true;
        self.end_boundary_pending = false;
        self.zero_duration_fired = false;
        self.total_triggered_count = 0;
        self.wrap_count = 0;
        self.active_notifies.clear();
        self.last_fired.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_time = f32::from_bits(snapshot.current_time_bits);
            self.looping = snapshot.looping;
            self.start_boundary_pending = snapshot.start_boundary_pending;
            self.end_boundary_pending = snapshot.end_boundary_pending;
            self.zero_duration_fired = snapshot.zero_duration_fired;
            self.total_triggered_count = snapshot.total_triggered_count;
            self.wrap_count = snapshot.wrap_count;
            self.active_notifies = snapshot.active_notifies;
            self.last_fired = snapshot.last_fired;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(sanitize_non_negative_f32(self.current_time).to_bits());
        hasher.write_bool(self.looping);
        hasher.write_bool(self.start_boundary_pending);
        hasher.write_bool(self.end_boundary_pending);
        hasher.write_bool(self.zero_duration_fired);
        hasher.write_u64(self.total_triggered_count);
        hasher.write_u64(self.wrap_count);
        hasher.write_u64(self.active_notifies.len() as u64);
        for &notify_id in &self.active_notifies {
            hasher.write_u64(notify_id);
        }
        hasher.write_u64(self.last_fired.len() as u64);
        for event in &self.last_fired {
            event.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;

    use super::{
        AnimEventPayload, AnimNotifyPhase, AnimationEvent, AnimationEventTrack,
        AnimationNotifyState, EventTriggerCursor, NotifyEndReason,
    };

    #[test]
    fn sanitize_non_finite_timestamps_and_deltas_without_panic() {
        let mut track = AnimationEventTrack::new(f32::NAN);
        assert_eq!(track.duration(), 0.0);
        track.add_event(AnimationEvent::new(f32::INFINITY, "inf_ev"));
        track.add_event(AnimationEvent::new(-0.0, "neg_zero_ev"));

        let mut cursor = EventTriggerCursor::new(true);
        assert!(cursor.advance(&track, f32::NAN).is_empty());
        assert!(cursor.advance(&track, f32::INFINITY).is_empty());
        assert!(cursor.advance(&track, -0.0).is_empty());
        let fired = cursor.advance(&track, 0.1);
        assert_eq!(fired.len(), 2);
        assert_eq!(fired[0].name, "inf_ev");
        assert_eq!(fired[1].name, "neg_zero_ev");
        assert_eq!(fired[0].timestamp_bits(), 0.0_f32.to_bits());
        assert_eq!(fired[1].timestamp_bits(), 0.0_f32.to_bits());
    }

    #[test]
    fn payload_canonicalization_normalizes_nan_neg_zero_and_pairs_order() {
        let p_nan = AnimEventPayload::from_f32(f32::NAN);
        let p_neg_zero = AnimEventPayload::from_f32(-0.0);
        let p_pos_zero = AnimEventPayload::from_f32(0.0);
        assert_eq!(p_nan, p_pos_zero);
        assert_eq!(p_neg_zero, p_pos_zero);

        let pairs_a = AnimEventPayload::pairs([("z", "1"), ("a", "2"), ("m", "3")]);
        let pairs_b = AnimEventPayload::pairs([("m", "3"), ("z", "1"), ("a", "2")]);
        assert_eq!(pairs_a, pairs_b);

        let mut track_a = AnimationEventTrack::new(1.0);
        track_a.add_event(AnimationEvent::new(0.2, "hit").with_payload(pairs_a));
        let mut track_b = AnimationEventTrack::new(1.0);
        track_b.add_event(AnimationEvent::new(0.2, "hit").with_payload(pairs_b));
        assert_eq!(track_a.blake3_hash(), track_b.blake3_hash());
    }

    #[test]
    fn notify_state_begin_tick_end_and_seek_cancel_pairing() {
        let mut track = AnimationEventTrack::new(1.0);
        track
            .add_notify_state(
                AnimationNotifyState::new(20, 0.2, 0.8, "hitbox")
                    .with_payload(AnimEventPayload::tag("sword")),
            )
            .add_notify_state(
                AnimationNotifyState::new(10, 0.1, 0.9, "vfx")
                    .with_payload(AnimEventPayload::int(7)),
            );

        let mut cursor = EventTriggerCursor::new(false);
        let f1 = cursor.advance(&track, 0.3);
        assert_eq!(cursor.active_notifies().len(), 2);
        assert!(
            f1.iter()
                .any(|e| matches!(e.phase, AnimNotifyPhase::Begin { notify_id: 10 }))
        );
        assert!(
            f1.iter()
                .any(|e| matches!(e.phase, AnimNotifyPhase::Begin { notify_id: 20 }))
        );

        let seek_ends = cursor.seek(&track, 0.0);
        assert_eq!(seek_ends.len(), 2);
        assert_eq!(
            seek_ends[0].phase,
            AnimNotifyPhase::End {
                notify_id: 10,
                reason: NotifyEndReason::Seeked
            }
        );
        assert_eq!(
            seek_ends[1].phase,
            AnimNotifyPhase::End {
                notify_id: 20,
                reason: NotifyEndReason::Seeked
            }
        );
        assert!(cursor.active_notifies().is_empty());
    }

    #[test]
    fn pie_roundtrip_restores_cursor_and_track_hash() {
        let mut track = AnimationEventTrack::new(1.0);
        track.push(0.25, "step_a").push(0.75, "step_b");
        let mut cursor = EventTriggerCursor::new(true);
        let _ = cursor.seek(&track, 0.25);

        let track_before = track.state_hash();
        let cursor_before = cursor.state_hash();

        track.capture_pie_snapshot();
        cursor.capture_pie_snapshot();

        track.push(0.5, "transient");
        let _ = cursor.advance(&track, 2.5);
        assert_ne!(track.state_hash(), track_before);
        assert_ne!(cursor.state_hash(), cursor_before);

        track.reset_pie_state();
        cursor.reset_pie_state();
        assert!(track.is_empty());
        assert_eq!(cursor.total_triggered_count(), 0);

        track.restore_pie_snapshot();
        cursor.restore_pie_snapshot();
        assert_eq!(track.state_hash(), track_before);
        assert_eq!(cursor.state_hash(), cursor_before);
    }
}

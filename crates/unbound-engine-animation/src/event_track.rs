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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimationEvent {
    timestamp_bits: u32,
    pub registration_order: u64,
    pub name: String,
    pub payload: Option<String>,
}

impl AnimationEvent {
    #[must_use]
    pub fn new(time: f32, name: impl Into<String>) -> Self {
        let clean_time = sanitize_non_negative_f32(time);
        Self {
            timestamp_bits: clean_time.to_bits(),
            registration_order: 0,
            name: name.into(),
            payload: None,
        }
    }

    #[must_use]
    pub fn with_payload(mut self, payload: impl Into<String>) -> Self {
        self.payload = Some(payload.into());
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

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.timestamp_bits);
        hasher.write_u64(self.registration_order);
        hasher.write_str(&self.name);
        match &self.payload {
            Some(p) => {
                hasher.write_bool(true);
                hasher.write_str(p);
            }
            None => hasher.write_bool(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventTrackPieSnapshot {
    duration_bits: u32,
    events: Vec<AnimationEvent>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimationEventTrack {
    duration: f32,
    events: Vec<AnimationEvent>,
    pie_snapshot: Option<EventTrackPieSnapshot>,
}

impl AnimationEventTrack {
    #[must_use]
    pub fn new(duration: f32) -> Self {
        Self {
            duration: sanitize_non_negative_f32(duration),
            events: Vec::new(),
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
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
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
        self.events.push(event);
        self.events.sort_by_key(AnimationEvent::sort_key);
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
        });
    }

    fn reset_pie_state(&mut self) {
        self.events.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.duration = f32::from_bits(snapshot.duration_bits);
            self.events = snapshot.events;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(sanitize_non_negative_f32(self.duration).to_bits());
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            event.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventCursorPieSnapshot {
    current_time_bits: u32,
    looping: bool,
    start_boundary_pending: bool,
    end_boundary_pending: bool,
    zero_duration_fired: bool,
    total_triggered_count: u64,
    wrap_count: u64,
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
            last_fired: Vec::new(),
            pie_snapshot: None,
        }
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
    pub fn last_fired(&self) -> &[AnimationEvent] {
        &self.last_fired
    }

    pub fn seek(&mut self, track: &AnimationEventTrack, target_time: f32) {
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
        self.last_fired.clear();
    }

    pub fn advance(
        &mut self,
        track: &AnimationEventTrack,
        delta_seconds: f32,
    ) -> Vec<AnimationEvent> {
        let delta = sanitize_signed_f32(delta_seconds);
        let mut fired = Vec::new();

        if delta == 0.0 {
            self.last_fired.clear();
            return fired;
        }

        let duration = track.duration();
        if duration <= 0.0 {
            self.current_time = 0.0;
            if !self.zero_duration_fired {
                if delta > 0.0 {
                    track.collect_forward(0.0, true, 0.0, true, &mut fired);
                } else {
                    track.collect_backward(0.0, true, 0.0, true, &mut fired);
                }
                self.zero_duration_fired = true;
            }
            self.record_fired(&fired);
            return fired;
        }

        self.current_time = sanitize_non_negative_f32(self.current_time).min(duration);

        if delta > 0.0 {
            self.advance_forward(track, duration, f64::from(delta), &mut fired);
        } else {
            self.advance_backward(track, duration, f64::from(-delta), &mut fired);
        }

        self.record_fired(&fired);
        fired
    }

    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        <Self as PieParticipant>::state_hash(self)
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

        let raw_next = prev + delta;
        if raw_next < dur {
            let next = raw_next as f32;
            track.collect_forward(prev as f32, include_start, next, true, out);
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        track.collect_forward(prev as f32, include_start, duration, true, out);

        let raw_cycles = (raw_next / dur).floor();
        let cycles_crossed = if raw_cycles.is_finite() && raw_cycles >= 1.0 {
            (raw_cycles as u64).min(MAX_CYCLES_PER_STEP)
        } else {
            1
        };
        let rem = (raw_next - (cycles_crossed as f64) * dur).clamp(0.0, dur);
        self.wrap_count = self.wrap_count.saturating_add(cycles_crossed);

        let full_middle_cycles = cycles_crossed.saturating_sub(1);
        for _ in 0..full_middle_cycles {
            track.collect_forward(0.0, true, duration, true, out);
        }

        if rem > 0.0 {
            let next = rem as f32;
            track.collect_forward(0.0, true, next, true, out);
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
            self.current_time = sanitize_non_negative_f32(next).min(duration);
            self.start_boundary_pending = false;
            self.end_boundary_pending = false;
            return;
        }

        track.collect_backward(0.0, true, prev as f32, include_end, out);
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
        }

        if rem > 0.0 {
            let next = (dur - rem).clamp(0.0, dur) as f32;
            track.collect_backward(next, true, duration, true, out);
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

    use super::{AnimationEvent, AnimationEventTrack, EventTriggerCursor};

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
    fn pie_roundtrip_restores_cursor_and_track_hash() {
        let mut track = AnimationEventTrack::new(1.0);
        track.push(0.25, "step_a").push(0.75, "step_b");
        let mut cursor = EventTriggerCursor::new(true);
        cursor.seek(&track, 0.25);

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

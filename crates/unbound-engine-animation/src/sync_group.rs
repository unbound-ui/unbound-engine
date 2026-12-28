use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::f32::consts::TAU;

use unbound_engine_core::Blake3Hasher;

const PHASE_EPS: f32 = 1e-6;
const WEIGHT_EPS: f32 = 1e-6;
const MIN_DURATION_SEC: f32 = 1e-6;
const CIRCULAR_NORM_EPS: f32 = 1e-5;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncMemberId(pub u64);

impl SyncMemberId {
    #[inline]
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SyncMode {
    #[default]
    LeaderDriven,
    WeightedAveragePhase,
    MarkerAligned,
}

impl SyncMode {
    #[inline]
    #[must_use]
    pub const fn hash_tag(self) -> u32 {
        match self {
            Self::LeaderDriven => 0,
            Self::WeightedAveragePhase => 1,
            Self::MarkerAligned => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SyncMarkerKind {
    LeftFootDown,
    RightFootDown,
    LeftFootUp,
    RightFootUp,
    Contact,
    Apex,
    Custom(String),
}

impl SyncMarkerKind {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::LeftFootDown => "LeftFootDown",
            Self::RightFootDown => "RightFootDown",
            Self::LeftFootUp => "LeftFootUp",
            Self::RightFootUp => "RightFootUp",
            Self::Contact => "Contact",
            Self::Apex => "Apex",
            Self::Custom(name) => name.as_str(),
        }
    }

    #[must_use]
    pub fn from_name(name: impl Into<String>) -> Self {
        let name = name.into();
        match name.as_str() {
            "LeftFootDown" => Self::LeftFootDown,
            "RightFootDown" => Self::RightFootDown,
            "LeftFootUp" => Self::LeftFootUp,
            "RightFootUp" => Self::RightFootUp,
            "Contact" => Self::Contact,
            "Apex" => Self::Apex,
            _ => Self::Custom(name),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncMarker {
    pub kind: SyncMarkerKind,
    pub phase: f32,
}

impl SyncMarker {
    #[must_use]
    pub fn new(kind: SyncMarkerKind, phase: f32) -> Self {
        Self {
            kind,
            phase: wrap_unit_phase(phase),
        }
    }

    #[must_use]
    pub fn left_foot_down(phase: f32) -> Self {
        Self::new(SyncMarkerKind::LeftFootDown, phase)
    }

    #[must_use]
    pub fn right_foot_down(phase: f32) -> Self {
        Self::new(SyncMarkerKind::RightFootDown, phase)
    }

    #[must_use]
    pub fn left_foot_up(phase: f32) -> Self {
        Self::new(SyncMarkerKind::LeftFootUp, phase)
    }

    #[must_use]
    pub fn right_foot_up(phase: f32) -> Self {
        Self::new(SyncMarkerKind::RightFootUp, phase)
    }

    #[must_use]
    pub fn custom(name: impl Into<String>, phase: f32) -> Self {
        Self::new(SyncMarkerKind::from_name(name), phase)
    }

    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        self.kind.as_str()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncMarkerSegment {
    pub prev_marker: SyncMarker,
    pub next_marker: SyncMarker,
    pub local_progress: f32,
    pub span: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncTrack {
    duration_sec: f32,
    markers: Vec<SyncMarker>,
}

impl Default for SyncTrack {
    fn default() -> Self {
        Self {
            duration_sec: 1.0,
            markers: Vec::new(),
        }
    }
}

impl SyncTrack {
    #[must_use]
    pub fn new(duration_sec: f32, markers: Vec<SyncMarker>) -> Self {
        let mut track = Self {
            duration_sec: sanitize_duration(duration_sec),
            markers: Vec::with_capacity(markers.len()),
        };
        for marker in markers {
            track
                .markers
                .push(SyncMarker::new(marker.kind, marker.phase));
        }
        track.sort_and_dedup_markers();
        track
    }

    #[must_use]
    pub fn with_duration(duration_sec: f32) -> Self {
        Self {
            duration_sec: sanitize_duration(duration_sec),
            markers: Vec::new(),
        }
    }

    pub fn add_marker(&mut self, marker: SyncMarker) {
        self.markers
            .push(SyncMarker::new(marker.kind, marker.phase));
        self.sort_and_dedup_markers();
    }

    #[inline]
    #[must_use]
    pub fn duration_sec(&self) -> f32 {
        self.duration_sec
    }

    #[inline]
    #[must_use]
    pub fn markers(&self) -> &[SyncMarker] {
        &self.markers
    }

    #[inline]
    #[must_use]
    pub fn phase_to_time(&self, phase: f32) -> f32 {
        if self.duration_sec <= 0.0 {
            return 0.0;
        }
        sanitize_non_negative(wrap_unit_phase(phase) * self.duration_sec)
    }

    #[inline]
    #[must_use]
    pub fn time_to_phase(&self, time_sec: f32) -> f32 {
        if !time_sec.is_finite() || self.duration_sec <= MIN_DURATION_SEC {
            return 0.0;
        }
        wrap_unit_phase(time_sec / self.duration_sec)
    }

    #[must_use]
    pub fn marker_phase(&self, name: &str) -> Option<f32> {
        self.markers
            .iter()
            .find(|marker| marker.name() == name)
            .map(|marker| marker.phase)
    }

    #[must_use]
    pub fn locate_segment(&self, phase: f32) -> Option<SyncMarkerSegment> {
        locate_segment_in_slice(&self.markers, phase)
    }

    #[must_use]
    pub fn map_phase_to(&self, source_phase: f32, target: &Self) -> f32 {
        let src_phase = wrap_unit_phase(source_phase);
        if self.markers.is_empty() || target.markers.is_empty() {
            return src_phase;
        }

        let mut shared_source = Vec::new();
        for src_marker in &self.markers {
            if target.marker_phase(src_marker.name()).is_some() {
                shared_source.push(src_marker.clone());
            }
        }

        if shared_source.is_empty() {
            return src_phase;
        }

        if shared_source.len() == 1 {
            let src_anchor = shared_source[0].phase;
            let dst_anchor = target
                .marker_phase(shared_source[0].name())
                .unwrap_or(src_anchor);
            return wrap_unit_phase(dst_anchor + (src_phase - src_anchor));
        }

        let Some(segment) = locate_segment_in_slice(&shared_source, src_phase) else {
            return src_phase;
        };
        let Some(dst_start) = target.marker_phase(segment.prev_marker.name()) else {
            return src_phase;
        };
        let Some(dst_end) = target.marker_phase(segment.next_marker.name()) else {
            return src_phase;
        };

        let dst_span = forward_cyclic_distance(dst_start, dst_end);
        let mapped = if dst_span <= PHASE_EPS {
            dst_start
        } else {
            dst_start + segment.local_progress * dst_span
        };
        wrap_unit_phase(mapped)
    }

    #[must_use]
    pub fn crossed_markers(&self, prev_phase: f32, delta_phase: f32) -> Vec<String> {
        let mut crossed = Vec::new();
        if self.markers.is_empty() || !delta_phase.is_finite() || delta_phase.abs() <= PHASE_EPS {
            return crossed;
        }
        let start = wrap_unit_phase(prev_phase);
        if delta_phase > 0.0 {
            if delta_phase >= 1.0 - PHASE_EPS {
                for marker in &self.markers {
                    crossed.push(marker.name().to_owned());
                }
                return crossed;
            }
            let end = start + delta_phase;
            for marker in &self.markers {
                let p = marker.phase;
                let hit = if end < 1.0 {
                    p > start && p <= end
                } else {
                    p > start || p <= (end - 1.0)
                };
                if hit {
                    crossed.push(marker.name().to_owned());
                }
            }
        } else {
            let step = -delta_phase;
            if step >= 1.0 - PHASE_EPS {
                for marker in self.markers.iter().rev() {
                    crossed.push(marker.name().to_owned());
                }
                return crossed;
            }
            let end = start - step;
            for marker in self.markers.iter().rev() {
                let p = marker.phase;
                let hit = if end >= 0.0 {
                    p < start && p >= end
                } else {
                    p < start || p >= (end + 1.0)
                };
                if hit {
                    crossed.push(marker.name().to_owned());
                }
            }
        }
        crossed
    }

    fn sort_and_dedup_markers(&mut self) {
        self.markers.sort_by(|a, b| {
            a.phase
                .total_cmp(&b.phase)
                .then_with(|| a.name().cmp(b.name()))
        });
        let mut deduped: Vec<SyncMarker> = Vec::with_capacity(self.markers.len());
        for marker in self.markers.drain(..) {
            if let Some(existing) = deduped.iter_mut().find(|item| item.name() == marker.name()) {
                *existing = marker;
            } else {
                deduped.push(marker);
            }
        }
        deduped.sort_by(|a, b| {
            a.phase
                .total_cmp(&b.phase)
                .then_with(|| a.name().cmp(b.name()))
        });
        self.markers = deduped;
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.duration_sec);
        hasher.write_u64(self.markers.len() as u64);
        for marker in &self.markers {
            hasher.write_str(marker.name());
            hasher.write_f32(marker.phase);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncMemberConfig {
    pub id: SyncMemberId,
    pub name: String,
    pub track: SyncTrack,
    pub initial_phase: f32,
    pub weight: f32,
    pub playback_rate: f32,
}

impl SyncMemberConfig {
    #[must_use]
    pub fn new(id: SyncMemberId, name: impl Into<String>, track: SyncTrack) -> Self {
        Self {
            id,
            name: name.into(),
            track,
            initial_phase: 0.0,
            weight: 1.0,
            playback_rate: 1.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncMemberState {
    pub id: SyncMemberId,
    pub name: String,
    pub track: SyncTrack,
    pub phase: f32,
    pub weight: f32,
    pub playback_rate: f32,
}

impl SyncMemberState {
    fn from_config(config: SyncMemberConfig) -> Self {
        Self {
            id: config.id,
            name: config.name,
            track: config.track,
            phase: wrap_unit_phase(config.initial_phase),
            weight: sanitize_non_negative(config.weight),
            playback_rate: sanitize_signed(config.playback_rate),
        }
    }

    fn normalized_phase_speed(&self) -> f32 {
        if self.track.duration_sec() <= MIN_DURATION_SEC {
            return 0.0;
        }
        sanitize_signed(self.playback_rate / self.track.duration_sec())
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.raw());
        hasher.write_str(&self.name);
        self.track.hash_into(hasher);
        hasher.write_f32(self.phase);
        hasher.write_f32(self.weight);
        hasher.write_f32(self.playback_rate);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SyncGroupConfig {
    pub mode: SyncMode,
    pub phase_blend_rate: f32,
}

impl Default for SyncGroupConfig {
    fn default() -> Self {
        Self {
            mode: SyncMode::LeaderDriven,
            phase_blend_rate: 0.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncMemberEvaluation {
    pub id: SyncMemberId,
    pub effective_weight: f32,
    pub normalized_weight: f32,
    pub phase: f32,
    pub time_sec: f32,
    pub is_leader: bool,
    pub active_marker: Option<String>,
    pub crossed_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncGroupStepOutput {
    pub leader: Option<SyncMemberId>,
    pub leader_changed: bool,
    pub group_phase: f32,
    pub total_weight: f32,
    pub members: Vec<SyncMemberEvaluation>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SyncGroupSnapshot {
    pub mode: SyncMode,
    pub phase_blend_rate: f32,
    pub group_phase: f32,
    pub active_leader: Option<SyncMemberId>,
    pub step_count: u64,
    pub members: Vec<SyncMemberState>,
}

impl SyncGroupSnapshot {
    #[must_use]
    pub fn blake3_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.animation.sync_group.v1");
        hasher.write_u32(self.mode.hash_tag());
        hasher.write_f32(sanitize_non_negative(self.phase_blend_rate));
        hasher.write_f32(wrap_unit_phase(self.group_phase));
        hasher.write_bool(self.active_leader.is_some());
        hasher.write_u64(self.active_leader.map_or(0, SyncMemberId::raw));
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.members.len() as u64);
        for member in &self.members {
            member.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone)]
pub struct SyncGroup {
    mode: SyncMode,
    phase_blend_rate: f32,
    group_phase: f32,
    active_leader: Option<SyncMemberId>,
    step_count: u64,
    members: BTreeMap<SyncMemberId, SyncMemberState>,
}

impl Default for SyncGroup {
    fn default() -> Self {
        Self::new(SyncGroupConfig::default())
    }
}

impl SyncGroup {
    #[must_use]
    pub fn new(config: SyncGroupConfig) -> Self {
        Self {
            mode: config.mode,
            phase_blend_rate: sanitize_non_negative(config.phase_blend_rate),
            group_phase: 0.0,
            active_leader: None,
            step_count: 0,
            members: BTreeMap::new(),
        }
    }

    #[inline]
    #[must_use]
    pub fn mode(&self) -> SyncMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: SyncMode) {
        self.mode = mode;
    }

    #[inline]
    #[must_use]
    pub fn phase_blend_rate(&self) -> f32 {
        self.phase_blend_rate
    }

    pub fn set_phase_blend_rate(&mut self, rate: f32) {
        self.phase_blend_rate = sanitize_non_negative(rate);
    }

    #[inline]
    #[must_use]
    pub fn group_phase(&self) -> f32 {
        self.group_phase
    }

    #[inline]
    #[must_use]
    pub fn active_leader(&self) -> Option<SyncMemberId> {
        self.active_leader
    }

    #[inline]
    #[must_use]
    pub fn step_count(&self) -> u64 {
        self.step_count
    }

    #[inline]
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    #[must_use]
    pub fn member(&self, id: SyncMemberId) -> Option<&SyncMemberState> {
        self.members.get(&id)
    }

    pub fn upsert_member(&mut self, config: SyncMemberConfig) -> Option<SyncMemberState> {
        let state = SyncMemberState::from_config(config);
        self.members.insert(state.id, state)
    }

    pub fn remove_member(&mut self, id: SyncMemberId) -> Option<SyncMemberState> {
        let removed = self.members.remove(&id);
        if self.active_leader == Some(id) {
            self.active_leader = None;
        }
        removed
    }

    pub fn set_member_weight(&mut self, id: SyncMemberId, weight: f32) -> bool {
        if let Some(member) = self.members.get_mut(&id) {
            member.weight = sanitize_non_negative(weight);
            true
        } else {
            false
        }
    }

    pub fn set_member_playback_rate(&mut self, id: SyncMemberId, playback_rate: f32) -> bool {
        if let Some(member) = self.members.get_mut(&id) {
            member.playback_rate = sanitize_signed(playback_rate);
            true
        } else {
            false
        }
    }

    pub fn set_member_phase(&mut self, id: SyncMemberId, phase: f32) -> bool {
        if let Some(member) = self.members.get_mut(&id) {
            member.phase = wrap_unit_phase(phase);
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.members.clear();
        self.active_leader = None;
        self.group_phase = 0.0;
        self.step_count = 0;
    }

    #[must_use]
    pub fn elect_leader(&self) -> Option<SyncMemberId> {
        let mut best: Option<(SyncMemberId, f32)> = None;
        for (&id, member) in &self.members {
            let weight = sanitize_non_negative(member.weight);
            if weight <= WEIGHT_EPS {
                continue;
            }
            match best {
                None => best = Some((id, weight)),
                Some((best_id, best_weight)) => match weight.total_cmp(&best_weight) {
                    Ordering::Greater => best = Some((id, weight)),
                    Ordering::Equal if id < best_id => best = Some((id, weight)),
                    Ordering::Equal | Ordering::Less => {}
                },
            }
        }
        best.map(|(id, _)| id)
    }

    pub fn step(&mut self, dt_sec: f32) -> SyncGroupStepOutput {
        let dt = sanitize_non_negative(dt_sec);
        self.step_count = self.step_count.saturating_add(1);

        let elected_leader = self.elect_leader();
        let prev_leader = self.active_leader;
        let leader_changed = elected_leader != prev_leader;
        self.active_leader = elected_leader;

        let total_weight: f32 = self
            .members
            .values()
            .map(|member| sanitize_non_negative(member.weight))
            .sum();

        let Some(leader_id) = elected_leader else {
            let members = self
                .members
                .values()
                .map(|member| SyncMemberEvaluation {
                    id: member.id,
                    effective_weight: 0.0,
                    normalized_weight: 0.0,
                    phase: member.phase,
                    time_sec: member.track.phase_to_time(member.phase),
                    is_leader: false,
                    active_marker: member
                        .track
                        .locate_segment(member.phase)
                        .map(|segment| segment.prev_marker.name().to_owned()),
                    crossed_markers: Vec::new(),
                })
                .collect();
            return SyncGroupStepOutput {
                leader: None,
                leader_changed,
                group_phase: self.group_phase,
                total_weight: 0.0,
                members,
            };
        };

        let blend_alpha = compute_phase_blend_alpha(self.phase_blend_rate, dt);
        let prev_phases: BTreeMap<SyncMemberId, f32> = self
            .members
            .iter()
            .map(|(&id, member)| (id, member.phase))
            .collect();

        let (target_group_phase, leader_track_opt) = match self.mode {
            SyncMode::LeaderDriven => {
                let leader_phase = self.advance_leader_phase(leader_id, dt);
                (leader_phase, None)
            }
            SyncMode::WeightedAveragePhase => {
                let avg_phase = self.advance_weighted_average_phase(leader_id, total_weight, dt);
                (avg_phase, None)
            }
            SyncMode::MarkerAligned => {
                let leader_phase = self.advance_leader_phase(leader_id, dt);
                let leader_track = self.members.get(&leader_id).map(|m| m.track.clone());
                (leader_phase, leader_track)
            }
        };

        self.group_phase = wrap_unit_phase(target_group_phase);

        let mut evaluations = Vec::with_capacity(self.members.len());
        for (&id, member) in &mut self.members {
            let prev_phase = prev_phases.get(&id).copied().unwrap_or(member.phase);
            let is_leader = id == leader_id;
            let eff_weight = sanitize_non_negative(member.weight);
            let norm_weight = if total_weight > WEIGHT_EPS {
                sanitize_non_negative(eff_weight / total_weight)
            } else {
                0.0
            };

            let target_phase = match self.mode {
                SyncMode::LeaderDriven => self.group_phase,
                SyncMode::WeightedAveragePhase => self.group_phase,
                SyncMode::MarkerAligned => {
                    if is_leader {
                        self.group_phase
                    } else if let Some(ref leader_track) = leader_track_opt {
                        leader_track.map_phase_to(self.group_phase, &member.track)
                    } else {
                        self.group_phase
                    }
                }
            };

            let next_phase = if (is_leader && self.mode != SyncMode::WeightedAveragePhase)
                || blend_alpha >= 1.0 - PHASE_EPS
            {
                target_phase
            } else {
                let natural = wrap_unit_phase(prev_phase + member.normalized_phase_speed() * dt);
                lerp_phase_wrapped(natural, target_phase, blend_alpha)
            };

            member.phase = wrap_unit_phase(next_phase);
            let delta = shortest_phase_delta(prev_phase, member.phase);
            let crossed_markers = member.track.crossed_markers(prev_phase, delta);
            let active_marker = member
                .track
                .locate_segment(member.phase)
                .map(|segment| segment.prev_marker.name().to_owned());

            evaluations.push(SyncMemberEvaluation {
                id,
                effective_weight: eff_weight,
                normalized_weight: norm_weight,
                phase: member.phase,
                time_sec: member.track.phase_to_time(member.phase),
                is_leader,
                active_marker,
                crossed_markers,
            });
        }

        SyncGroupStepOutput {
            leader: Some(leader_id),
            leader_changed,
            group_phase: self.group_phase,
            total_weight: sanitize_non_negative(total_weight),
            members: evaluations,
        }
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> SyncGroupSnapshot {
        SyncGroupSnapshot {
            mode: self.mode,
            phase_blend_rate: self.phase_blend_rate,
            group_phase: self.group_phase,
            active_leader: self.active_leader,
            step_count: self.step_count,
            members: self.members.values().cloned().collect(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &SyncGroupSnapshot) {
        self.mode = snapshot.mode;
        self.phase_blend_rate = sanitize_non_negative(snapshot.phase_blend_rate);
        self.group_phase = wrap_unit_phase(snapshot.group_phase);
        self.step_count = snapshot.step_count;
        self.members.clear();
        for member in &snapshot.members {
            let mut clean = member.clone();
            clean.phase = wrap_unit_phase(clean.phase);
            clean.weight = sanitize_non_negative(clean.weight);
            clean.playback_rate = sanitize_signed(clean.playback_rate);
            self.members.insert(clean.id, clean);
        }
        self.active_leader = snapshot
            .active_leader
            .filter(|id| self.members.contains_key(id));
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        self.capture_snapshot().blake3_hash()
    }

    fn advance_leader_phase(&self, leader_id: SyncMemberId, dt: f32) -> f32 {
        let Some(leader) = self.members.get(&leader_id) else {
            return self.group_phase;
        };
        wrap_unit_phase(leader.phase + leader.normalized_phase_speed() * dt)
    }

    fn advance_weighted_average_phase(
        &self,
        leader_id: SyncMemberId,
        total_weight: f32,
        dt: f32,
    ) -> f32 {
        let fallback_phase = self
            .members
            .get(&leader_id)
            .map_or(self.group_phase, |member| member.phase);

        let mut samples = Vec::with_capacity(self.members.len());
        let mut weighted_speed = 0.0_f32;
        for member in self.members.values() {
            let w = sanitize_non_negative(member.weight);
            if w <= WEIGHT_EPS {
                continue;
            }
            samples.push((member.phase, w));
            weighted_speed += w * member.normalized_phase_speed();
        }

        let mean_phase = circular_weighted_mean_phase(&samples, fallback_phase);
        let avg_speed = if total_weight > WEIGHT_EPS {
            sanitize_signed(weighted_speed / total_weight)
        } else {
            0.0
        };
        wrap_unit_phase(mean_phase + avg_speed * dt)
    }
}

#[inline]
#[must_use]
pub fn wrap_unit_phase(phase: f32) -> f32 {
    if !phase.is_finite() {
        return 0.0;
    }
    let wrapped = phase.rem_euclid(1.0);
    if !wrapped.is_finite() || wrapped >= 1.0 || wrapped <= 0.0 {
        0.0
    } else {
        wrapped
    }
}

#[inline]
#[must_use]
pub fn shortest_phase_delta(from: f32, to: f32) -> f32 {
    let a = wrap_unit_phase(from);
    let b = wrap_unit_phase(to);
    let mut delta = b - a;
    if delta > 0.5 {
        delta -= 1.0;
    } else if delta <= -0.5 {
        delta += 1.0;
    }
    sanitize_signed(delta)
}

#[inline]
#[must_use]
pub fn lerp_phase_wrapped(from: f32, to: f32, alpha: f32) -> f32 {
    let t = if !alpha.is_finite() || alpha <= 0.0 {
        0.0
    } else if alpha >= 1.0 {
        1.0
    } else {
        alpha
    };
    let start = wrap_unit_phase(from);
    let delta = shortest_phase_delta(start, to);
    wrap_unit_phase(start + delta * t)
}

#[must_use]
pub fn circular_weighted_mean_phase(samples: &[(f32, f32)], fallback_phase: f32) -> f32 {
    let mut sum_sin = 0.0_f64;
    let mut sum_cos = 0.0_f64;
    let mut sum_weight = 0.0_f64;

    for &(phase, weight) in samples {
        let w = sanitize_non_negative(weight);
        if w <= WEIGHT_EPS {
            continue;
        }
        let angle = f64::from(wrap_unit_phase(phase)) * f64::from(TAU);
        let wf = f64::from(w);
        sum_sin += wf * angle.sin();
        sum_cos += wf * angle.cos();
        sum_weight += wf;
    }

    if sum_weight <= f64::from(WEIGHT_EPS) {
        return wrap_unit_phase(fallback_phase);
    }

    let mean_sin = sum_sin / sum_weight;
    let mean_cos = sum_cos / sum_weight;
    let norm = (mean_sin * mean_sin + mean_cos * mean_cos).sqrt();
    if !norm.is_finite() || norm <= f64::from(CIRCULAR_NORM_EPS) {
        return wrap_unit_phase(fallback_phase);
    }

    let angle = mean_sin.atan2(mean_cos);
    let phase = (angle / f64::from(TAU)) as f32;
    wrap_unit_phase(phase)
}

#[inline]
fn forward_cyclic_distance(from: f32, to: f32) -> f32 {
    let a = wrap_unit_phase(from);
    let b = wrap_unit_phase(to);
    if b >= a { b - a } else { (1.0 - a) + b }
}

fn locate_segment_in_slice(markers: &[SyncMarker], phase: f32) -> Option<SyncMarkerSegment> {
    if markers.is_empty() {
        return None;
    }
    let p = wrap_unit_phase(phase);
    if markers.len() == 1 {
        let only = markers[0].clone();
        let offset = forward_cyclic_distance(only.phase, p);
        return Some(SyncMarkerSegment {
            prev_marker: only.clone(),
            next_marker: only,
            local_progress: wrap_unit_phase(offset),
            span: 1.0,
        });
    }

    let mut prev_idx = markers.len() - 1;
    for (idx, marker) in markers.iter().enumerate() {
        if marker.phase <= p + PHASE_EPS {
            prev_idx = idx;
        } else {
            break;
        }
    }
    let next_idx = (prev_idx + 1) % markers.len();
    let prev_marker = markers[prev_idx].clone();
    let next_marker = markers[next_idx].clone();
    let span = forward_cyclic_distance(prev_marker.phase, next_marker.phase);
    let offset = forward_cyclic_distance(prev_marker.phase, p);
    let local_progress = if span <= PHASE_EPS {
        0.0
    } else {
        (offset / span).clamp(0.0, 1.0)
    };
    Some(SyncMarkerSegment {
        prev_marker,
        next_marker,
        local_progress: sanitize_non_negative(local_progress),
        span: sanitize_non_negative(span),
    })
}

#[inline]
fn compute_phase_blend_alpha(rate: f32, dt: f32) -> f32 {
    if !rate.is_finite() || rate <= 0.0 {
        return 1.0;
    }
    if dt <= 0.0 {
        return 0.0;
    }
    let alpha = 1.0 - (-rate * dt).exp();
    if !alpha.is_finite() {
        1.0
    } else {
        alpha.clamp(0.0, 1.0)
    }
}

#[inline]
fn sanitize_duration(duration_sec: f32) -> f32 {
    if !duration_sec.is_finite() || duration_sec <= 0.0 {
        0.0
    } else {
        duration_sec
    }
}

#[inline]
fn sanitize_non_negative(value: f32) -> f32 {
    if !value.is_finite() || value <= 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_signed(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locomotion_track(duration_sec: f32, left_down: f32, right_down: f32) -> SyncTrack {
        SyncTrack::new(
            duration_sec,
            vec![
                SyncMarker::left_foot_down(left_down),
                SyncMarker::right_foot_down(right_down),
            ],
        )
    }

    #[test]
    fn wrap_and_shortest_delta_handle_boundary_and_nan() {
        assert_eq!(wrap_unit_phase(0.0), 0.0);
        assert_eq!(wrap_unit_phase(-0.0), 0.0);
        assert_eq!(wrap_unit_phase(1.0), 0.0);
        assert_eq!(wrap_unit_phase(f32::NAN), 0.0);
        assert_eq!(wrap_unit_phase(f32::INFINITY), 0.0);
        assert!((wrap_unit_phase(-0.05) - 0.95).abs() < 1e-6);

        let delta_fwd = shortest_phase_delta(0.95, 0.05);
        assert!((delta_fwd - 0.10).abs() < 1e-5);
        let delta_bwd = shortest_phase_delta(0.05, 0.95);
        assert!((delta_bwd + 0.10).abs() < 1e-5);

        let mid = lerp_phase_wrapped(0.95, 0.05, 0.5);
        assert!(mid < 1e-5 || (1.0 - mid) < 1e-5);
        let quarter = lerp_phase_wrapped(0.95, 0.05, 0.25);
        assert!((quarter - 0.975).abs() < 1e-5);
    }

    #[test]
    fn leader_election_breaks_ties_deterministically_by_member_id() {
        let mut group = SyncGroup::default();
        group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(20),
            name: "run".to_owned(),
            track: SyncTrack::with_duration(0.6),
            initial_phase: 0.1,
            weight: 0.5,
            playback_rate: 1.0,
        });
        group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(10),
            name: "walk".to_owned(),
            track: SyncTrack::with_duration(1.0),
            initial_phase: 0.1,
            weight: 0.5,
            playback_rate: 1.0,
        });

        assert_eq!(group.elect_leader(), Some(SyncMemberId(10)));
        group.set_member_weight(SyncMemberId(20), 0.51);
        assert_eq!(group.elect_leader(), Some(SyncMemberId(20)));
    }

    #[test]
    fn empty_and_zero_weight_groups_degrade_safely() {
        let mut empty = SyncGroup::default();
        let out_empty = empty.step(1.0 / 60.0);
        assert_eq!(out_empty.leader, None);
        assert_eq!(out_empty.total_weight, 0.0);
        assert!(out_empty.members.is_empty());

        let mut zero_group = SyncGroup::default();
        zero_group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(1),
            name: "idle".to_owned(),
            track: SyncTrack::with_duration(1.0),
            initial_phase: 0.25,
            weight: 0.0,
            playback_rate: 1.0,
        });
        zero_group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(2),
            name: "nan_weight".to_owned(),
            track: SyncTrack::with_duration(1.0),
            initial_phase: 0.5,
            weight: f32::NAN,
            playback_rate: f32::INFINITY,
        });
        let out_zero = zero_group.step(1.0 / 60.0);
        assert_eq!(out_zero.leader, None);
        assert_eq!(out_zero.total_weight, 0.0);
        for eval in &out_zero.members {
            assert!(eval.phase.is_finite());
            assert!(eval.time_sec.is_finite());
            assert_eq!(eval.effective_weight, 0.0);
            assert_eq!(eval.normalized_weight, 0.0);
        }
    }

    #[test]
    fn marker_alignment_maps_asymmetric_locomotion_cycles() {
        let walk = locomotion_track(1.0, 0.10, 0.60);
        let run = locomotion_track(0.6, 0.25, 0.70);

        let at_left = walk.map_phase_to(0.10, &run);
        assert!((at_left - 0.25).abs() < 1e-5);

        let at_right = walk.map_phase_to(0.60, &run);
        assert!((at_right - 0.70).abs() < 1e-5);

        let mid_left_to_right = walk.map_phase_to(0.35, &run);
        assert!((mid_left_to_right - 0.475).abs() < 1e-5);

        let mid_wrap_segment = walk.map_phase_to(0.85, &run);
        assert!((mid_wrap_segment - 0.975).abs() < 1e-5);
    }

    #[test]
    fn circular_weighted_mean_opposing_phases_fall_back_without_nan() {
        let mean = circular_weighted_mean_phase(&[(0.0, 1.0), (0.5, 1.0)], 0.25);
        assert!(mean.is_finite());
        assert!((mean - 0.25).abs() < 1e-6);

        let wrap_mean = circular_weighted_mean_phase(&[(0.95, 1.0), (0.05, 1.0)], 0.5);
        assert!(wrap_mean < 1e-5 || (1.0 - wrap_mean) < 1e-5);
    }

    #[test]
    fn snapshot_restore_preserves_blake3_hash_across_steps() {
        let mut group = SyncGroup::new(SyncGroupConfig {
            mode: SyncMode::MarkerAligned,
            phase_blend_rate: 12.0,
        });
        group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(1),
            name: "walk".to_owned(),
            track: locomotion_track(1.2, 0.1, 0.6),
            initial_phase: 0.2,
            weight: 0.7,
            playback_rate: 1.0,
        });
        group.upsert_member(SyncMemberConfig {
            id: SyncMemberId(2),
            name: "run".to_owned(),
            track: locomotion_track(0.7, 0.2, 0.65),
            initial_phase: 0.85,
            weight: 0.3,
            playback_rate: 1.0,
        });

        for _ in 0..10 {
            group.step(1.0 / 60.0);
        }
        let snapshot = group.capture_snapshot();
        let hash_before = group.blake3_state_hash();
        assert_eq!(hash_before, snapshot.blake3_hash());

        let mut restored = SyncGroup::default();
        restored.restore_snapshot(&snapshot);
        assert_eq!(restored.blake3_state_hash(), hash_before);

        for _ in 0..15 {
            group.step(1.0 / 60.0);
            restored.step(1.0 / 60.0);
        }
        assert_eq!(group.blake3_state_hash(), restored.blake3_state_hash());
    }
}

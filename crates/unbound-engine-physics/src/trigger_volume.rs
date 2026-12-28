use crate::spatial_query_solver::{CollisionFilterMask, FilterMatchMode};
use glam::Vec3;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unbound_engine_core::{Blake3Hasher, Entity, canonical_f32_bits, hash_to_hex};

const EVENTS_DIGEST_DOMAIN_TAG: &[u8] = b"unbound-engine-physics:wf1-phys-04:trigger-events:v1";
const STATE_DIGEST_DOMAIN_TAG: &[u8] = b"unbound-engine-physics:wf1-phys-04:trigger-state:v1";
const STREAM_DIGEST_DOMAIN_TAG: &[u8] = b"unbound-engine-physics:wf1-phys-04:trigger-stream:v1";
const SEGMENT_DEGENERATE_EPSILON_SQ: f64 = 1.0e-18;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TriggerVolumeId(u64);

impl TriggerVolumeId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn from_entity(entity: Entity) -> Self {
        Self(entity.to_bits().get())
    }

    #[must_use]
    pub fn to_entity(self) -> Option<Entity> {
        Entity::from_bits(self.0)
    }
}

impl From<u64> for TriggerVolumeId {
    fn from(raw: u64) -> Self {
        Self(raw)
    }
}

impl From<Entity> for TriggerVolumeId {
    fn from(entity: Entity) -> Self {
        Self::from_entity(entity)
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct TriggerEntityId(u64);

impl TriggerEntityId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn from_entity(entity: Entity) -> Self {
        Self(entity.to_bits().get())
    }

    #[must_use]
    pub fn to_entity(self) -> Option<Entity> {
        Entity::from_bits(self.0)
    }
}

impl From<u64> for TriggerEntityId {
    fn from(raw: u64) -> Self {
        Self(raw)
    }
}

impl From<Entity> for TriggerEntityId {
    fn from(entity: Entity) -> Self {
        Self::from_entity(entity)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum TriggerShape {
    Aabb {
        min: Vec3,
        max: Vec3,
    },
    Sphere {
        center: Vec3,
        radius: f32,
    },
    Capsule {
        segment_start: Vec3,
        segment_end: Vec3,
        radius: f32,
    },
}

impl TriggerShape {
    #[must_use]
    pub const fn aabb(min: Vec3, max: Vec3) -> Self {
        Self::Aabb { min, max }
    }

    #[must_use]
    pub fn aabb_from_center_half_extents(center: Vec3, half_extents: Vec3) -> Self {
        Self::Aabb {
            min: center - half_extents,
            max: center + half_extents,
        }
    }

    #[must_use]
    pub const fn sphere(center: Vec3, radius: f32) -> Self {
        Self::Sphere { center, radius }
    }

    #[must_use]
    pub const fn capsule(segment_start: Vec3, segment_end: Vec3, radius: f32) -> Self {
        Self::Capsule {
            segment_start,
            segment_end,
            radius,
        }
    }

    #[must_use]
    pub fn capsule_y(center: Vec3, half_height: f32, radius: f32) -> Self {
        let offset = Vec3::new(0.0, half_height, 0.0);
        Self::Capsule {
            segment_start: center - offset,
            segment_end: center + offset,
            radius,
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        match self {
            Self::Aabb { min, max } => {
                min.is_finite()
                    && max.is_finite()
                    && min.x <= max.x
                    && min.y <= max.y
                    && min.z <= max.z
                    && (max - min).is_finite()
            }
            Self::Sphere { center, radius } => {
                center.is_finite() && radius.is_finite() && radius >= 0.0
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                segment_start.is_finite()
                    && segment_end.is_finite()
                    && radius.is_finite()
                    && radius >= 0.0
                    && (segment_end - segment_start).is_finite()
            }
        }
    }

    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        if !self.is_valid() || !other.is_valid() {
            return false;
        }
        match (self, other) {
            (
                Self::Aabb {
                    min: a_min,
                    max: a_max,
                },
                Self::Aabb {
                    min: b_min,
                    max: b_max,
                },
            ) => aabb_overlaps_aabb(a_min, a_max, b_min, b_max),
            (Self::Aabb { min, max }, Self::Sphere { center, radius })
            | (Self::Sphere { center, radius }, Self::Aabb { min, max }) => {
                aabb_overlaps_sphere(min, max, center, radius)
            }
            (
                Self::Aabb { min, max },
                Self::Capsule {
                    segment_start,
                    segment_end,
                    radius,
                },
            )
            | (
                Self::Capsule {
                    segment_start,
                    segment_end,
                    radius,
                },
                Self::Aabb { min, max },
            ) => aabb_overlaps_capsule(min, max, segment_start, segment_end, radius),
            (
                Self::Sphere {
                    center: c0,
                    radius: r0,
                },
                Self::Sphere {
                    center: c1,
                    radius: r1,
                },
            ) => sphere_overlaps_sphere(c0, r0, c1, r1),
            (
                Self::Sphere {
                    center,
                    radius: sphere_radius,
                },
                Self::Capsule {
                    segment_start,
                    segment_end,
                    radius: capsule_radius,
                },
            )
            | (
                Self::Capsule {
                    segment_start,
                    segment_end,
                    radius: capsule_radius,
                },
                Self::Sphere {
                    center,
                    radius: sphere_radius,
                },
            ) => sphere_overlaps_capsule(
                center,
                sphere_radius,
                segment_start,
                segment_end,
                capsule_radius,
            ),
            (
                Self::Capsule {
                    segment_start: a0,
                    segment_end: a1,
                    radius: r0,
                },
                Self::Capsule {
                    segment_start: b0,
                    segment_end: b1,
                    radius: r1,
                },
            ) => capsule_overlaps_capsule(a0, a1, r0, b0, b1, r1),
        }
    }

    fn hash_into(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Aabb { min, max } => {
                hasher.write_bytes(&[0u8]);
                hash_vec3_into(min, hasher);
                hash_vec3_into(max, hasher);
            }
            Self::Sphere { center, radius } => {
                hasher.write_bytes(&[1u8]);
                hash_vec3_into(center, hasher);
                hasher.write_bytes(&canonical_f32_bits(radius).to_le_bytes());
            }
            Self::Capsule {
                segment_start,
                segment_end,
                radius,
            } => {
                hasher.write_bytes(&[2u8]);
                hash_vec3_into(segment_start, hasher);
                hash_vec3_into(segment_end, hasher);
                hasher.write_bytes(&canonical_f32_bits(radius).to_le_bytes());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TriggerVolumeConfig {
    pub shape: TriggerShape,
    pub filter_mask: CollisionFilterMask,
    pub filter_mode: FilterMatchMode,
    pub enabled: bool,
    pub cooldown_ticks: u32,
}

impl TriggerVolumeConfig {
    #[must_use]
    pub const fn new(shape: TriggerShape) -> Self {
        Self {
            shape,
            filter_mask: CollisionFilterMask::all(),
            filter_mode: FilterMatchMode::Symmetric,
            enabled: true,
            cooldown_ticks: 0,
        }
    }

    #[must_use]
    pub const fn with_filter_mask(mut self, filter_mask: CollisionFilterMask) -> Self {
        self.filter_mask = filter_mask;
        self
    }

    #[must_use]
    pub const fn with_filter_mode(mut self, filter_mode: FilterMatchMode) -> Self {
        self.filter_mode = filter_mode;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_cooldown_ticks(mut self, cooldown_ticks: u32) -> Self {
        self.cooldown_ticks = cooldown_ticks;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TriggerEntity {
    pub shape: TriggerShape,
    pub filter_mask: CollisionFilterMask,
}

impl TriggerEntity {
    #[must_use]
    pub const fn new(shape: TriggerShape) -> Self {
        Self {
            shape,
            filter_mask: CollisionFilterMask::all(),
        }
    }

    #[must_use]
    pub const fn with_filter_mask(mut self, filter_mask: CollisionFilterMask) -> Self {
        self.filter_mask = filter_mask;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TriggerVolumeEventKind {
    Enter = 0,
    Stay = 1,
    Exit = 2,
}

impl TriggerVolumeEventKind {
    #[must_use]
    pub const fn discriminant_byte(self) -> u8 {
        match self {
            Self::Enter => 0,
            Self::Stay => 1,
            Self::Exit => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TriggerVolumeEvent {
    pub trigger_id: TriggerVolumeId,
    pub entity_id: TriggerEntityId,
    pub kind: TriggerVolumeEventKind,
    pub tick: u64,
    pub dwell_ticks: u32,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerVolumeFrameStats {
    pub tick: u64,
    pub trigger_count: usize,
    pub enabled_trigger_count: usize,
    pub entity_count: usize,
    pub active_overlap_count: usize,
    pub enter_count: usize,
    pub stay_count: usize,
    pub exit_count: usize,
    pub cooldown_suppressed_count: usize,
    pub invalid_trigger_count: usize,
    pub invalid_entity_count: usize,
    pub layer_filtered_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerVolumeStepReport {
    pub tick: u64,
    pub events: Vec<TriggerVolumeEvent>,
    pub stats: TriggerVolumeFrameStats,
    pub events_digest: [u8; 32],
    pub state_digest: [u8; 32],
}

impl TriggerVolumeStepReport {
    #[must_use]
    pub fn events_digest_hex(&self) -> String {
        hash_to_hex(&self.events_digest)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerVolumeSummaryStats {
    pub total_steps: u64,
    pub total_enter_events: u64,
    pub total_stay_events: u64,
    pub total_exit_events: u64,
    pub total_cooldown_suppressed: u64,
    pub total_invalid_trigger_skips: u64,
    pub total_invalid_entity_skips: u64,
    pub total_layer_filtered: u64,
    pub peak_active_overlaps: usize,
    pub current_active_overlaps: usize,
    pub cumulative_stream_digest: [u8; 32],
}

impl TriggerVolumeSummaryStats {
    #[must_use]
    pub fn cumulative_stream_digest_hex(&self) -> String {
        hash_to_hex(&self.cumulative_stream_digest)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriggerVolumeStateMachine {
    tick: u64,
    triggers: BTreeMap<TriggerVolumeId, TriggerVolumeConfig>,
    entities: BTreeMap<TriggerEntityId, TriggerEntity>,
    active_overlaps: BTreeMap<(TriggerVolumeId, TriggerEntityId), u32>,
    cooldown_until: BTreeMap<(TriggerVolumeId, TriggerEntityId), u64>,
    summary: TriggerVolumeSummaryStats,
}

impl Default for TriggerVolumeStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl TriggerVolumeStateMachine {
    #[must_use]
    pub fn new() -> Self {
        let mut machine = Self {
            tick: 0,
            triggers: BTreeMap::new(),
            entities: BTreeMap::new(),
            active_overlaps: BTreeMap::new(),
            cooldown_until: BTreeMap::new(),
            summary: TriggerVolumeSummaryStats::default(),
        };
        machine.summary.cumulative_stream_digest = initial_stream_digest();
        machine
    }

    pub fn clear(&mut self) {
        self.tick = 0;
        self.triggers.clear();
        self.entities.clear();
        self.active_overlaps.clear();
        self.cooldown_until.clear();
        self.summary = TriggerVolumeSummaryStats {
            cumulative_stream_digest: initial_stream_digest(),
            ..TriggerVolumeSummaryStats::default()
        };
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.tick
    }

    pub fn upsert_trigger(&mut self, id: TriggerVolumeId, config: TriggerVolumeConfig) {
        self.triggers.insert(id, config);
    }

    pub fn remove_trigger(&mut self, id: TriggerVolumeId) -> Option<TriggerVolumeConfig> {
        self.cooldown_until.retain(|&(tid, _), _| tid != id);
        self.triggers.remove(&id)
    }

    pub fn set_trigger_enabled(&mut self, id: TriggerVolumeId, enabled: bool) -> bool {
        if let Some(cfg) = self.triggers.get_mut(&id) {
            cfg.enabled = enabled;
            true
        } else {
            false
        }
    }

    pub fn set_trigger_shape(&mut self, id: TriggerVolumeId, shape: TriggerShape) -> bool {
        if let Some(cfg) = self.triggers.get_mut(&id) {
            cfg.shape = shape;
            true
        } else {
            false
        }
    }

    pub fn set_trigger_cooldown_ticks(&mut self, id: TriggerVolumeId, cooldown_ticks: u32) -> bool {
        if let Some(cfg) = self.triggers.get_mut(&id) {
            cfg.cooldown_ticks = cooldown_ticks;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn trigger(&self, id: TriggerVolumeId) -> Option<&TriggerVolumeConfig> {
        self.triggers.get(&id)
    }

    #[must_use]
    pub fn trigger_count(&self) -> usize {
        self.triggers.len()
    }

    pub fn upsert_entity(&mut self, id: TriggerEntityId, entity: TriggerEntity) {
        self.entities.insert(id, entity);
    }

    pub fn remove_entity(&mut self, id: TriggerEntityId) -> Option<TriggerEntity> {
        self.cooldown_until.retain(|&(_, eid), _| eid != id);
        self.entities.remove(&id)
    }

    pub fn set_entity_shape(&mut self, id: TriggerEntityId, shape: TriggerShape) -> bool {
        if let Some(entity) = self.entities.get_mut(&id) {
            entity.shape = shape;
            true
        } else {
            false
        }
    }

    pub fn set_entity_filter_mask(
        &mut self,
        id: TriggerEntityId,
        filter_mask: CollisionFilterMask,
    ) -> bool {
        if let Some(entity) = self.entities.get_mut(&id) {
            entity.filter_mask = filter_mask;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn entity(&self, id: TriggerEntityId) -> Option<&TriggerEntity> {
        self.entities.get(&id)
    }

    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    #[must_use]
    pub fn is_overlapping(&self, trigger_id: TriggerVolumeId, entity_id: TriggerEntityId) -> bool {
        self.active_overlaps.contains_key(&(trigger_id, entity_id))
    }

    #[must_use]
    pub fn dwell_ticks(
        &self,
        trigger_id: TriggerVolumeId,
        entity_id: TriggerEntityId,
    ) -> Option<u32> {
        self.active_overlaps.get(&(trigger_id, entity_id)).copied()
    }

    #[must_use]
    pub fn cooldown_remaining_ticks(
        &self,
        trigger_id: TriggerVolumeId,
        entity_id: TriggerEntityId,
    ) -> u32 {
        self.cooldown_until
            .get(&(trigger_id, entity_id))
            .map_or(0, |&until_tick| {
                let remaining = until_tick.saturating_sub(self.tick);
                u32::try_from(remaining).unwrap_or(u32::MAX)
            })
    }

    #[must_use]
    pub fn active_overlaps(&self) -> Vec<(TriggerVolumeId, TriggerEntityId)> {
        self.active_overlaps.keys().copied().collect()
    }

    #[must_use]
    pub fn active_entities_in_trigger(&self, trigger_id: TriggerVolumeId) -> Vec<TriggerEntityId> {
        self.active_overlaps
            .keys()
            .filter_map(|&(tid, eid)| (tid == trigger_id).then_some(eid))
            .collect()
    }

    #[must_use]
    pub fn active_triggers_for_entity(&self, entity_id: TriggerEntityId) -> Vec<TriggerVolumeId> {
        self.active_overlaps
            .keys()
            .filter_map(|&(tid, eid)| (eid == entity_id).then_some(tid))
            .collect()
    }

    #[must_use]
    pub fn active_overlap_count(&self) -> usize {
        self.active_overlaps.len()
    }

    #[must_use]
    pub fn summary_report(&self) -> TriggerVolumeSummaryStats {
        self.summary
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(STATE_DIGEST_DOMAIN_TAG);
        hasher.write_bytes(&self.tick.to_le_bytes());

        hasher.write_bytes(&(self.triggers.len() as u64).to_le_bytes());
        for (&tid, cfg) in &self.triggers {
            hasher.write_bytes(&tid.raw().to_le_bytes());
            cfg.shape.hash_into(&mut hasher);
            hasher.write_bytes(&cfg.filter_mask.membership.bits().to_le_bytes());
            hasher.write_bytes(&cfg.filter_mask.filter.bits().to_le_bytes());
            let mode_byte = match cfg.filter_mode {
                FilterMatchMode::Symmetric => 0u8,
                FilterMatchMode::OneWay => 1u8,
            };
            hasher.write_bytes(&[mode_byte, u8::from(cfg.enabled)]);
            hasher.write_bytes(&cfg.cooldown_ticks.to_le_bytes());
        }

        hasher.write_bytes(&(self.entities.len() as u64).to_le_bytes());
        for (&eid, entity) in &self.entities {
            hasher.write_bytes(&eid.raw().to_le_bytes());
            entity.shape.hash_into(&mut hasher);
            hasher.write_bytes(&entity.filter_mask.membership.bits().to_le_bytes());
            hasher.write_bytes(&entity.filter_mask.filter.bits().to_le_bytes());
        }

        hasher.write_bytes(&(self.active_overlaps.len() as u64).to_le_bytes());
        for (&(tid, eid), &dwell) in &self.active_overlaps {
            hasher.write_bytes(&tid.raw().to_le_bytes());
            hasher.write_bytes(&eid.raw().to_le_bytes());
            hasher.write_bytes(&dwell.to_le_bytes());
        }

        hasher.write_bytes(&(self.cooldown_until.len() as u64).to_le_bytes());
        for (&(tid, eid), &until_tick) in &self.cooldown_until {
            hasher.write_bytes(&tid.raw().to_le_bytes());
            hasher.write_bytes(&eid.raw().to_le_bytes());
            hasher.write_bytes(&until_tick.to_le_bytes());
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    pub fn step(&mut self) -> TriggerVolumeStepReport {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;

        let mut stats = TriggerVolumeFrameStats {
            tick,
            trigger_count: self.triggers.len(),
            entity_count: self.entities.len(),
            ..TriggerVolumeFrameStats::default()
        };

        let mut valid_entities: Vec<(TriggerEntityId, TriggerEntity)> =
            Vec::with_capacity(self.entities.len());
        for (&eid, &entity) in &self.entities {
            if entity.shape.is_valid() {
                valid_entities.push((eid, entity));
            } else {
                stats.invalid_entity_count += 1;
            }
        }

        let mut current_candidates: Vec<(TriggerVolumeId, TriggerEntityId)> = Vec::new();
        for (&tid, cfg) in &self.triggers {
            if !cfg.enabled {
                continue;
            }
            stats.enabled_trigger_count += 1;
            if !cfg.shape.is_valid() {
                stats.invalid_trigger_count += 1;
                continue;
            }
            for &(eid, entity) in &valid_entities {
                if !cfg.filter_mask.matches(entity.filter_mask, cfg.filter_mode) {
                    stats.layer_filtered_count += 1;
                    continue;
                }
                if cfg.shape.overlaps(entity.shape) {
                    current_candidates.push((tid, eid));
                }
            }
        }

        let mut events: Vec<TriggerVolumeEvent> = Vec::new();
        let mut next_active: BTreeMap<(TriggerVolumeId, TriggerEntityId), u32> = BTreeMap::new();
        let mut new_cooldowns: Vec<((TriggerVolumeId, TriggerEntityId), u64)> = Vec::new();

        let mut cand_idx = 0_usize;
        let mut prev_iter = self.active_overlaps.iter();
        let mut prev_next = prev_iter.next();

        while cand_idx < current_candidates.len() || prev_next.is_some() {
            match (current_candidates.get(cand_idx).copied(), prev_next) {
                (Some(cand), Some((&prev_pair, &prev_dwell))) => match cand.cmp(&prev_pair) {
                    std::cmp::Ordering::Equal => {
                        let next_dwell = prev_dwell.saturating_add(1);
                        next_active.insert(cand, next_dwell);
                        events.push(TriggerVolumeEvent {
                            trigger_id: cand.0,
                            entity_id: cand.1,
                            kind: TriggerVolumeEventKind::Stay,
                            tick,
                            dwell_ticks: next_dwell,
                        });
                        stats.stay_count += 1;
                        cand_idx += 1;
                        prev_next = prev_iter.next();
                    }
                    std::cmp::Ordering::Less => {
                        if self.is_in_cooldown(cand, tick) {
                            stats.cooldown_suppressed_count += 1;
                        } else {
                            next_active.insert(cand, 1);
                            events.push(TriggerVolumeEvent {
                                trigger_id: cand.0,
                                entity_id: cand.1,
                                kind: TriggerVolumeEventKind::Enter,
                                tick,
                                dwell_ticks: 1,
                            });
                            stats.enter_count += 1;
                        }
                        cand_idx += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        events.push(TriggerVolumeEvent {
                            trigger_id: prev_pair.0,
                            entity_id: prev_pair.1,
                            kind: TriggerVolumeEventKind::Exit,
                            tick,
                            dwell_ticks: prev_dwell,
                        });
                        stats.exit_count += 1;
                        if let Some(until) = self.compute_exit_cooldown(prev_pair, tick) {
                            new_cooldowns.push((prev_pair, until));
                        }
                        prev_next = prev_iter.next();
                    }
                },
                (Some(cand), None) => {
                    if self.is_in_cooldown(cand, tick) {
                        stats.cooldown_suppressed_count += 1;
                    } else {
                        next_active.insert(cand, 1);
                        events.push(TriggerVolumeEvent {
                            trigger_id: cand.0,
                            entity_id: cand.1,
                            kind: TriggerVolumeEventKind::Enter,
                            tick,
                            dwell_ticks: 1,
                        });
                        stats.enter_count += 1;
                    }
                    cand_idx += 1;
                }
                (None, Some((&prev_pair, &prev_dwell))) => {
                    events.push(TriggerVolumeEvent {
                        trigger_id: prev_pair.0,
                        entity_id: prev_pair.1,
                        kind: TriggerVolumeEventKind::Exit,
                        tick,
                        dwell_ticks: prev_dwell,
                    });
                    stats.exit_count += 1;
                    if let Some(until) = self.compute_exit_cooldown(prev_pair, tick) {
                        new_cooldowns.push((prev_pair, until));
                    }
                    prev_next = prev_iter.next();
                }
                (None, None) => break,
            }
        }

        self.active_overlaps = next_active;
        self.cooldown_until.retain(|&(tid, eid), &mut until_tick| {
            until_tick > tick
                && self.triggers.contains_key(&tid)
                && self.entities.contains_key(&eid)
        });
        for (pair, until_tick) in new_cooldowns {
            self.cooldown_until.insert(pair, until_tick);
        }

        events.sort_unstable();
        stats.active_overlap_count = self.active_overlaps.len();

        let events_digest = digest_trigger_volume_events(&events);
        let state_digest = self.state_digest();

        self.summary.total_steps = self.summary.total_steps.saturating_add(1);
        self.summary.total_enter_events = self
            .summary
            .total_enter_events
            .saturating_add(stats.enter_count as u64);
        self.summary.total_stay_events = self
            .summary
            .total_stay_events
            .saturating_add(stats.stay_count as u64);
        self.summary.total_exit_events = self
            .summary
            .total_exit_events
            .saturating_add(stats.exit_count as u64);
        self.summary.total_cooldown_suppressed = self
            .summary
            .total_cooldown_suppressed
            .saturating_add(stats.cooldown_suppressed_count as u64);
        self.summary.total_invalid_trigger_skips = self
            .summary
            .total_invalid_trigger_skips
            .saturating_add(stats.invalid_trigger_count as u64);
        self.summary.total_invalid_entity_skips = self
            .summary
            .total_invalid_entity_skips
            .saturating_add(stats.invalid_entity_count as u64);
        self.summary.total_layer_filtered = self
            .summary
            .total_layer_filtered
            .saturating_add(stats.layer_filtered_count as u64);
        if stats.active_overlap_count > self.summary.peak_active_overlaps {
            self.summary.peak_active_overlaps = stats.active_overlap_count;
        }
        self.summary.current_active_overlaps = stats.active_overlap_count;
        self.summary.cumulative_stream_digest = advance_stream_digest(
            &self.summary.cumulative_stream_digest,
            tick,
            &events_digest,
            &state_digest,
        );

        TriggerVolumeStepReport {
            tick,
            events,
            stats,
            events_digest,
            state_digest,
        }
    }

    fn is_in_cooldown(&self, pair: (TriggerVolumeId, TriggerEntityId), tick: u64) -> bool {
        self.cooldown_until
            .get(&pair)
            .is_some_and(|&until_tick| tick <= until_tick)
    }

    fn compute_exit_cooldown(
        &self,
        pair: (TriggerVolumeId, TriggerEntityId),
        tick: u64,
    ) -> Option<u64> {
        let cfg = self.triggers.get(&pair.0)?;
        if cfg.cooldown_ticks == 0 || !self.entities.contains_key(&pair.1) {
            return None;
        }
        Some(tick.saturating_add(u64::from(cfg.cooldown_ticks)))
    }
}

#[must_use]
pub fn digest_trigger_volume_events(events: &[TriggerVolumeEvent]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(EVENTS_DIGEST_DOMAIN_TAG);
    hasher.write_bytes(&(events.len() as u64).to_le_bytes());
    for event in events {
        hasher.write_bytes(&event.trigger_id.raw().to_le_bytes());
        hasher.write_bytes(&event.entity_id.raw().to_le_bytes());
        hasher.write_bytes(&[event.kind.discriminant_byte()]);
        hasher.write_bytes(&event.tick.to_le_bytes());
        hasher.write_bytes(&event.dwell_ticks.to_le_bytes());
    }
    hasher.finalize()
}

#[must_use]
pub fn digest_trigger_volume_events_hex(events: &[TriggerVolumeEvent]) -> String {
    hash_to_hex(&digest_trigger_volume_events(events))
}

fn initial_stream_digest() -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(STREAM_DIGEST_DOMAIN_TAG);
    hasher.finalize()
}

fn advance_stream_digest(
    previous: &[u8; 32],
    tick: u64,
    events_digest: &[u8; 32],
    state_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(STREAM_DIGEST_DOMAIN_TAG);
    hasher.write_bytes(previous);
    hasher.write_bytes(&tick.to_le_bytes());
    hasher.write_bytes(events_digest);
    hasher.write_bytes(state_digest);
    hasher.finalize()
}

fn hash_vec3_into(v: Vec3, hasher: &mut Blake3Hasher) {
    hasher.write_bytes(&canonical_f32_bits(v.x).to_le_bytes());
    hasher.write_bytes(&canonical_f32_bits(v.y).to_le_bytes());
    hasher.write_bytes(&canonical_f32_bits(v.z).to_le_bytes());
}

#[inline]
fn to_f64_array(v: Vec3) -> [f64; 3] {
    [f64::from(v.x), f64::from(v.y), f64::from(v.z)]
}

#[inline]
fn clamp_f64(value: f64, lo: f64, hi: f64) -> f64 {
    if value <= lo {
        lo
    } else if value >= hi {
        hi
    } else {
        value
    }
}

#[inline]
fn dot3(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[inline]
fn sub3(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [a[0] - b[0], a[1] - b[1], a[2] - b[2]]
}

#[inline]
fn add_scaled3(a: [f64; 3], d: [f64; 3], t: f64) -> [f64; 3] {
    [a[0] + d[0] * t, a[1] + d[1] * t, a[2] + d[2] * t]
}

#[inline]
fn dist_sq3(a: [f64; 3], b: [f64; 3]) -> f64 {
    let d = sub3(a, b);
    dot3(d, d)
}

#[inline]
fn point_aabb_dist_sq(p: [f64; 3], min: [f64; 3], max: [f64; 3]) -> f64 {
    let mut sum = 0.0_f64;
    for i in 0..3 {
        let delta = if p[i] < min[i] {
            min[i] - p[i]
        } else if p[i] > max[i] {
            p[i] - max[i]
        } else {
            0.0
        };
        sum += delta * delta;
    }
    sum
}

fn aabb_overlaps_aabb(a_min: Vec3, a_max: Vec3, b_min: Vec3, b_max: Vec3) -> bool {
    a_min.x <= b_max.x
        && a_max.x >= b_min.x
        && a_min.y <= b_max.y
        && a_max.y >= b_min.y
        && a_min.z <= b_max.z
        && a_max.z >= b_min.z
}

fn aabb_overlaps_sphere(min: Vec3, max: Vec3, center: Vec3, radius: f32) -> bool {
    let p = to_f64_array(center);
    let bmin = to_f64_array(min);
    let bmax = to_f64_array(max);
    let r = f64::from(radius);
    point_aabb_dist_sq(p, bmin, bmax) <= r * r
}

fn sphere_overlaps_sphere(c0: Vec3, r0: f32, c1: Vec3, r1: f32) -> bool {
    let p0 = to_f64_array(c0);
    let p1 = to_f64_array(c1);
    let r_sum = f64::from(r0) + f64::from(r1);
    dist_sq3(p0, p1) <= r_sum * r_sum
}

fn point_segment_dist_sq(p: [f64; 3], a: [f64; 3], b: [f64; 3]) -> f64 {
    let ab = sub3(b, a);
    let ab_len_sq = dot3(ab, ab);
    if ab_len_sq <= SEGMENT_DEGENERATE_EPSILON_SQ {
        return dist_sq3(p, a);
    }
    let ap = sub3(p, a);
    let t = clamp_f64(dot3(ap, ab) / ab_len_sq, 0.0, 1.0);
    let closest = add_scaled3(a, ab, t);
    dist_sq3(p, closest)
}

fn sphere_overlaps_capsule(
    center: Vec3,
    sphere_radius: f32,
    segment_start: Vec3,
    segment_end: Vec3,
    capsule_radius: f32,
) -> bool {
    let p = to_f64_array(center);
    let a = to_f64_array(segment_start);
    let b = to_f64_array(segment_end);
    let r_sum = f64::from(sphere_radius) + f64::from(capsule_radius);
    point_segment_dist_sq(p, a, b) <= r_sum * r_sum
}

fn segment_segment_dist_sq(p1: [f64; 3], q1: [f64; 3], p2: [f64; 3], q2: [f64; 3]) -> f64 {
    let d1 = sub3(q1, p1);
    let d2 = sub3(q2, p2);
    let r = sub3(p1, p2);
    let a = dot3(d1, d1);
    let e = dot3(d2, d2);
    let f = dot3(d2, r);

    let (s, t) = if a <= SEGMENT_DEGENERATE_EPSILON_SQ && e <= SEGMENT_DEGENERATE_EPSILON_SQ {
        (0.0, 0.0)
    } else if a <= SEGMENT_DEGENERATE_EPSILON_SQ {
        (0.0, clamp_f64(f / e, 0.0, 1.0))
    } else {
        let c = dot3(d1, r);
        if e <= SEGMENT_DEGENERATE_EPSILON_SQ {
            (clamp_f64(-c / a, 0.0, 1.0), 0.0)
        } else {
            let b = dot3(d1, d2);
            let denom = a * e - b * b;
            let mut s_val = if denom > SEGMENT_DEGENERATE_EPSILON_SQ {
                clamp_f64((b * f - c * e) / denom, 0.0, 1.0)
            } else {
                0.0
            };
            let mut t_val = (b * s_val + f) / e;
            if t_val < 0.0 {
                t_val = 0.0;
                s_val = clamp_f64(-c / a, 0.0, 1.0);
            } else if t_val > 1.0 {
                t_val = 1.0;
                s_val = clamp_f64((b - c) / a, 0.0, 1.0);
            }
            (s_val, t_val)
        }
    };

    let c1 = add_scaled3(p1, d1, s);
    let c2 = add_scaled3(p2, d2, t);
    dist_sq3(c1, c2)
}

fn capsule_overlaps_capsule(a0: Vec3, a1: Vec3, r0: f32, b0: Vec3, b1: Vec3, r1: f32) -> bool {
    let p1 = to_f64_array(a0);
    let q1 = to_f64_array(a1);
    let p2 = to_f64_array(b0);
    let q2 = to_f64_array(b1);
    let r_sum = f64::from(r0) + f64::from(r1);
    segment_segment_dist_sq(p1, q1, p2, q2) <= r_sum * r_sum
}

fn aabb_overlaps_capsule(
    min: Vec3,
    max: Vec3,
    segment_start: Vec3,
    segment_end: Vec3,
    radius: f32,
) -> bool {
    let bmin = to_f64_array(min);
    let bmax = to_f64_array(max);
    let a = to_f64_array(segment_start);
    let b = to_f64_array(segment_end);
    let d = sub3(b, a);
    let r_sq = f64::from(radius) * f64::from(radius);

    if dot3(d, d) <= SEGMENT_DEGENERATE_EPSILON_SQ {
        return point_aabb_dist_sq(a, bmin, bmax) <= r_sq;
    }

    let mut knots = [0.0_f64; 8];
    knots[0] = 0.0;
    knots[1] = 1.0;
    let mut knot_count = 2_usize;

    for i in 0..3 {
        let di = d[i];
        if di != 0.0 {
            let t_min = (bmin[i] - a[i]) / di;
            if t_min > 0.0 && t_min < 1.0 {
                knots[knot_count] = t_min;
                knot_count += 1;
            }
            let t_max = (bmax[i] - a[i]) / di;
            if t_max > 0.0 && t_max < 1.0 {
                knots[knot_count] = t_max;
                knot_count += 1;
            }
        }
    }

    knots[..knot_count].sort_unstable_by(f64::total_cmp);

    for &t in &knots[..knot_count] {
        if point_aabb_dist_sq(add_scaled3(a, d, t), bmin, bmax) <= r_sq {
            return true;
        }
    }

    for idx in 0..knot_count.saturating_sub(1) {
        let t0 = knots[idx];
        let t1 = knots[idx + 1];
        if t1 <= t0 {
            continue;
        }
        let tm = 0.5 * (t0 + t1);
        let pm = add_scaled3(a, d, tm);
        let mut quad_a = 0.0_f64;
        let mut quad_b = 0.0_f64;
        for i in 0..3 {
            if pm[i] < bmin[i] {
                quad_a += d[i] * d[i];
                quad_b += d[i] * (a[i] - bmin[i]);
            } else if pm[i] > bmax[i] {
                quad_a += d[i] * d[i];
                quad_b += d[i] * (a[i] - bmax[i]);
            }
        }
        if quad_a > 0.0 {
            let t_opt = clamp_f64(-quad_b / quad_a, t0, t1);
            if point_aabb_dist_sq(add_scaled3(a, d, t_opt), bmin, bmax) <= r_sq {
                return true;
            }
        } else if point_aabb_dist_sq(pm, bmin, bmax) <= r_sq {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spatial_query_solver::CollisionMask;

    #[test]
    fn shape_overlap_matrix_covers_aabb_sphere_and_capsule() {
        let aabb = TriggerShape::aabb(Vec3::new(-1.0, -1.0, -1.0), Vec3::new(1.0, 1.0, 1.0));
        let sphere_hit = TriggerShape::sphere(Vec3::new(1.4, 0.0, 0.0), 0.5);
        let sphere_miss = TriggerShape::sphere(Vec3::new(1.6, 0.0, 0.0), 0.5);
        assert!(aabb.overlaps(sphere_hit));
        assert!(sphere_hit.overlaps(aabb));
        assert!(!aabb.overlaps(sphere_miss));

        let cap_diag_hit =
            TriggerShape::capsule(Vec3::new(1.2, -2.0, 0.0), Vec3::new(1.2, 2.0, 0.0), 0.25);
        let cap_diag_miss =
            TriggerShape::capsule(Vec3::new(1.4, -2.0, 0.0), Vec3::new(1.4, 2.0, 0.0), 0.25);
        assert!(aabb.overlaps(cap_diag_hit));
        assert!(cap_diag_hit.overlaps(aabb));
        assert!(!aabb.overlaps(cap_diag_miss));

        let cap_skew_a =
            TriggerShape::capsule(Vec3::new(0.0, 0.0, -1.0), Vec3::new(0.0, 0.0, 1.0), 0.3);
        let cap_skew_b =
            TriggerShape::capsule(Vec3::new(-1.0, 0.5, 0.0), Vec3::new(1.0, 0.5, 0.0), 0.3);
        let cap_skew_far =
            TriggerShape::capsule(Vec3::new(-1.0, 0.8, 0.0), Vec3::new(1.0, 0.8, 0.0), 0.25);
        assert!(cap_skew_a.overlaps(cap_skew_b));
        assert!(!cap_skew_a.overlaps(cap_skew_far));

        let sphere_cap_hit = TriggerShape::sphere(Vec3::new(0.0, 0.0, 1.4), 0.2);
        let sphere_cap_miss = TriggerShape::sphere(Vec3::new(0.0, 0.0, 1.6), 0.2);
        assert!(cap_skew_a.overlaps(sphere_cap_hit));
        assert!(!cap_skew_a.overlaps(sphere_cap_miss));
    }

    #[test]
    fn invalid_and_nan_geometry_degrades_safely_without_panicking() {
        let valid = TriggerShape::sphere(Vec3::ZERO, 1.0);
        let nan_sphere = TriggerShape::sphere(Vec3::new(f32::NAN, 0.0, 0.0), 1.0);
        let neg_sphere = TriggerShape::sphere(Vec3::ZERO, -0.1);
        let inf_aabb = TriggerShape::aabb(Vec3::NEG_ONE, Vec3::new(f32::INFINITY, 1.0, 1.0));
        let inverted_aabb = TriggerShape::aabb(Vec3::ONE, Vec3::NEG_ONE);
        let nan_capsule = TriggerShape::capsule(Vec3::ZERO, Vec3::new(0.0, f32::NAN, 0.0), 0.5);
        let neg_capsule = TriggerShape::capsule(Vec3::ZERO, Vec3::Y, -1.0);

        for invalid in [
            nan_sphere,
            neg_sphere,
            inf_aabb,
            inverted_aabb,
            nan_capsule,
            neg_capsule,
        ] {
            assert!(!invalid.is_valid());
            assert!(!valid.overlaps(invalid));
            assert!(!invalid.overlaps(valid));
            assert!(!invalid.overlaps(invalid));
        }
    }

    #[test]
    fn state_machine_emits_enter_stay_exit_in_deterministic_order() {
        let mut sm = TriggerVolumeStateMachine::new();
        let t1 = TriggerVolumeId::new(1);
        let t2 = TriggerVolumeId::new(2);
        let e1 = TriggerEntityId::new(10);
        let e2 = TriggerEntityId::new(20);

        sm.upsert_trigger(
            t2,
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 2.0)),
        );
        sm.upsert_trigger(
            t1,
            TriggerVolumeConfig::new(TriggerShape::aabb(Vec3::splat(-2.0), Vec3::splat(2.0))),
        );
        sm.upsert_entity(
            e2,
            TriggerEntity::new(TriggerShape::sphere(Vec3::new(0.5, 0.0, 0.0), 0.5)),
        );
        sm.upsert_entity(
            e1,
            TriggerEntity::new(TriggerShape::sphere(Vec3::new(-0.5, 0.0, 0.0), 0.5)),
        );

        let r1 = sm.step();
        assert_eq!(r1.stats.enter_count, 4);
        assert_eq!(r1.stats.stay_count, 0);
        assert_eq!(r1.stats.exit_count, 0);
        assert_eq!(
            r1.events
                .iter()
                .map(|e| (e.trigger_id, e.entity_id, e.kind, e.dwell_ticks))
                .collect::<Vec<_>>(),
            vec![
                (t1, e1, TriggerVolumeEventKind::Enter, 1),
                (t1, e2, TriggerVolumeEventKind::Enter, 1),
                (t2, e1, TriggerVolumeEventKind::Enter, 1),
                (t2, e2, TriggerVolumeEventKind::Enter, 1),
            ]
        );

        let r2 = sm.step();
        assert_eq!(r2.stats.stay_count, 4);
        assert!(
            r2.events
                .iter()
                .all(|e| e.kind == TriggerVolumeEventKind::Stay && e.dwell_ticks == 2)
        );

        sm.set_entity_shape(e1, TriggerShape::sphere(Vec3::new(10.0, 0.0, 0.0), 0.5));
        let r3 = sm.step();
        assert_eq!(r3.stats.exit_count, 2);
        assert_eq!(r3.stats.stay_count, 2);
        assert_eq!(
            r3.events
                .iter()
                .map(|e| (e.trigger_id, e.entity_id, e.kind, e.dwell_ticks))
                .collect::<Vec<_>>(),
            vec![
                (t1, e1, TriggerVolumeEventKind::Exit, 2),
                (t1, e2, TriggerVolumeEventKind::Stay, 3),
                (t2, e1, TriggerVolumeEventKind::Exit, 2),
                (t2, e2, TriggerVolumeEventKind::Stay, 3),
            ]
        );
    }

    #[test]
    fn cooldown_debounce_suppresses_reentry_for_exact_tick_window() {
        let mut sm = TriggerVolumeStateMachine::new();
        let tid = TriggerVolumeId::new(7);
        let eid = TriggerEntityId::new(99);

        sm.upsert_trigger(
            tid,
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 2.0)).with_cooldown_ticks(2),
        );
        sm.upsert_entity(
            eid,
            TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)),
        );

        let r1 = sm.step();
        assert_eq!(r1.stats.enter_count, 1);

        sm.set_entity_shape(eid, TriggerShape::sphere(Vec3::new(10.0, 0.0, 0.0), 0.5));
        let r2 = sm.step();
        assert_eq!(r2.stats.exit_count, 1);
        assert_eq!(sm.cooldown_remaining_ticks(tid, eid), 2);

        sm.set_entity_shape(eid, TriggerShape::sphere(Vec3::ZERO, 0.5));
        let r3 = sm.step();
        assert_eq!(r3.events.len(), 0);
        assert_eq!(r3.stats.cooldown_suppressed_count, 1);
        assert_eq!(sm.cooldown_remaining_ticks(tid, eid), 1);

        let r4 = sm.step();
        assert_eq!(r4.events.len(), 0);
        assert_eq!(r4.stats.cooldown_suppressed_count, 1);
        assert_eq!(sm.cooldown_remaining_ticks(tid, eid), 0);

        let r5 = sm.step();
        assert_eq!(r5.stats.enter_count, 1);
        assert_eq!(r5.events[0].kind, TriggerVolumeEventKind::Enter);
        assert_eq!(r5.events[0].dwell_ticks, 1);
    }

    #[test]
    fn entity_removal_and_trigger_toggle_emit_exit_cleanly() {
        let mut sm = TriggerVolumeStateMachine::new();
        let tid = TriggerVolumeId::new(3);
        let e_keep = TriggerEntityId::new(1);
        let e_drop = TriggerEntityId::new(2);

        sm.upsert_trigger(
            tid,
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 3.0)),
        );
        sm.upsert_entity(
            e_keep,
            TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)),
        );
        sm.upsert_entity(
            e_drop,
            TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)),
        );

        let _ = sm.step();
        assert_eq!(sm.active_overlap_count(), 2);

        sm.remove_entity(e_drop);
        let r2 = sm.step();
        assert_eq!(r2.stats.stay_count, 1);
        assert_eq!(r2.stats.exit_count, 1);
        assert_eq!(r2.events[1].entity_id, e_drop);
        assert_eq!(r2.events[1].kind, TriggerVolumeEventKind::Exit);

        sm.set_trigger_enabled(tid, false);
        let r3 = sm.step();
        assert_eq!(r3.stats.exit_count, 1);
        assert_eq!(r3.events[0].entity_id, e_keep);
        assert_eq!(r3.events[0].kind, TriggerVolumeEventKind::Exit);
        assert_eq!(sm.active_overlap_count(), 0);

        sm.set_trigger_enabled(tid, true);
        let r4 = sm.step();
        assert_eq!(r4.stats.enter_count, 1);
        assert_eq!(r4.events[0].entity_id, e_keep);
        assert_eq!(r4.events[0].kind, TriggerVolumeEventKind::Enter);
    }

    #[test]
    fn layer_mask_filtering_supports_symmetric_and_one_way_modes() {
        let mut sm = TriggerVolumeStateMachine::new();
        let tid_sym = TriggerVolumeId::new(1);
        let tid_one = TriggerVolumeId::new(2);
        let eid = TriggerEntityId::new(10);

        sm.upsert_trigger(
            tid_sym,
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 2.0))
                .with_filter_mask(CollisionFilterMask::new(
                    CollisionMask::SENSOR,
                    CollisionMask::PLAYER,
                ))
                .with_filter_mode(FilterMatchMode::Symmetric),
        );
        sm.upsert_trigger(
            tid_one,
            TriggerVolumeConfig::new(TriggerShape::sphere(Vec3::ZERO, 2.0))
                .with_filter_mask(CollisionFilterMask::new(
                    CollisionMask::SENSOR,
                    CollisionMask::PLAYER,
                ))
                .with_filter_mode(FilterMatchMode::OneWay),
        );
        sm.upsert_entity(
            eid,
            TriggerEntity::new(TriggerShape::sphere(Vec3::ZERO, 0.5)).with_filter_mask(
                CollisionFilterMask::new(CollisionMask::PLAYER, CollisionMask::ENVIRONMENT),
            ),
        );

        let r1 = sm.step();
        assert_eq!(r1.stats.enter_count, 1);
        assert_eq!(r1.stats.layer_filtered_count, 1);
        assert_eq!(r1.events[0].trigger_id, tid_one);
    }
}

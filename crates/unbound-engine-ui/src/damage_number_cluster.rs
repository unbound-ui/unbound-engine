use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec2, hash_to_hex};

pub const DAMAGE_NUMBER_CLUSTER_STATE_HASH_DOMAIN: &str = "unbound.ui.damage_number_cluster.v1";

pub const DAMAGE_NUMBER_CLUSTER_PIE_PARTICIPANT_NAME: &str = "ui_damage_number_cluster";

pub const DEFAULT_DAMAGE_MERGE_WINDOW_TICKS: u64 = 12;

pub const DEFAULT_DAMAGE_MERGE_RADIUS_PX: f32 = 48.0;

pub const DEFAULT_MAX_ACTIVE_DAMAGE_CLUSTERS: usize = 32;

pub const DEFAULT_DAMAGE_MIN_SPACING_PX: f32 = 4.0;

pub const DEFAULT_DAMAGE_LIFETIME_TICKS: u64 = 60;

pub const DEFAULT_DAMAGE_MAX_AVOIDANCE_ITERS: u32 = 16;

pub const DEFAULT_DAMAGE_VIEWPORT_SIZE: Vec2 = Vec2::new(1920.0, 1080.0);

pub const DEFAULT_DAMAGE_CLUSTER_SIZE: Vec2 = Vec2::new(72.0, 28.0);

const AVOIDANCE_EPSILON: f64 = 1e-4;
const AVOIDANCE_PUSH_MARGIN: f64 = 1e-3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DamageClusterId(pub u64);

impl DamageClusterId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DamageTargetId(pub u64);

impl DamageTargetId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DamageKind {
    #[default]
    Normal,
    Critical,
    Heal,
    Shield,
}

impl DamageKind {
    #[must_use]
    pub const fn is_critical(self) -> bool {
        matches!(self, Self::Critical)
    }

    #[inline]
    const fn hash_discriminant(self) -> u32 {
        match self {
            Self::Normal => 1,
            Self::Critical => 2,
            Self::Heal => 3,
            Self::Shield => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DamageEventInput {
    pub target: DamageTargetId,
    pub kind: DamageKind,
    pub amount: i64,
    pub screen_pos: Vec2,
    pub tick: u64,
    pub size_override: Option<Vec2>,
    pub lifetime_override: Option<u64>,
}

impl DamageEventInput {
    #[must_use]
    pub const fn new(
        target: DamageTargetId,
        kind: DamageKind,
        amount: i64,
        screen_pos: Vec2,
        tick: u64,
    ) -> Self {
        Self {
            target,
            kind,
            amount,
            screen_pos,
            tick,
            size_override: None,
            lifetime_override: None,
        }
    }

    #[must_use]
    pub const fn with_size(mut self, size: Vec2) -> Self {
        self.size_override = Some(size);
        self
    }

    #[must_use]
    pub const fn with_lifetime_ticks(mut self, lifetime_ticks: u64) -> Self {
        self.lifetime_override = Some(lifetime_ticks);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActiveDamageCluster {
    pub id: DamageClusterId,
    pub target: DamageTargetId,
    pub kind: DamageKind,
    pub total_amount: i64,
    pub hit_count: u32,
    pub anchor_pos: Vec2,
    pub screen_pos: Vec2,
    pub size: Vec2,
    pub created_tick: u64,
    pub last_merged_tick: u64,
    pub remaining_ticks: u64,
}

impl ActiveDamageCluster {
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        self.kind.is_critical()
    }

    #[must_use]
    pub fn bounds_min_max(&self) -> (Vec2, Vec2) {
        let half_w = self.size.x * 0.5;
        let half_h = self.size.y * 0.5;
        (
            Vec2::new(
                canonical_f32(self.screen_pos.x - half_w),
                canonical_f32(self.screen_pos.y - half_h),
            ),
            Vec2::new(
                canonical_f32(self.screen_pos.x + half_w),
                canonical_f32(self.screen_pos.y + half_h),
            ),
        )
    }

    #[must_use]
    pub fn overlaps_with_spacing(&self, other: &Self, min_spacing: f32) -> bool {
        let spacing = if min_spacing.is_finite() && min_spacing > 0.0 {
            f64::from(min_spacing)
        } else {
            0.0
        };
        let req_dx = (f64::from(self.size.x) + f64::from(other.size.x)) * 0.5 + spacing;
        let req_dy = (f64::from(self.size.y) + f64::from(other.size.y)) * 0.5 + spacing;
        let dx = (f64::from(self.screen_pos.x) - f64::from(other.screen_pos.x)).abs();
        let dy = (f64::from(self.screen_pos.y) - f64::from(other.screen_pos.y)).abs();
        (req_dx - dx) > AVOIDANCE_EPSILON && (req_dy - dy) > AVOIDANCE_EPSILON
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DamageClusterConfig {
    pub merge_window_ticks: u64,
    pub merge_radius_px: f32,
    pub max_active_clusters: usize,
    pub min_spacing_px: f32,
    pub lifetime_ticks: u64,
    pub max_avoidance_iterations: u32,
    pub default_cluster_size: Vec2,
    pub viewport_min: Vec2,
    pub viewport_max: Vec2,
}

impl Default for DamageClusterConfig {
    fn default() -> Self {
        Self {
            merge_window_ticks: DEFAULT_DAMAGE_MERGE_WINDOW_TICKS,
            merge_radius_px: DEFAULT_DAMAGE_MERGE_RADIUS_PX,
            max_active_clusters: DEFAULT_MAX_ACTIVE_DAMAGE_CLUSTERS,
            min_spacing_px: DEFAULT_DAMAGE_MIN_SPACING_PX,
            lifetime_ticks: DEFAULT_DAMAGE_LIFETIME_TICKS,
            max_avoidance_iterations: DEFAULT_DAMAGE_MAX_AVOIDANCE_ITERS,
            default_cluster_size: DEFAULT_DAMAGE_CLUSTER_SIZE,
            viewport_min: Vec2::ZERO,
            viewport_max: DEFAULT_DAMAGE_VIEWPORT_SIZE,
        }
    }
}

impl DamageClusterConfig {
    pub fn validate(&self) -> Result<(), DamageClusterError> {
        if self.max_active_clusters == 0 {
            return Err(DamageClusterError::ZeroCapacity);
        }
        if self.lifetime_ticks == 0 {
            return Err(DamageClusterError::ZeroLifetime);
        }
        if !self.merge_radius_px.is_finite() || self.merge_radius_px < 0.0 {
            return Err(DamageClusterError::InvalidMergeRadius);
        }
        if !self.min_spacing_px.is_finite() || self.min_spacing_px < 0.0 {
            return Err(DamageClusterError::InvalidMinSpacing);
        }
        if !is_valid_positive_size(self.default_cluster_size) {
            return Err(DamageClusterError::InvalidClusterSize);
        }
        if !self.viewport_min.x.is_finite()
            || !self.viewport_min.y.is_finite()
            || !self.viewport_max.x.is_finite()
            || !self.viewport_max.y.is_finite()
            || self.viewport_max.x < self.viewport_min.x
            || self.viewport_max.y < self.viewport_min.y
        {
            return Err(DamageClusterError::InvalidViewportBounds);
        }
        if self.viewport_max.x <= self.viewport_min.x || self.viewport_max.y <= self.viewport_min.y
        {
            return Err(DamageClusterError::ZeroViewport);
        }
        Ok(())
    }

    #[must_use]
    pub fn sanitized(&self) -> Self {
        let merge_radius_px = if self.merge_radius_px.is_finite() && self.merge_radius_px > 0.0 {
            canonical_f32(self.merge_radius_px)
        } else {
            0.0
        };
        let min_spacing_px = if self.min_spacing_px.is_finite() && self.min_spacing_px > 0.0 {
            canonical_f32(self.min_spacing_px)
        } else {
            0.0
        };
        let default_cluster_size = Vec2::new(
            sanitize_positive_f32(self.default_cluster_size.x, DEFAULT_DAMAGE_CLUSTER_SIZE.x),
            sanitize_positive_f32(self.default_cluster_size.y, DEFAULT_DAMAGE_CLUSTER_SIZE.y),
        );
        let min_x = sanitize_f32(self.viewport_min.x);
        let min_y = sanitize_f32(self.viewport_min.y);
        let max_x = sanitize_f32(self.viewport_max.x).max(min_x);
        let max_y = sanitize_f32(self.viewport_max.y).max(min_y);

        Self {
            merge_window_ticks: self.merge_window_ticks,
            merge_radius_px,
            max_active_clusters: self.max_active_clusters,
            min_spacing_px,
            lifetime_ticks: self.lifetime_ticks,
            max_avoidance_iterations: self.max_avoidance_iterations,
            default_cluster_size,
            viewport_min: Vec2::new(canonical_f32(min_x), canonical_f32(min_y)),
            viewport_max: Vec2::new(canonical_f32(max_x), canonical_f32(max_y)),
        }
    }

    #[must_use]
    pub fn is_zero_viewport(&self) -> bool {
        !self.viewport_min.x.is_finite()
            || !self.viewport_min.y.is_finite()
            || !self.viewport_max.x.is_finite()
            || !self.viewport_max.y.is_finite()
            || self.viewport_max.x <= self.viewport_min.x
            || self.viewport_max.y <= self.viewport_min.y
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DamageClusterSubmitOutcome {
    Created {
        id: DamageClusterId,
        evicted: Option<DamageClusterId>,
    },
    Merged {
        id: DamageClusterId,
        total_amount: i64,
        hit_count: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DamageClusterTickReport {
    pub tick: u64,
    pub expired_count: usize,
    pub active_count: usize,
    pub avoidance_iterations: u32,
    pub overlap_pairs_remaining: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DamageClusterError {
    InvalidScreenPosition,
    InvalidClusterSize,
    InvalidMergeRadius,
    InvalidMinSpacing,
    InvalidViewportBounds,
    ZeroViewport,
    ZeroCapacity,
    ZeroLifetime,
    TickRegression {
        current_tick: u64,
        requested_tick: u64,
    },
}

impl fmt::Display for DamageClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScreenPosition => {
                f.write_str("damage screen position must contain finite coordinates")
            }
            Self::InvalidClusterSize => {
                f.write_str("damage cluster size must contain finite positive extents")
            }
            Self::InvalidMergeRadius => {
                f.write_str("damage merge_radius_px must be finite and non-negative")
            }
            Self::InvalidMinSpacing => {
                f.write_str("damage min_spacing_px must be finite and non-negative")
            }
            Self::InvalidViewportBounds => {
                f.write_str("damage viewport bounds must be finite with max >= min")
            }
            Self::ZeroViewport => {
                f.write_str("damage viewport width and height must be greater than 0")
            }
            Self::ZeroCapacity => {
                f.write_str("damage cluster max_active_clusters must be greater than 0")
            }
            Self::ZeroLifetime => f.write_str("damage lifetime_ticks must be greater than 0"),
            Self::TickRegression {
                current_tick,
                requested_tick,
            } => write!(
                f,
                "damage cluster tick regression: requested {requested_tick} < current {current_tick}"
            ),
        }
    }
}

impl std::error::Error for DamageClusterError {}

#[derive(Debug, Clone)]
struct DamageNumberClustererPieSnapshot {
    config: DamageClusterConfig,
    clusters: BTreeMap<DamageClusterId, ActiveDamageCluster>,
    next_cluster_id: u64,
    current_tick: u64,
}

#[derive(Debug, Clone)]
pub struct DamageNumberClusterer {
    config: DamageClusterConfig,
    clusters: BTreeMap<DamageClusterId, ActiveDamageCluster>,
    next_cluster_id: u64,
    current_tick: u64,
    pie_snapshot: Option<DamageNumberClustererPieSnapshot>,
}

impl Default for DamageNumberClusterer {
    fn default() -> Self {
        Self::new(DamageClusterConfig::default())
    }
}

impl DamageNumberClusterer {
    #[must_use]
    pub fn new(config: DamageClusterConfig) -> Self {
        Self {
            config: config.sanitized(),
            clusters: BTreeMap::new(),
            next_cluster_id: 1,
            current_tick: 0,
            pie_snapshot: None,
        }
    }

    pub fn try_new(config: DamageClusterConfig) -> Result<Self, DamageClusterError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    #[must_use]
    pub const fn config(&self) -> DamageClusterConfig {
        self.config
    }

    pub fn set_config(&mut self, config: DamageClusterConfig) {
        self.config = config.sanitized();
        self.enforce_capacity_limit();
        self.clamp_all_to_viewport();
    }

    pub fn try_set_config(
        &mut self,
        config: DamageClusterConfig,
    ) -> Result<(), DamageClusterError> {
        config.validate()?;
        self.set_config(config);
        Ok(())
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn next_cluster_id(&self) -> u64 {
        self.next_cluster_id
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.clusters.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.clusters.is_empty()
    }

    #[must_use]
    pub fn get(&self, id: DamageClusterId) -> Option<&ActiveDamageCluster> {
        self.clusters.get(&id)
    }

    pub fn active_clusters(&self) -> impl Iterator<Item = &ActiveDamageCluster> {
        self.clusters.values()
    }

    pub fn remove_cluster(&mut self, id: DamageClusterId) -> Option<ActiveDamageCluster> {
        self.clusters.remove(&id)
    }

    pub fn clear_runtime_state(&mut self) {
        self.clusters.clear();
        self.next_cluster_id = 1;
        self.current_tick = 0;
    }

    pub fn submit(
        &mut self,
        event: DamageEventInput,
    ) -> Result<DamageClusterSubmitOutcome, DamageClusterError> {
        if !event.screen_pos.x.is_finite() || !event.screen_pos.y.is_finite() {
            return Err(DamageClusterError::InvalidScreenPosition);
        }
        let size = match event.size_override {
            Some(sz) => {
                if !is_valid_positive_size(sz) {
                    return Err(DamageClusterError::InvalidClusterSize);
                }
                Vec2::new(canonical_f32(sz.x), canonical_f32(sz.y))
            }
            None => self.config.default_cluster_size,
        };
        if event.tick < self.current_tick {
            return Err(DamageClusterError::TickRegression {
                current_tick: self.current_tick,
                requested_tick: event.tick,
            });
        }

        let delta = event.tick.saturating_sub(self.current_tick);
        if delta > 0 {
            self.current_tick = event.tick;
            let _ = self.decay_and_prune(delta);
        }

        let lifetime = event
            .lifetime_override
            .unwrap_or(self.config.lifetime_ticks);
        if lifetime == 0 {
            return Err(DamageClusterError::ZeroLifetime);
        }

        let clean_pos = Vec2::new(
            canonical_f32(event.screen_pos.x),
            canonical_f32(event.screen_pos.y),
        );

        if let Some(merge_id) =
            self.find_merge_target(event.target, event.kind, clean_pos, event.tick)
            && let Some(existing) = self.clusters.get_mut(&merge_id)
        {
            existing.total_amount = existing.total_amount.saturating_add(event.amount);
            existing.hit_count = existing.hit_count.saturating_add(1);
            existing.anchor_pos = clean_pos;
            existing.last_merged_tick = event.tick;
            existing.remaining_ticks = lifetime;
            let total_amount = existing.total_amount;
            let hit_count = existing.hit_count;
            return Ok(DamageClusterSubmitOutcome::Merged {
                id: merge_id,
                total_amount,
                hit_count,
            });
        }

        if self.config.max_active_clusters == 0 {
            return Err(DamageClusterError::ZeroCapacity);
        }

        let evicted = if self.clusters.len() >= self.config.max_active_clusters {
            let victim = self.select_eviction_victim();
            if let Some(victim_id) = victim {
                let _ = self.clusters.remove(&victim_id);
            }
            victim
        } else {
            None
        };

        let id = DamageClusterId(self.next_cluster_id);
        self.next_cluster_id = self.next_cluster_id.saturating_add(1);

        let clamped_pos = clamp_center_to_viewport(
            clean_pos,
            size,
            self.config.viewport_min,
            self.config.viewport_max,
        );

        let cluster = ActiveDamageCluster {
            id,
            target: event.target,
            kind: event.kind,
            total_amount: event.amount,
            hit_count: 1,
            anchor_pos: clean_pos,
            screen_pos: clamped_pos,
            size,
            created_tick: event.tick,
            last_merged_tick: event.tick,
            remaining_ticks: lifetime,
        };
        self.clusters.insert(id, cluster);

        Ok(DamageClusterSubmitOutcome::Created { id, evicted })
    }

    pub fn step_to(&mut self, tick: u64) -> Result<DamageClusterTickReport, DamageClusterError> {
        if tick < self.current_tick {
            return Err(DamageClusterError::TickRegression {
                current_tick: self.current_tick,
                requested_tick: tick,
            });
        }
        let delta = tick.saturating_sub(self.current_tick);
        self.current_tick = tick;
        let expired_count = if delta > 0 {
            self.decay_and_prune(delta)
        } else {
            0
        };
        let avoidance_iterations = self.resolve_avoidance();
        let overlap_pairs_remaining = self.count_overlap_pairs();

        Ok(DamageClusterTickReport {
            tick: self.current_tick,
            expired_count,
            active_count: self.clusters.len(),
            avoidance_iterations,
            overlap_pairs_remaining,
        })
    }

    pub fn step_by(&mut self, delta_ticks: u64) -> DamageClusterTickReport {
        let target_tick = self.current_tick.saturating_add(delta_ticks);
        let delta = target_tick.saturating_sub(self.current_tick);
        self.current_tick = target_tick;
        let expired_count = if delta > 0 {
            self.decay_and_prune(delta)
        } else {
            0
        };
        let avoidance_iterations = self.resolve_avoidance();
        let overlap_pairs_remaining = self.count_overlap_pairs();

        DamageClusterTickReport {
            tick: self.current_tick,
            expired_count,
            active_count: self.clusters.len(),
            avoidance_iterations,
            overlap_pairs_remaining,
        }
    }

    #[must_use]
    pub fn count_overlap_pairs(&self) -> usize {
        if self.clusters.len() < 2 {
            return 0;
        }
        let items: Vec<&ActiveDamageCluster> = self.clusters.values().collect();
        let mut count = 0usize;
        for i in 0..items.len() {
            for j in (i + 1)..items.len() {
                if items[i].overlaps_with_spacing(items[j], self.config.min_spacing_px) {
                    count = count.saturating_add(1);
                }
            }
        }
        count
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(DAMAGE_NUMBER_CLUSTER_STATE_HASH_DOMAIN);

        hasher.write_u64(self.config.merge_window_ticks);
        hasher.write_f32(canonical_f32(self.config.merge_radius_px));
        hasher.write_u64(self.config.max_active_clusters as u64);
        hasher.write_f32(canonical_f32(self.config.min_spacing_px));
        hasher.write_u64(self.config.lifetime_ticks);
        hasher.write_u32(self.config.max_avoidance_iterations);
        hasher.write_vec2(canonical_vec2(self.config.default_cluster_size));
        hasher.write_vec2(canonical_vec2(self.config.viewport_min));
        hasher.write_vec2(canonical_vec2(self.config.viewport_max));

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_cluster_id);

        hasher.write_u64(self.clusters.len() as u64);
        for cluster in self.clusters.values() {
            hasher.write_u64(cluster.id.0);
            hasher.write_u64(cluster.target.0);
            hasher.write_u32(cluster.kind.hash_discriminant());
            hasher.write_i64(cluster.total_amount);
            hasher.write_u32(cluster.hit_count);
            hasher.write_vec2(canonical_vec2(cluster.anchor_pos));
            hasher.write_vec2(canonical_vec2(cluster.screen_pos));
            hasher.write_vec2(canonical_vec2(cluster.size));
            hasher.write_u64(cluster.created_tick);
            hasher.write_u64(cluster.last_merged_tick);
            hasher.write_u64(cluster.remaining_ticks);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn decay_and_prune(&mut self, delta_ticks: u64) -> usize {
        let before = self.clusters.len();
        self.clusters.retain(|_, cluster| {
            cluster.remaining_ticks = cluster.remaining_ticks.saturating_sub(delta_ticks);
            cluster.remaining_ticks > 0
        });
        before.saturating_sub(self.clusters.len())
    }

    fn enforce_capacity_limit(&mut self) {
        while self.clusters.len() > self.config.max_active_clusters {
            if let Some(victim_id) = self.select_eviction_victim() {
                let _ = self.clusters.remove(&victim_id);
            } else {
                break;
            }
        }
    }

    fn select_eviction_victim(&self) -> Option<DamageClusterId> {
        self.clusters
            .values()
            .min_by_key(|cluster| (cluster.remaining_ticks, cluster.is_critical(), cluster.id))
            .map(|cluster| cluster.id)
    }

    fn find_merge_target(
        &self,
        target: DamageTargetId,
        kind: DamageKind,
        screen_pos: Vec2,
        tick: u64,
    ) -> Option<DamageClusterId> {
        let merge_radius = f64::from(self.config.merge_radius_px);
        let mut best: Option<(f64, DamageClusterId)> = None;
        for cluster in self.clusters.values() {
            if cluster.target != target || cluster.kind != kind {
                continue;
            }
            if tick.saturating_sub(cluster.last_merged_tick) > self.config.merge_window_ticks {
                continue;
            }
            let dx = f64::from(screen_pos.x) - f64::from(cluster.anchor_pos.x);
            let dy = f64::from(screen_pos.y) - f64::from(cluster.anchor_pos.y);
            let dist = dx.hypot(dy);
            if !dist.is_finite() || dist > merge_radius {
                continue;
            }
            match best {
                None => best = Some((dist, cluster.id)),
                Some((best_dist, best_id)) => {
                    if dist < best_dist || (dist == best_dist && cluster.id < best_id) {
                        best = Some((dist, cluster.id));
                    }
                }
            }
        }
        best.map(|(_, id)| id)
    }

    fn clamp_all_to_viewport(&mut self) {
        let vp_min = self.config.viewport_min;
        let vp_max = self.config.viewport_max;
        for cluster in self.clusters.values_mut() {
            cluster.screen_pos =
                clamp_center_to_viewport(cluster.screen_pos, cluster.size, vp_min, vp_max);
        }
    }

    fn resolve_avoidance(&mut self) -> u32 {
        if self.clusters.is_empty() {
            return 0;
        }
        self.clamp_all_to_viewport();
        if self.clusters.len() < 2
            || self.config.max_avoidance_iterations == 0
            || self.config.is_zero_viewport()
        {
            return 0;
        }

        let vp_min_x = f64::from(self.config.viewport_min.x);
        let vp_min_y = f64::from(self.config.viewport_min.y);
        let vp_max_x = f64::from(self.config.viewport_max.x);
        let vp_max_y = f64::from(self.config.viewport_max.y);
        let vp_width = (vp_max_x - vp_min_x).max(0.0);
        let vp_height = (vp_max_y - vp_min_y).max(0.0);
        let spacing = f64::from(self.config.min_spacing_px);

        let ids: Vec<DamageClusterId> = self.clusters.keys().copied().collect();
        let mut nodes: Vec<(f64, f64, f64, f64)> = self
            .clusters
            .values()
            .map(|c| {
                (
                    f64::from(c.screen_pos.x),
                    f64::from(c.screen_pos.y),
                    f64::from(c.size.x),
                    f64::from(c.size.y),
                )
            })
            .collect();

        let mut iterations_run = 0u32;
        for _ in 0..self.config.max_avoidance_iterations {
            let mut moved_any = false;
            iterations_run = iterations_run.saturating_add(1);

            for j in 1..nodes.len() {
                for i in 0..j {
                    let (xi, yi, wi, hi) = nodes[i];
                    let (xj, yj, wj, hj) = nodes[j];

                    let req_dx = (wi + wj) * 0.5 + spacing;
                    let req_dy = (hi + hj) * 0.5 + spacing;
                    let dx = xj - xi;
                    let dy = yj - yi;
                    let overlap_x = req_dx - dx.abs();
                    let overlap_y = req_dy - dy.abs();

                    if overlap_x <= AVOIDANCE_EPSILON || overlap_y <= AVOIDANCE_EPSILON {
                        continue;
                    }

                    let can_fit_y = vp_height >= (hi + hj + spacing);
                    let can_fit_x = vp_width >= (wi + wj + spacing);
                    let prefer_vertical = (overlap_y <= overlap_x && can_fit_y) || !can_fit_x;

                    let v_sign = if dy > 0.0 { 1.0 } else { -1.0 };
                    let h_sign = if dx < 0.0 { -1.0 } else { 1.0 };

                    let y_primary = clamp_axis_f64(
                        yi + v_sign * (req_dy + AVOIDANCE_PUSH_MARGIN),
                        hj * 0.5,
                        vp_min_y,
                        vp_max_y,
                    );
                    let y_alt = clamp_axis_f64(
                        yi - v_sign * (req_dy + AVOIDANCE_PUSH_MARGIN),
                        hj * 0.5,
                        vp_min_y,
                        vp_max_y,
                    );
                    let x_primary = clamp_axis_f64(
                        xi + h_sign * (req_dx + AVOIDANCE_PUSH_MARGIN),
                        wj * 0.5,
                        vp_min_x,
                        vp_max_x,
                    );
                    let x_alt = clamp_axis_f64(
                        xi - h_sign * (req_dx + AVOIDANCE_PUSH_MARGIN),
                        wj * 0.5,
                        vp_min_x,
                        vp_max_x,
                    );

                    let candidates = if prefer_vertical {
                        [(xj, y_primary), (xj, y_alt), (x_primary, yj), (x_alt, yj)]
                    } else {
                        [(x_primary, yj), (x_alt, yj), (xj, y_primary), (xj, y_alt)]
                    };

                    let mut resolved = false;
                    for (cx, cy) in candidates {
                        let clear_x = (cx - xi).abs() >= req_dx - AVOIDANCE_EPSILON;
                        let clear_y = (cy - yi).abs() >= req_dy - AVOIDANCE_EPSILON;
                        if clear_x || clear_y {
                            if (cx - xj).abs() > 1e-7 || (cy - yj).abs() > 1e-7 {
                                nodes[j].0 = cx;
                                nodes[j].1 = cy;
                                moved_any = true;
                            }
                            resolved = true;
                            break;
                        }
                    }

                    if !resolved {
                        let (new_yi, new_yj) = separate_axis(
                            yi,
                            yj,
                            hi * 0.5,
                            hj * 0.5,
                            overlap_y + AVOIDANCE_PUSH_MARGIN,
                            vp_min_y,
                            vp_max_y,
                        );
                        let (new_xi, new_xj) = separate_axis(
                            xi,
                            xj,
                            wi * 0.5,
                            wj * 0.5,
                            overlap_x + AVOIDANCE_PUSH_MARGIN,
                            vp_min_x,
                            vp_max_x,
                        );
                        if (new_yi - yi).abs() > 1e-7
                            || (new_yj - yj).abs() > 1e-7
                            || (new_xi - xi).abs() > 1e-7
                            || (new_xj - xj).abs() > 1e-7
                        {
                            nodes[i].0 = new_xi;
                            nodes[j].0 = new_xj;
                            nodes[i].1 = new_yi;
                            nodes[j].1 = new_yj;
                            moved_any = true;
                        }
                    }
                }
            }

            if !moved_any {
                break;
            }
        }

        for (id, (x, y, _, _)) in ids.into_iter().zip(nodes) {
            if let Some(cluster) = self.clusters.get_mut(&id) {
                cluster.screen_pos = Vec2::new(
                    canonical_f32(sanitize_f32(x as f32)),
                    canonical_f32(sanitize_f32(y as f32)),
                );
            }
        }

        iterations_run
    }
}

impl PieParticipant for DamageNumberClusterer {
    fn participant_name(&self) -> &'static str {
        DAMAGE_NUMBER_CLUSTER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DamageNumberClustererPieSnapshot {
            config: self.config,
            clusters: self.clusters.clone(),
            next_cluster_id: self.next_cluster_id,
            current_tick: self.current_tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.clusters = snapshot.clusters;
            self.next_cluster_id = snapshot.next_cluster_id;
            self.current_tick = snapshot.current_tick;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        DamageNumberClusterer::state_hash(self)
    }
}

fn separate_axis(
    pos_i: f64,
    pos_j: f64,
    half_i: f64,
    half_j: f64,
    push_total: f64,
    min_bound: f64,
    max_bound: f64,
) -> (f64, f64) {
    let dir = if pos_j < pos_i { -1.0 } else { 1.0 };
    let half_push = push_total * 0.5;

    let raw_i = pos_i - dir * half_push;
    let raw_j = pos_j + dir * half_push;

    let mut new_i = clamp_axis_f64(raw_i, half_i, min_bound, max_bound);
    let mut new_j = clamp_axis_f64(raw_j, half_j, min_bound, max_bound);

    let lost_i = (raw_i - new_i).abs();
    let lost_j = (raw_j - new_j).abs();

    if lost_i > 1e-7 {
        new_j = clamp_axis_f64(new_j + dir * lost_i, half_j, min_bound, max_bound);
    }
    if lost_j > 1e-7 {
        new_i = clamp_axis_f64(new_i - dir * lost_j, half_i, min_bound, max_bound);
    }

    (new_i, new_j)
}

#[inline]
fn clamp_axis_f64(pos: f64, half_extent: f64, min_bound: f64, max_bound: f64) -> f64 {
    let lo = min_bound + half_extent;
    let hi = max_bound - half_extent;
    if lo > hi {
        (min_bound + max_bound) * 0.5
    } else {
        pos.clamp(lo, hi)
    }
}

#[inline]
fn clamp_center_to_viewport(pos: Vec2, size: Vec2, vp_min: Vec2, vp_max: Vec2) -> Vec2 {
    let x = clamp_axis_f64(
        f64::from(sanitize_f32(pos.x)),
        f64::from(size.x) * 0.5,
        f64::from(vp_min.x),
        f64::from(vp_max.x),
    );
    let y = clamp_axis_f64(
        f64::from(sanitize_f32(pos.y)),
        f64::from(size.y) * 0.5,
        f64::from(vp_min.y),
        f64::from(vp_max.y),
    );
    Vec2::new(
        canonical_f32(sanitize_f32(x as f32)),
        canonical_f32(sanitize_f32(y as f32)),
    )
}

#[inline]
fn is_valid_positive_size(size: Vec2) -> bool {
    size.x.is_finite() && size.y.is_finite() && size.x > 0.0 && size.y > 0.0
}

#[inline]
fn sanitize_positive_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        canonical_f32(value)
    } else {
        fallback
    }
}

#[inline]
fn sanitize_f32(value: f32) -> f32 {
    if value.is_finite() { value } else { 0.0 }
}

#[inline]
fn canonical_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn canonical_vec2(value: Vec2) -> Vec2 {
    Vec2::new(canonical_f32(value.x), canonical_f32(value.y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_and_zero_bounds() {
        assert_eq!(
            DamageClusterConfig {
                max_active_clusters: 0,
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::ZeroCapacity)
        );
        assert_eq!(
            DamageClusterConfig {
                lifetime_ticks: 0,
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::ZeroLifetime)
        );
        assert_eq!(
            DamageClusterConfig {
                merge_radius_px: -1.0,
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::InvalidMergeRadius)
        );
        assert_eq!(
            DamageClusterConfig {
                min_spacing_px: f32::NAN,
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::InvalidMinSpacing)
        );
        assert_eq!(
            DamageClusterConfig {
                default_cluster_size: Vec2::new(0.0, 20.0),
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::InvalidClusterSize)
        );
        assert_eq!(
            DamageClusterConfig {
                viewport_min: Vec2::new(100.0, 100.0),
                viewport_max: Vec2::new(100.0, 200.0),
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::ZeroViewport)
        );
        assert_eq!(
            DamageClusterConfig {
                viewport_min: Vec2::new(200.0, 100.0),
                viewport_max: Vec2::new(100.0, 200.0),
                ..DamageClusterConfig::default()
            }
            .validate(),
            Err(DamageClusterError::InvalidViewportBounds)
        );
    }
}

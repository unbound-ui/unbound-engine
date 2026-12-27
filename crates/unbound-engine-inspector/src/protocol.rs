use std::collections::BTreeSet;
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_3d_render::contract::strategy::ViewportRole;
use unbound_3d_render::render_graph::{PassChannelRemap, PassInspectionTarget};
use unbound_3d_render::{PassCaptureTarget, RenderDiagnosticsSnapshot, RenderPassStatus};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    DeterministicRng, EngineApp, FixedTimestepClock, HashLayer, LayeredWorldHash,
    canonical_f32_bits, canonical_f64_bits, hash_rng_clock, hash_to_hex,
};

use crate::error::InspectorError;
use crate::registry::{
    EntitySnapshot, InspectorComponentRegistry, SnapshotFieldKind, extract_entity_persistent_id,
    extract_entity_world_position, find_entity_by_bits, normalize_zero_f32,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnapshotFormat {
    Json,
    Ron,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SubsystemHashes {
    pub physics_hash: [u8; 32],
    pub nav_hash: [u8; 32],
    pub input_hash: [u8; 32],
    pub animation_hash: [u8; 32],
}

impl SubsystemHashes {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            physics_hash: [0; 32],
            nav_hash: [0; 32],
            input_hash: [0; 32],
            animation_hash: [0; 32],
        }
    }

    #[must_use]
    pub const fn with_physics(mut self, hash: [u8; 32]) -> Self {
        self.physics_hash = hash;
        self
    }

    #[must_use]
    pub const fn with_nav(mut self, hash: [u8; 32]) -> Self {
        self.nav_hash = hash;
        self
    }

    #[must_use]
    pub const fn with_input(mut self, hash: [u8; 32]) -> Self {
        self.input_hash = hash;
        self
    }

    #[must_use]
    pub const fn with_animation(mut self, hash: [u8; 32]) -> Self {
        self.animation_hash = hash;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SerializedLayeredWorldHash {
    pub ecs_hash: String,
    pub physics_hash: String,
    pub nav_hash: String,
    pub input_hash: String,
    pub rng_clock_hash: String,
    pub animation_hash: String,
    pub world_hash: String,
}

impl Default for SerializedLayeredWorldHash {
    fn default() -> Self {
        Self::from_layered(&LayeredWorldHash::default())
    }
}

impl From<LayeredWorldHash> for SerializedLayeredWorldHash {
    fn from(value: LayeredWorldHash) -> Self {
        Self::from_layered(&value)
    }
}

impl From<&LayeredWorldHash> for SerializedLayeredWorldHash {
    fn from(value: &LayeredWorldHash) -> Self {
        Self::from_layered(value)
    }
}

impl SerializedLayeredWorldHash {
    #[must_use]
    pub fn from_layered(hash: &LayeredWorldHash) -> Self {
        Self {
            ecs_hash: hash_to_hex(&hash.ecs_hash),
            physics_hash: hash_to_hex(&hash.physics_hash),
            nav_hash: hash_to_hex(&hash.nav_hash),
            input_hash: hash_to_hex(&hash.input_hash),
            rng_clock_hash: hash_to_hex(&hash.rng_clock_hash),
            animation_hash: hash_to_hex(&hash.animation_hash),
            world_hash: hash_to_hex(&hash.world_hash),
        }
    }

    pub fn to_layered(&self) -> Result<LayeredWorldHash, InspectorError> {
        let ecs = decode_hex_32("ecs_hash", &self.ecs_hash)?;
        let physics = decode_hex_32("physics_hash", &self.physics_hash)?;
        let nav = decode_hex_32("nav_hash", &self.nav_hash)?;
        let input = decode_hex_32("input_hash", &self.input_hash)?;
        let rng_clock = decode_hex_32("rng_clock_hash", &self.rng_clock_hash)?;
        let animation = decode_hex_32("animation_hash", &self.animation_hash)?;
        let expected_world = decode_hex_32("world_hash", &self.world_hash)?;

        let layered = LayeredWorldHash::from_layers(ecs, physics, nav, input, rng_clock, animation);
        if layered.world_hash != expected_world {
            return Err(InspectorError::BisectValidation {
                message: "serialized world_hash does not match recomputed 6-layer BLAKE3 hash"
                    .to_owned(),
            });
        }
        Ok(layered)
    }

    #[must_use]
    pub fn layer_hex(&self, layer: HashLayer) -> &str {
        match layer {
            HashLayer::Ecs => &self.ecs_hash,
            HashLayer::Physics => &self.physics_hash,
            HashLayer::Nav => &self.nav_hash,
            HashLayer::Input => &self.input_hash,
            HashLayer::RngClock => &self.rng_clock_hash,
            HashLayer::Animation => &self.animation_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FrameBudgetSummary {
    pub fixed_dt_ms: f32,
    pub max_frame_dt_ms: f32,
    pub max_fixed_steps_per_frame: u32,
    pub time_scale: f32,
    pub accumulator_ms: f32,
    pub interpolation_alpha: f32,
    pub frame_dt_ms: f32,
    pub budget_utilization: f32,
    pub clamped: bool,
}

impl FrameBudgetSummary {
    #[must_use]
    pub fn from_clock(clock: &FixedTimestepClock, frame_dt_seconds: f32) -> Self {
        let fixed_dt = clock.fixed_dt();
        let max_frame_dt = clock.max_frame_dt();
        let fixed_dt_ms = fixed_dt * 1000.0;
        let max_frame_dt_ms = max_frame_dt * 1000.0;
        let max_fixed_steps_per_frame = if fixed_dt > 0.0 {
            (max_frame_dt / fixed_dt).floor().max(1.0) as u32
        } else {
            1
        };
        let safe_frame_dt = if frame_dt_seconds.is_finite() && frame_dt_seconds > 0.0 {
            frame_dt_seconds
        } else {
            0.0
        };
        let frame_dt_ms = safe_frame_dt * 1000.0;
        let budget_utilization = if fixed_dt_ms > 0.0 {
            frame_dt_ms / fixed_dt_ms
        } else {
            0.0
        };
        let clamped = safe_frame_dt > max_frame_dt;

        Self {
            fixed_dt_ms,
            max_frame_dt_ms,
            max_fixed_steps_per_frame,
            time_scale: clock.time_scale(),
            accumulator_ms: clock.accumulator() * 1000.0,
            interpolation_alpha: clock.alpha(),
            frame_dt_ms,
            budget_utilization,
            clamped,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityQuery {
    pub component: Option<String>,
    pub entity_bits: Option<u64>,
    pub offset: usize,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentTypeMask {
    #[serde(default)]
    pub required_bits: u64,
    #[serde(default)]
    pub any_bits: u64,
    #[serde(default)]
    pub excluded_bits: u64,
    #[serde(default)]
    pub required_components: BTreeSet<String>,
    #[serde(default)]
    pub any_components: BTreeSet<String>,
    #[serde(default)]
    pub excluded_components: BTreeSet<String>,
}

impl ComponentTypeMask {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.required_bits == 0
            && self.any_bits == 0
            && self.excluded_bits == 0
            && self.required_components.is_empty()
            && self.any_components.is_empty()
            && self.excluded_components.is_empty()
    }

    #[must_use]
    pub const fn with_required_bits(mut self, bits: u64) -> Self {
        self.required_bits |= bits;
        self
    }

    #[must_use]
    pub const fn with_any_bits(mut self, bits: u64) -> Self {
        self.any_bits |= bits;
        self
    }

    #[must_use]
    pub const fn with_excluded_bits(mut self, bits: u64) -> Self {
        self.excluded_bits |= bits;
        self
    }

    #[must_use]
    pub fn with_required_component(mut self, name: impl Into<String>) -> Self {
        self.required_components.insert(name.into());
        self
    }

    #[must_use]
    pub fn with_any_component(mut self, name: impl Into<String>) -> Self {
        self.any_components.insert(name.into());
        self
    }

    #[must_use]
    pub fn with_excluded_component(mut self, name: impl Into<String>) -> Self {
        self.excluded_components.insert(name.into());
        self
    }

    #[must_use]
    pub fn matches(&self, entity_mask_bits: u64, snapshot: &EntitySnapshot) -> bool {
        if (entity_mask_bits & self.required_bits) != self.required_bits {
            return false;
        }
        if self.any_bits != 0 && (entity_mask_bits & self.any_bits) == 0 {
            return false;
        }
        if (entity_mask_bits & self.excluded_bits) != 0 {
            return false;
        }
        for req in &self.required_components {
            if !snapshot.components.iter().any(|c| c.name == *req) {
                return false;
            }
        }
        if !self.any_components.is_empty()
            && !snapshot
                .components
                .iter()
                .any(|c| self.any_components.contains(&c.name))
        {
            return false;
        }
        if snapshot
            .components
            .iter()
            .any(|c| self.excluded_components.contains(&c.name))
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SpatialAabb {
    pub min: [f32; 3],
    pub max: [f32; 3],
}

impl SpatialAabb {
    #[must_use]
    pub fn new(min: [f32; 3], max: [f32; 3]) -> Self {
        Self {
            min: [
                normalize_zero_f32(min[0].min(max[0])),
                normalize_zero_f32(min[1].min(max[1])),
                normalize_zero_f32(min[2].min(max[2])),
            ],
            max: [
                normalize_zero_f32(min[0].max(max[0])),
                normalize_zero_f32(min[1].max(max[1])),
                normalize_zero_f32(min[2].max(max[2])),
            ],
        }
    }

    #[must_use]
    pub fn contains_point(&self, point: [f32; 3]) -> bool {
        let min_x = self.min[0].min(self.max[0]);
        let max_x = self.min[0].max(self.max[0]);
        let min_y = self.min[1].min(self.max[1]);
        let max_y = self.min[1].max(self.max[1]);
        let min_z = self.min[2].min(self.max[2]);
        let max_z = self.min[2].max(self.max[2]);

        point[0].is_finite()
            && point[1].is_finite()
            && point[2].is_finite()
            && point[0] >= min_x
            && point[0] <= max_x
            && point[1] >= min_y
            && point[1] <= max_y
            && point[2] >= min_z
            && point[2] <= max_z
    }

    #[must_use]
    pub fn intersects(&self, other_min: [f32; 3], other_max: [f32; 3]) -> bool {
        for axis in 0..3 {
            let a_min = self.min[axis].min(self.max[axis]);
            let a_max = self.min[axis].max(self.max[axis]);
            let b_min = other_min[axis].min(other_max[axis]);
            let b_max = other_min[axis].max(other_max[axis]);
            if a_max < b_min || b_max < a_min {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotCursor {
    pub after_entity_bits: u64,
    pub query_fingerprint: String,
}

impl SnapshotCursor {
    #[must_use]
    pub fn new(after_entity_bits: u64, query_fingerprint: impl Into<String>) -> Self {
        Self {
            after_entity_bits,
            query_fingerprint: query_fingerprint.into(),
        }
    }

    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(20 + self.query_fingerprint.len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut String) {
        out.clear();
        let _ = write!(
            out,
            "v1:{:016x}:{}",
            self.after_entity_bits, self.query_fingerprint
        );
    }

    pub fn decode(token: &str) -> Result<Self, InspectorError> {
        let mut parts = token.split(':');
        let version = parts.next();
        let bits_hex = parts.next();
        let fingerprint = parts.next();
        let extra = parts.next();

        if version != Some("v1") || extra.is_some() {
            return Err(InspectorError::Serialization {
                format: "cursor",
                message: format!("invalid snapshot cursor format: `{token}`"),
            });
        }
        let bits_hex = bits_hex.ok_or_else(|| InspectorError::Serialization {
            format: "cursor",
            message: "missing entity_bits segment in snapshot cursor".to_owned(),
        })?;
        let fingerprint = fingerprint.ok_or_else(|| InspectorError::Serialization {
            format: "cursor",
            message: "missing query_fingerprint segment in snapshot cursor".to_owned(),
        })?;
        if bits_hex.len() != 16 {
            return Err(InspectorError::Serialization {
                format: "cursor",
                message: format!(
                    "invalid entity_bits hex length in snapshot cursor: expected 16, got {}",
                    bits_hex.len()
                ),
            });
        }
        let after_entity_bits =
            u64::from_str_radix(bits_hex, 16).map_err(|err| InspectorError::Serialization {
                format: "cursor",
                message: format!("invalid entity_bits hex in snapshot cursor: {err}"),
            })?;
        let _ = decode_hex_32("cursor.query_fingerprint", fingerprint).map_err(|_| {
            InspectorError::Serialization {
                format: "cursor",
                message: "invalid query_fingerprint hex in snapshot cursor".to_owned(),
            }
        })?;

        Ok(Self {
            after_entity_bits,
            query_fingerprint: fingerprint.to_owned(),
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EntityFilterQuery {
    #[serde(default)]
    pub component_mask: ComponentTypeMask,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_id_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spatial_aabb: Option<SpatialAabb>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl From<EntityQuery> for EntityFilterQuery {
    fn from(legacy: EntityQuery) -> Self {
        let mut mask = ComponentTypeMask::new();
        if let Some(comp) = legacy.component {
            mask = mask.with_required_component(comp);
        }
        Self {
            component_mask: mask,
            entity_bits: legacy.entity_bits,
            persistent_id_prefix: None,
            spatial_aabb: None,
            cursor: None,
            offset: legacy.offset,
            limit: legacy.limit,
        }
    }
}

impl EntityFilterQuery {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_component_mask(mut self, mask: ComponentTypeMask) -> Self {
        self.component_mask = mask;
        self
    }

    #[must_use]
    pub fn with_required_component(mut self, name: impl Into<String>) -> Self {
        self.component_mask.required_components.insert(name.into());
        self
    }

    #[must_use]
    pub fn with_any_component(mut self, name: impl Into<String>) -> Self {
        self.component_mask.any_components.insert(name.into());
        self
    }

    #[must_use]
    pub fn with_excluded_component(mut self, name: impl Into<String>) -> Self {
        self.component_mask.excluded_components.insert(name.into());
        self
    }

    #[must_use]
    pub const fn with_required_bits(mut self, bits: u64) -> Self {
        self.component_mask.required_bits |= bits;
        self
    }

    #[must_use]
    pub const fn with_any_bits(mut self, bits: u64) -> Self {
        self.component_mask.any_bits |= bits;
        self
    }

    #[must_use]
    pub const fn with_excluded_bits(mut self, bits: u64) -> Self {
        self.component_mask.excluded_bits |= bits;
        self
    }

    #[must_use]
    pub const fn with_entity_bits(mut self, entity_bits: u64) -> Self {
        self.entity_bits = Some(entity_bits);
        self
    }

    #[must_use]
    pub fn with_persistent_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.persistent_id_prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub const fn with_spatial_aabb(mut self, aabb: SpatialAabb) -> Self {
        self.spatial_aabb = Some(aabb);
        self
    }

    #[must_use]
    pub fn with_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = Some(cursor.into());
        self
    }

    #[must_use]
    pub const fn with_offset(mut self, offset: usize) -> Self {
        self.offset = offset;
        self
    }

    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    #[must_use]
    pub fn query_fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"unbound-inspector-filter-v1");
        hasher.update(&self.component_mask.required_bits.to_le_bytes());
        hasher.update(&self.component_mask.any_bits.to_le_bytes());
        hasher.update(&self.component_mask.excluded_bits.to_le_bytes());
        hash_string_set(&mut hasher, &self.component_mask.required_components);
        hash_string_set(&mut hasher, &self.component_mask.any_components);
        hash_string_set(&mut hasher, &self.component_mask.excluded_components);
        if let Some(bits) = self.entity_bits {
            hasher.update(&[1]);
            hasher.update(&bits.to_le_bytes());
        } else {
            hasher.update(&[0]);
        }
        if let Some(prefix) = &self.persistent_id_prefix {
            hasher.update(&[1]);
            hasher.update(&(prefix.len() as u64).to_le_bytes());
            hasher.update(prefix.as_bytes());
        } else {
            hasher.update(&[0]);
        }
        if let Some(aabb) = self.spatial_aabb {
            let norm = SpatialAabb::new(aabb.min, aabb.max);
            hasher.update(&[1]);
            for coord in norm.min.iter().chain(norm.max.iter()) {
                hasher.update(&canonical_f32_bits(*coord).to_le_bytes());
            }
        } else {
            hasher.update(&[0]);
        }
        hash_to_hex(hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilteredEntityRecord {
    pub snapshot: EntitySnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_id: Option<String>,
    pub component_mask_bits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub world_position: Option<[f32; 3]>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilteredWorldSnapshot {
    pub tick: u64,
    pub frame_count: u64,
    pub total_entity_count: usize,
    pub matched_entity_count: usize,
    pub page_size: usize,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub query_fingerprint: String,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
    pub frame_budget: FrameBudgetSummary,
    pub entities: Vec<FilteredEntityRecord>,
}

impl FilteredWorldSnapshot {
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn to_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_json_into(self, out)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldSummary {
    pub tick: u64,
    pub frame_count: u64,
    pub total_entity_count: usize,
    pub matched_entity_count: usize,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
    pub frame_budget: FrameBudgetSummary,
    pub entities: Vec<EntitySnapshot>,
}

impl WorldSummary {
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn to_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_json_into(self, out)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepExecutionReport {
    pub tick: u64,
    pub frame_count: u64,
    pub fixed_steps: u32,
    pub entity_count: usize,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
    pub frame_budget: FrameBudgetSummary,
}

impl StepExecutionReport {
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn to_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_json_into(self, out)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HeadlessCommand {
    InspectWorld {
        query: EntityQuery,
    },
    GetField {
        entity_bits: u64,
        component: String,
        field: String,
    },
    SetField {
        entity_bits: u64,
        component: String,
        field: String,
        value: SerializedFieldValue,
    },
    StepFixedTicks {
        ticks: u32,
    },
    StepFrame {
        delta_seconds: f32,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HeadlessResponse {
    World(WorldSummary),
    FieldValue {
        entity_bits: u64,
        component: String,
        field: String,
        value: SerializedFieldValue,
    },
    FieldUpdated {
        entity_bits: u64,
        component: String,
        field: String,
        previous: SerializedFieldValue,
        current: SerializedFieldValue,
    },
    Stepped(StepExecutionReport),
}

#[derive(Debug, Default)]
pub struct HeadlessInspector {
    registry: InspectorComponentRegistry,
}

impl HeadlessInspector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_registry(registry: InspectorComponentRegistry) -> Self {
        Self { registry }
    }

    #[must_use]
    pub const fn registry(&self) -> &InspectorComponentRegistry {
        &self.registry
    }

    #[must_use]
    pub fn registry_mut(&mut self) -> &mut InspectorComponentRegistry {
        &mut self.registry
    }

    #[must_use]
    pub fn compute_layered_world_hash(&self, app: &EngineApp) -> LayeredWorldHash {
        compute_app_layered_world_hash(app, &self.registry, &SubsystemHashes::default())
    }

    #[must_use]
    pub fn compute_layered_world_hash_with_subsystems(
        &self,
        app: &EngineApp,
        subsystems: &SubsystemHashes,
    ) -> LayeredWorldHash {
        compute_app_layered_world_hash(app, &self.registry, subsystems)
    }

    #[must_use]
    pub fn compute_world_hash(&self, app: &EngineApp) -> String {
        compute_app_world_hash(app, &self.registry)
    }

    #[must_use]
    pub fn snapshot_world(&self, app: &EngineApp, query: &EntityQuery) -> WorldSummary {
        self.snapshot_world_with_subsystems(app, query, &SubsystemHashes::default())
    }

    #[must_use]
    pub fn snapshot_world_with_subsystems(
        &self,
        app: &EngineApp,
        query: &EntityQuery,
        subsystems: &SubsystemHashes,
    ) -> WorldSummary {
        let world = app.world();
        let all_entities = world.entities_sorted();
        let total_entity_count = all_entities.len();

        let mut matched = Vec::new();
        for entity in all_entities {
            let bits = entity.to_bits().get();
            if let Some(target_bits) = query.entity_bits
                && bits != target_bits
            {
                continue;
            }
            if let Ok(snapshot) = self.registry.inspect_entity(world, entity) {
                if let Some(ref comp_filter) = query.component
                    && !snapshot.components.iter().any(|c| c.name == *comp_filter)
                {
                    continue;
                }
                matched.push(snapshot);
            }
        }

        let matched_entity_count = matched.len();
        let start = query.offset.min(matched_entity_count);
        let end = match query.limit {
            Some(limit) => start.saturating_add(limit).min(matched_entity_count),
            None => matched_entity_count,
        };
        matched.truncate(end);
        if start > 0 {
            matched.drain(..start);
        }
        let page = matched;

        let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
        let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
        let world_hash = layered_hash.world_hash.clone();

        WorldSummary {
            tick: app.tick(),
            frame_count: app.frame_count(),
            total_entity_count,
            matched_entity_count,
            world_hash,
            layered_hash,
            frame_budget: FrameBudgetSummary::from_clock(app.clock(), 0.0),
            entities: page,
        }
    }

    pub fn export_world_snapshot(
        &self,
        app: &EngineApp,
        query: &EntityQuery,
        format: SnapshotFormat,
    ) -> Result<String, InspectorError> {
        let summary = self.snapshot_world(app, query);
        match format {
            SnapshotFormat::Json => summary.to_json(),
            SnapshotFormat::Ron => summary.to_ron(),
        }
    }

    pub fn export_world_snapshot_into(
        &self,
        app: &EngineApp,
        query: &EntityQuery,
        format: SnapshotFormat,
        out: &mut Vec<u8>,
    ) -> Result<(), InspectorError> {
        let summary = self.snapshot_world(app, query);
        match format {
            SnapshotFormat::Json => summary.to_json_into(out),
            SnapshotFormat::Ron => {
                out.clear();
                let ron = summary.to_ron()?;
                out.extend_from_slice(ron.as_bytes());
                Ok(())
            }
        }
    }

    pub fn query_world(
        &self,
        app: &EngineApp,
        query: &EntityFilterQuery,
    ) -> Result<FilteredWorldSnapshot, InspectorError> {
        self.query_world_with_subsystems(app, query, &SubsystemHashes::default())
    }

    pub fn query_world_with_subsystems(
        &self,
        app: &EngineApp,
        query: &EntityFilterQuery,
        subsystems: &SubsystemHashes,
    ) -> Result<FilteredWorldSnapshot, InspectorError> {
        let query_fingerprint = query.query_fingerprint();
        let decoded_cursor = match &query.cursor {
            Some(token) => {
                let cursor = SnapshotCursor::decode(token)?;
                if cursor.query_fingerprint != query_fingerprint {
                    return Err(InspectorError::Serialization {
                        format: "cursor",
                        message: "snapshot cursor query_fingerprint does not match current query"
                            .to_owned(),
                    });
                }
                Some(cursor)
            }
            None => None,
        };

        let world = app.world();
        let all_entities = world.entities_sorted();
        let total_entity_count = all_entities.len();

        let mut matched = Vec::new();
        for entity in all_entities {
            let bits = entity.to_bits().get();
            if let Some(target_bits) = query.entity_bits
                && bits != target_bits
            {
                continue;
            }
            let Ok(snapshot) = self.registry.inspect_entity(world, entity) else {
                continue;
            };
            let component_mask_bits = self.registry.entity_component_mask(&snapshot);
            if !query.component_mask.matches(component_mask_bits, &snapshot) {
                continue;
            }
            let persistent_id = extract_entity_persistent_id(world, entity, &snapshot);
            if let Some(prefix) = &query.persistent_id_prefix {
                match persistent_id.as_deref() {
                    Some(pid) if pid.starts_with(prefix.as_str()) => {}
                    _ => continue,
                }
            }
            let world_position = extract_entity_world_position(world, entity, &snapshot);
            if let Some(aabb) = query.spatial_aabb {
                match world_position {
                    Some(pos) if aabb.contains_point(pos) => {}
                    _ => continue,
                }
            }
            matched.push(FilteredEntityRecord {
                snapshot,
                persistent_id,
                component_mask_bits,
                world_position,
            });
        }

        let matched_entity_count = matched.len();
        let start = if let Some(cursor) = decoded_cursor {
            matched
                .iter()
                .position(|rec| rec.snapshot.entity_bits > cursor.after_entity_bits)
                .unwrap_or(matched_entity_count)
        } else {
            query.offset.min(matched_entity_count)
        };
        let end = match query.limit {
            Some(limit) => start.saturating_add(limit).min(matched_entity_count),
            None => matched_entity_count,
        };
        matched.truncate(end);
        if start > 0 {
            matched.drain(..start);
        }
        let page = matched;
        let page_size = page.len();
        let has_more = end < matched_entity_count;
        let next_cursor = if has_more {
            page.last().map(|last| {
                SnapshotCursor::new(last.snapshot.entity_bits, query_fingerprint.clone()).encode()
            })
        } else {
            None
        };

        let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
        let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
        let world_hash = layered_hash.world_hash.clone();

        Ok(FilteredWorldSnapshot {
            tick: app.tick(),
            frame_count: app.frame_count(),
            total_entity_count,
            matched_entity_count,
            page_size,
            has_more,
            next_cursor,
            query_fingerprint,
            world_hash,
            layered_hash,
            frame_budget: FrameBudgetSummary::from_clock(app.clock(), 0.0),
            entities: page,
        })
    }

    pub fn export_filtered_world_snapshot(
        &self,
        app: &EngineApp,
        query: &EntityFilterQuery,
        format: SnapshotFormat,
    ) -> Result<String, InspectorError> {
        let snapshot = self.query_world(app, query)?;
        match format {
            SnapshotFormat::Json => snapshot.to_json(),
            SnapshotFormat::Ron => snapshot.to_ron(),
        }
    }

    pub fn export_filtered_world_snapshot_into(
        &self,
        app: &EngineApp,
        query: &EntityFilterQuery,
        format: SnapshotFormat,
        out: &mut Vec<u8>,
    ) -> Result<(), InspectorError> {
        let snapshot = self.query_world(app, query)?;
        match format {
            SnapshotFormat::Json => snapshot.to_json_into(out),
            SnapshotFormat::Ron => {
                out.clear();
                let ron = snapshot.to_ron()?;
                out.extend_from_slice(ron.as_bytes());
                Ok(())
            }
        }
    }

    pub fn execute(
        &self,
        app: &mut EngineApp,
        command: HeadlessCommand,
    ) -> Result<HeadlessResponse, InspectorError> {
        self.execute_with_subsystems(app, command, &SubsystemHashes::default())
    }

    pub fn execute_with_subsystems(
        &self,
        app: &mut EngineApp,
        command: HeadlessCommand,
        subsystems: &SubsystemHashes,
    ) -> Result<HeadlessResponse, InspectorError> {
        match command {
            HeadlessCommand::InspectWorld { query } => Ok(HeadlessResponse::World(
                self.snapshot_world_with_subsystems(app, &query, subsystems),
            )),
            HeadlessCommand::GetField {
                entity_bits,
                component,
                field,
            } => {
                let entity = find_entity_by_bits(app.world(), entity_bits)
                    .ok_or(InspectorError::EntityNotFound { entity_bits })?;
                let value = self
                    .registry
                    .get_field(app.world(), entity, &component, &field)?;
                Ok(HeadlessResponse::FieldValue {
                    entity_bits,
                    component,
                    field,
                    value: SerializedFieldValue::from(value),
                })
            }
            HeadlessCommand::SetField {
                entity_bits,
                component,
                field,
                value,
            } => {
                let entity = find_entity_by_bits(app.world(), entity_bits)
                    .ok_or(InspectorError::EntityNotFound { entity_bits })?;
                let previous = self.registry.set_field(
                    app.world_mut(),
                    entity,
                    &component,
                    &field,
                    value.to_field_value(),
                )?;
                Ok(HeadlessResponse::FieldUpdated {
                    entity_bits,
                    component,
                    field,
                    previous: SerializedFieldValue::from(previous),
                    current: value,
                })
            }
            HeadlessCommand::StepFixedTicks { ticks } => {
                app.step_fixed_ticks(ticks);
                let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
                let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
                let world_hash = layered_hash.world_hash.clone();
                let step_dt = app.clock().fixed_dt() * (ticks as f32);
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    fixed_steps: ticks,
                    entity_count: app.world().len() as usize,
                    world_hash,
                    layered_hash,
                    frame_budget: FrameBudgetSummary::from_clock(app.clock(), step_dt),
                }))
            }
            HeadlessCommand::StepFrame { delta_seconds } => {
                let report = app.step_frame(delta_seconds);
                let layered = self.compute_layered_world_hash_with_subsystems(app, subsystems);
                let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
                let world_hash = layered_hash.world_hash.clone();
                Ok(HeadlessResponse::Stepped(StepExecutionReport {
                    tick: report.tick,
                    frame_count: report.frame_count,
                    fixed_steps: report.fixed_steps,
                    entity_count: app.world().len() as usize,
                    world_hash,
                    layered_hash,
                    frame_budget: FrameBudgetSummary::from_clock(app.clock(), delta_seconds),
                }))
            }
        }
    }
}

#[must_use]
pub fn compute_app_ecs_hash(app: &EngineApp, registry: &InspectorComponentRegistry) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&app.tick().to_le_bytes());
    hasher.update(&app.frame_count().to_le_bytes());

    let world = app.world();
    let entities = world.entities_sorted();
    hasher.update(&(entities.len() as u64).to_le_bytes());

    for entity in entities {
        if let Ok(snapshot) = registry.inspect_entity(world, entity) {
            hasher.update(&snapshot.entity_bits.to_le_bytes());
            if let Some(name) = &snapshot.name {
                hasher.update(&[1]);
                hasher.update(&(name.len() as u64).to_le_bytes());
                hasher.update(name.as_bytes());
            } else {
                hasher.update(&[0]);
            }
            if let Some(parent_bits) = snapshot.parent_bits {
                hasher.update(&[1]);
                hasher.update(&parent_bits.to_le_bytes());
            } else {
                hasher.update(&[0]);
            }
            hasher.update(&(snapshot.components.len() as u64).to_le_bytes());
            for comp in &snapshot.components {
                hasher.update(&(comp.name.len() as u64).to_le_bytes());
                hasher.update(comp.name.as_bytes());
                hasher.update(&(comp.fields.len() as u64).to_le_bytes());
                for field in &comp.fields {
                    hasher.update(&(field.name.len() as u64).to_le_bytes());
                    hasher.update(field.name.as_bytes());
                    hash_kind(&mut hasher, field.kind);
                    hash_field_value(&mut hasher, &field.value);
                }
            }
        }
    }

    *hasher.finalize().as_bytes()
}

#[must_use]
pub fn compute_app_layered_world_hash(
    app: &EngineApp,
    registry: &InspectorComponentRegistry,
    subsystems: &SubsystemHashes,
) -> LayeredWorldHash {
    let ecs_hash = compute_app_ecs_hash(app, registry);
    let default_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&default_rng);
    let rng_clock_hash = hash_rng_clock(rng, app.clock());

    LayeredWorldHash::from_layers(
        ecs_hash,
        subsystems.physics_hash,
        subsystems.nav_hash,
        subsystems.input_hash,
        rng_clock_hash,
        subsystems.animation_hash,
    )
}

#[must_use]
pub fn compute_app_world_hash(app: &EngineApp, registry: &InspectorComponentRegistry) -> String {
    compute_app_layered_world_hash(app, registry, &SubsystemHashes::default()).world_hash_hex()
}

pub(crate) fn serialize_json<T: Serialize>(value: &T) -> Result<String, InspectorError> {
    serde_json::to_string(value).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })
}

pub(crate) fn serialize_json_into<T: Serialize>(
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), InspectorError> {
    out.clear();
    if let Err(err) = serde_json::to_writer(&mut *out, value) {
        out.clear();
        return Err(InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        });
    }
    Ok(())
}

#[inline]
fn contains_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

pub(crate) fn deserialize_json<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, InspectorError> {
    serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })
}

pub(crate) fn serialize_ron<T: Serialize>(value: &T) -> Result<String, InspectorError> {
    let config = PrettyConfig::new()
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false);
    ron::ser::to_string_pretty(value, config).map_err(|err| InspectorError::Serialization {
        format: "ron",
        message: err.to_string(),
    })
}

pub(crate) fn deserialize_ron<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, InspectorError> {
    ron::from_str(input).map_err(|err| InspectorError::Serialization {
        format: "ron",
        message: err.to_string(),
    })
}

fn decode_hex_32(field: &str, hex: &str) -> Result<[u8; 32], InspectorError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(InspectorError::BisectValidation {
            message: format!(
                "invalid hex length for `{field}`: expected 64 chars, got {}",
                bytes.len()
            ),
        });
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| InspectorError::BisectValidation {
            message: format!("invalid hex character in `{field}` at offset {}", idx * 2),
        })?;
        let lo =
            hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| InspectorError::BisectValidation {
                message: format!(
                    "invalid hex character in `{field}` at offset {}",
                    idx * 2 + 1
                ),
            })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hash_kind(hasher: &mut blake3::Hasher, kind: SnapshotFieldKind) {
    let tag: u8 = match kind {
        SnapshotFieldKind::Bool => 1,
        SnapshotFieldKind::I32 => 2,
        SnapshotFieldKind::I64 => 3,
        SnapshotFieldKind::U32 => 4,
        SnapshotFieldKind::U64 => 5,
        SnapshotFieldKind::Usize => 6,
        SnapshotFieldKind::F32 => 7,
        SnapshotFieldKind::F64 => 8,
        SnapshotFieldKind::String => 9,
        SnapshotFieldKind::Vec2 => 10,
        SnapshotFieldKind::Vec3 => 11,
        SnapshotFieldKind::Quat => 12,
    };
    hasher.update(&[tag]);
}

fn hash_field_value(hasher: &mut blake3::Hasher, value: &SerializedFieldValue) {
    match value {
        SerializedFieldValue::Bool(v) => {
            hasher.update(&[u8::from(*v)]);
        }
        SerializedFieldValue::I32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::I64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::Usize(v) => {
            hasher.update(&(*v as u64).to_le_bytes());
        }
        SerializedFieldValue::F32(v) => {
            hasher.update(&canonical_f32_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::F64(v) => {
            hasher.update(&canonical_f64_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::String(v) => {
            hasher.update(&(v.len() as u64).to_le_bytes());
            hasher.update(v.as_bytes());
        }
        SerializedFieldValue::Vec2(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Vec3(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Quat(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Enum { variant, fields } => {
            hasher.update(&(variant.len() as u64).to_le_bytes());
            hasher.update(variant.as_bytes());
            hasher.update(&(fields.len() as u64).to_le_bytes());
            for (k, v) in fields {
                hasher.update(&(k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                hash_field_value(hasher, v);
            }
        }
    }
}

fn hash_string_set(hasher: &mut blake3::Hasher, values: &BTreeSet<String>) {
    hasher.update(&(values.len() as u64).to_le_bytes());
    for value in values {
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct R4InspectionViewState {
    pub pass_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas_name: Option<String>,
    pub remap: PassChannelRemap,
    #[serde(default)]
    pub mip_level: u32,
    #[serde(default)]
    pub array_layer: u32,
    pub depth_near: f32,
    pub depth_far: f32,
    pub reverse_z: bool,
    pub hdr_max_luminance: f32,
}

impl R4InspectionViewState {
    #[must_use]
    pub fn from_target(target: &PassInspectionTarget) -> Self {
        Self {
            pass_name: target.capture.pass_name.clone(),
            canvas_name: target.capture.canvas_name.clone(),
            remap: target.remap,
            mip_level: target.mip_level,
            array_layer: target.effective_array_layer(),
            depth_near: target.depth_near,
            depth_far: target.depth_far,
            reverse_z: target.reverse_z,
            hdr_max_luminance: target.hdr_max_luminance,
        }
    }

    #[must_use]
    pub fn to_target(&self) -> PassInspectionTarget {
        let capture = match &self.canvas_name {
            Some(canvas_name) => {
                PassCaptureTarget::pass_canvas(self.pass_name.clone(), canvas_name.clone())
            }
            None => PassCaptureTarget::primary_output(self.pass_name.clone()),
        };
        PassInspectionTarget::new(capture, self.remap)
            .with_array_layer(self.array_layer)
            .with_depth_range(self.depth_near, self.depth_far)
            .with_reverse_z(self.reverse_z)
            .with_hdr_max_luminance(self.hdr_max_luminance)
            .with_mip_level(self.mip_level)
    }

    #[must_use]
    pub fn octahedral_normal(pass_name: impl Into<String>, canvas_name: impl Into<String>) -> Self {
        let target = PassInspectionTarget::pass_canvas(
            pass_name,
            canvas_name,
            PassChannelRemap::OctahedralNormal,
        );
        Self::from_target(&target)
    }

    #[must_use]
    pub fn hiz_depth_mip(
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
    ) -> Self {
        let target = PassInspectionTarget::pass_canvas(
            pass_name,
            canvas_name,
            PassChannelRemap::LinearDepth,
        )
        .with_mip_level(mip_level);
        Self::from_target(&target)
    }

    #[must_use]
    pub const fn with_mip_level(mut self, mip_level: u32) -> Self {
        self.mip_level = mip_level;
        self
    }

    #[must_use]
    pub const fn with_remap(mut self, remap: PassChannelRemap) -> Self {
        self.remap = remap;
        self
    }

    #[must_use]
    pub const fn with_array_layer(mut self, array_layer: u32) -> Self {
        self.array_layer = array_layer;
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct R4RenderDiagnosticsSummary {
    pub executed_pass_count: u32,
    pub culled_pass_count: u32,
    pub draw_calls: u32,
    pub triangles: u64,
    pub vram_bytes: u64,
    pub hdr_extent: Option<(u32, u32)>,
    pub target_extent: Option<(u32, u32)>,
    pub msaa_samples: u32,
    pub taa_pass_executed: bool,
    pub hiz_pass_executed: bool,
    pub ssr_pass_executed: bool,
    pub sh9_pass_executed: bool,
    pub sky_pass_executed: bool,
    pub scene_snapshot_pass_executed: bool,
    pub prepass_executed: bool,
    pub active_pass_names: Vec<String>,
}

impl R4RenderDiagnosticsSummary {
    #[must_use]
    pub fn from_render_diagnostics(diag: &RenderDiagnosticsSnapshot) -> Self {
        let mut active_pass_names = Vec::new();
        let mut taa_pass_executed = false;
        let mut hiz_pass_executed = false;
        let mut ssr_pass_executed = false;
        let mut sh9_pass_executed = false;
        let mut sky_pass_executed = false;
        let mut scene_snapshot_pass_executed = false;
        let mut prepass_executed = false;

        for pass in &diag.passes {
            if pass.status != RenderPassStatus::Executed {
                continue;
            }
            active_pass_names.push(pass.name.clone());
            let name = pass.name.as_str();
            if contains_ascii_case_insensitive(name, "taa") {
                taa_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "hiz")
                || contains_ascii_case_insensitive(name, "hi_z")
            {
                hiz_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "ssr") {
                ssr_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "sh9") {
                sh9_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "sky") {
                sky_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "snapshot") {
                scene_snapshot_pass_executed = true;
            }
            if contains_ascii_case_insensitive(name, "prepass")
                || contains_ascii_case_insensitive(name, "depth_normal")
            {
                prepass_executed = true;
            }
        }

        Self {
            executed_pass_count: diag.executed_pass_count,
            culled_pass_count: diag.culled_pass_count,
            draw_calls: diag.draw_calls,
            triangles: diag.triangles,
            vram_bytes: diag.vram_bytes,
            hdr_extent: diag.hdr_extent,
            target_extent: diag.target_extent,
            msaa_samples: diag.msaa_samples,
            taa_pass_executed,
            hiz_pass_executed,
            ssr_pass_executed,
            sh9_pass_executed,
            sky_pass_executed,
            scene_snapshot_pass_executed,
            prepass_executed,
            active_pass_names,
        }
    }

    #[must_use]
    pub fn active_r4_stage_labels(&self) -> Vec<&'static str> {
        let mut stages = Vec::new();
        self.active_r4_stage_labels_into(&mut stages);
        stages
    }

    pub fn active_r4_stage_labels_into(&self, out: &mut Vec<&'static str>) {
        out.clear();
        if self.prepass_executed {
            out.push("Prepass");
        }
        if self.hiz_pass_executed {
            out.push("Hi-Z");
        }
        if self.ssr_pass_executed {
            out.push("SSR");
        }
        if self.taa_pass_executed {
            out.push("TAA");
        }
        if self.sh9_pass_executed {
            out.push("SH9");
        }
        if self.sky_pass_executed {
            out.push("Sky");
        }
        if self.scene_snapshot_pass_executed {
            out.push("Snapshot");
        }
    }
}

pub const R5_STENCIL_BIT_RECEIVE_DECALS: u8 = 0x01;
pub const R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE: u8 = 0x02;
pub const R5_STENCIL_BIT_SHADING_MODEL_TAG: u8 = 0x0C;
pub const R5_STENCIL_BIT_ALL_USED: u8 = R5_STENCIL_BIT_RECEIVE_DECALS
    | R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE
    | R5_STENCIL_BIT_SHADING_MODEL_TAG;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R5StencilBitEntry {
    pub bit_mask: u8,
    pub label: String,
    pub active: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct R5StencilBitTableSnapshot {
    pub enabled: bool,
    pub active_mask: u8,
    pub write_group_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decal_receiver_mask: Option<u64>,
    #[serde(default)]
    pub entries: Vec<R5StencilBitEntry>,
}

impl R5StencilBitTableSnapshot {
    #[must_use]
    pub fn from_state(
        enabled: bool,
        write_group_count: usize,
        decal_receiver_mask: Option<u64>,
        decals_active: bool,
    ) -> Self {
        let receive_decals_active = enabled && decals_active;
        let stylized_outline_active = enabled && write_group_count > 0;
        let shading_model_active = enabled && write_group_count > 0;
        let entries = vec![
            R5StencilBitEntry {
                bit_mask: R5_STENCIL_BIT_RECEIVE_DECALS,
                label: "ReceiveDecals".to_owned(),
                active: receive_decals_active,
            },
            R5StencilBitEntry {
                bit_mask: R5_STENCIL_BIT_STYLIZED_OUTLINE_EXCLUDE,
                label: "StylizedOutlineExclude".to_owned(),
                active: stylized_outline_active,
            },
            R5StencilBitEntry {
                bit_mask: R5_STENCIL_BIT_SHADING_MODEL_TAG,
                label: "ShadingModelTag".to_owned(),
                active: shading_model_active,
            },
        ];
        let active_mask = entries
            .iter()
            .filter(|entry| entry.active)
            .fold(0u8, |acc, entry| acc | entry.bit_mask);
        Self {
            enabled,
            active_mask,
            write_group_count,
            decal_receiver_mask,
            entries,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct R5ViewportRoutingDiagnostics {
    pub viewport_id: u64,
    pub viewport_role: ViewportRole,
    pub scene_domain_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_viewport_id: Option<u64>,
    pub registered_viewports: usize,
    #[serde(default)]
    pub published_canvases: Vec<String>,
    pub last_publish_frame: u64,
    pub invalidation_count: u64,
}

impl R5ViewportRoutingDiagnostics {
    #[must_use]
    pub const fn role_label(&self) -> &'static str {
        match self.viewport_role {
            ViewportRole::Primary => "Primary",
            ViewportRole::Secondary => "Secondary",
            ViewportRole::Preview => "Preview",
        }
    }

    #[must_use]
    pub const fn shares_world_state(&self) -> bool {
        !self.viewport_role.is_preview() && self.registered_viewports > 1
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct R5FeatureStateSnapshot {
    pub hiz_cull_enabled: bool,
    pub hiz_cull_revision: u64,
    pub decal_cluster_enabled: bool,
    pub decal_max_active: u32,
    pub decal_cluster_revision: u64,
    pub ddgi_enabled: bool,
    pub ddgi_cascade_count: usize,
    pub ddgi_revision: u64,
    pub ssgi_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssgi_trace_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssgi_base_source: Option<String>,
    pub ssgi_ray_count: u32,
    pub ssgi_revision: u64,
    pub volumetric_fog_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumetric_fog_tier: Option<String>,
    pub effective_fog_mode: String,
    pub volumetric_fog_revision: u64,
    pub volumetric_cloud_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumetric_cloud_quality: Option<String>,
    pub volumetric_cloud_revision: u64,
    pub compute_vfx_enabled: bool,
    pub compute_vfx_max_particles: u32,
    pub compute_vfx_revision: u64,
    #[serde(default)]
    pub stencil_bit_table: R5StencilBitTableSnapshot,
    #[serde(default)]
    pub viewport_routing: R5ViewportRoutingDiagnostics,
}

impl Default for R5FeatureStateSnapshot {
    fn default() -> Self {
        Self {
            hiz_cull_enabled: false,
            hiz_cull_revision: 0,
            decal_cluster_enabled: false,
            decal_max_active: 0,
            decal_cluster_revision: 0,
            ddgi_enabled: false,
            ddgi_cascade_count: 0,
            ddgi_revision: 0,
            ssgi_enabled: false,
            ssgi_trace_mode: None,
            ssgi_base_source: None,
            ssgi_ray_count: 0,
            ssgi_revision: 0,
            volumetric_fog_enabled: false,
            volumetric_fog_tier: None,
            effective_fog_mode: "AnalyticOnly".to_owned(),
            volumetric_fog_revision: 0,
            volumetric_cloud_enabled: false,
            volumetric_cloud_quality: None,
            volumetric_cloud_revision: 0,
            compute_vfx_enabled: false,
            compute_vfx_max_particles: 0,
            compute_vfx_revision: 0,
            stencil_bit_table: R5StencilBitTableSnapshot::from_state(false, 0, None, false),
            viewport_routing: R5ViewportRoutingDiagnostics::default(),
        }
    }
}

impl R5FeatureStateSnapshot {
    #[must_use]
    pub fn active_feature_labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        self.active_feature_labels_into(&mut labels);
        labels
    }

    pub fn active_feature_labels_into(&self, out: &mut Vec<&'static str>) {
        out.clear();
        if self.hiz_cull_enabled {
            out.push("HiZ-Cull");
        }
        if self.decal_cluster_enabled {
            out.push("Decals");
        }
        if self.ddgi_enabled {
            out.push("DDGI");
        }
        if self.ssgi_enabled {
            out.push("SSGI");
        }
        if self.volumetric_fog_enabled {
            out.push("VolumetricFog");
        }
        if self.volumetric_cloud_enabled {
            out.push("VolumetricCloud");
        }
        if self.compute_vfx_enabled {
            out.push("ComputeVFX");
        }
    }

    #[must_use]
    pub const fn is_any_feature_enabled(&self) -> bool {
        self.hiz_cull_enabled
            || self.decal_cluster_enabled
            || self.ddgi_enabled
            || self.ssgi_enabled
            || self.volumetric_fog_enabled
            || self.volumetric_cloud_enabled
            || self.compute_vfx_enabled
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct R5RenderDiagnosticsSummary {
    pub executed_pass_count: u32,
    pub culled_pass_count: u32,
    pub hiz_cull_pass_executed: bool,
    pub decal_pass_executed: bool,
    pub ddgi_pass_executed: bool,
    pub ssgi_pass_executed: bool,
    pub volumetric_fog_pass_executed: bool,
    pub volumetric_cloud_pass_executed: bool,
    pub compute_vfx_pass_executed: bool,
    #[serde(default)]
    pub active_r5_pass_names: Vec<String>,
    #[serde(default)]
    pub feature_state: R5FeatureStateSnapshot,
}

impl R5RenderDiagnosticsSummary {
    #[must_use]
    pub fn from_render_diagnostics_and_state(
        diag: &RenderDiagnosticsSnapshot,
        feature_state: R5FeatureStateSnapshot,
    ) -> Self {
        let mut active_r5_pass_names = Vec::new();
        let mut hiz_cull_pass_executed = false;
        let mut decal_pass_executed = false;
        let mut ddgi_pass_executed = false;
        let mut ssgi_pass_executed = false;
        let mut volumetric_fog_pass_executed = false;
        let mut volumetric_cloud_pass_executed = false;
        let mut compute_vfx_pass_executed = false;

        for pass in &diag.passes {
            if pass.status != RenderPassStatus::Executed {
                continue;
            }
            let name = pass.name.as_str();
            let mut matched = false;
            if contains_ascii_case_insensitive(name, "hiz_cull")
                || contains_ascii_case_insensitive(name, "occlusion_cull")
            {
                hiz_cull_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "decal") {
                decal_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "ddgi") {
                ddgi_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "ssgi") {
                ssgi_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "volumetric_fog")
                || contains_ascii_case_insensitive(name, "froxel")
            {
                volumetric_fog_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "volumetric_cloud")
                || contains_ascii_case_insensitive(name, "cloud")
            {
                volumetric_cloud_pass_executed = true;
                matched = true;
            }
            if contains_ascii_case_insensitive(name, "compute_vfx")
                || contains_ascii_case_insensitive(name, "gpu_particle")
                || contains_ascii_case_insensitive(name, "vfx")
            {
                compute_vfx_pass_executed = true;
                matched = true;
            }
            if matched {
                active_r5_pass_names.push(pass.name.clone());
            }
        }

        Self {
            executed_pass_count: diag.executed_pass_count,
            culled_pass_count: diag.culled_pass_count,
            hiz_cull_pass_executed,
            decal_pass_executed,
            ddgi_pass_executed,
            ssgi_pass_executed,
            volumetric_fog_pass_executed,
            volumetric_cloud_pass_executed,
            compute_vfx_pass_executed,
            active_r5_pass_names,
            feature_state,
        }
    }

    #[must_use]
    pub fn active_r5_stage_labels(&self) -> Vec<&'static str> {
        let mut stages = Vec::new();
        self.active_r5_stage_labels_into(&mut stages);
        stages
    }

    pub fn active_r5_stage_labels_into(&self, out: &mut Vec<&'static str>) {
        out.clear();
        if self.hiz_cull_pass_executed {
            out.push("HiZ-Cull");
        }
        if self.decal_pass_executed {
            out.push("Decals");
        }
        if self.ddgi_pass_executed {
            out.push("DDGI");
        }
        if self.ssgi_pass_executed {
            out.push("SSGI");
        }
        if self.volumetric_fog_pass_executed {
            out.push("VolumetricFog");
        }
        if self.volumetric_cloud_pass_executed {
            out.push("VolumetricCloud");
        }
        if self.compute_vfx_pass_executed {
            out.push("ComputeVFX");
        }
    }
}

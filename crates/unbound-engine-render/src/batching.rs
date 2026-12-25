//! Deterministic draw-call sorting keys, instanced draw batching, and integrated
//! frustum culling + LOD hysteresis pipeline.
//!
//! 100% pure CPU, headless-testable, zero non-deterministic collections (`BTreeMap`/`BTreeSet`
//! only), and bit-exact invariant to candidate input ordering.

use std::collections::{BTreeMap, BTreeSet};

use unbound_3d_core::Aabb;
use unbound_3d_render::MeshId;
use unbound_engine_core::Vec3;

use crate::culling::ViewFrustumPlanes;
use crate::lod::LodHysteresisSelector;
use crate::visibility::RenderLayer;

/// Maximum number of LOD slots supported per renderable instance.
pub const MAX_LOD_LEVELS: usize = 4;

/// Render pass sorting bucket controlling coarse draw order and depth sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum RenderPassBucket {
    /// Fully opaque geometry: sorted by state (pipeline/material/mesh) then front-to-back depth.
    #[default]
    Opaque = 0,
    /// Alpha-tested cutout geometry: rendered after opaque, state-first then front-to-back depth.
    AlphaTest = 1,
    /// Alpha-blended transparent geometry: sorted strictly back-to-front depth, then state.
    Transparent = 2,
}

impl RenderPassBucket {
    #[inline]
    const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Self::Opaque,
            1 => Self::AlphaTest,
            _ => Self::Transparent,
        }
    }
}

/// Packed 64-bit deterministic draw-call sorting key.
///
/// Bit layout:
/// - **Opaque / AlphaTest** (minimize Vulkan pipeline & material descriptor switches, then front-to-back early-Z):
///   - `63..=62` (2 bits): [`RenderPassBucket`]
///   - `61..=48` (14 bits): `pipeline_id` (ascending)
///   - `47..=32` (16 bits): `material_id` (ascending)
///   - `31..=16` (16 bits): `(mesh_id & 0x3FFF) << 2 | (lod_level & 0x3)` (ascending)
///   - `15..=0`  (16 bits): `quantized_depth` (front-to-back ascending)
/// - **Transparent** (strict back-to-front alpha blending, then state grouping at equal depth):
///   - `63..=62` (2 bits): [`RenderPassBucket::Transparent`]
///   - `61..=46` (16 bits): `u16::MAX - quantized_depth` (back-to-front: farthest sorts first)
///   - `45..=32` (14 bits): `pipeline_id` (ascending)
///   - `31..=16` (16 bits): `material_id` (ascending)
///   - `15..=0`  (16 bits): `(mesh_id & 0x3FFF) << 2 | (lod_level & 0x3)` (ascending)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DrawSortKey(u64);

impl DrawSortKey {
    /// Encodes a deterministic 64-bit sort key for a draw item.
    #[inline]
    #[must_use]
    pub const fn encode(
        pass_bucket: RenderPassBucket,
        pipeline_id: u16,
        material_id: u16,
        mesh_id: MeshId,
        lod_level: u8,
        quantized_depth: u16,
    ) -> Self {
        let bucket = (pass_bucket as u64) & 0x3;
        let pipe = (pipeline_id as u64) & 0x3FFF;
        let mat = material_id as u64;
        let mesh_lod = (((mesh_id.raw() as u64) & 0x3FFF) << 2) | ((lod_level as u64) & 0x3);
        let depth = quantized_depth as u64;

        let bits = match pass_bucket {
            RenderPassBucket::Opaque | RenderPassBucket::AlphaTest => {
                (bucket << 62) | (pipe << 48) | (mat << 32) | (mesh_lod << 16) | depth
            }
            RenderPassBucket::Transparent => {
                let inv_depth = (u16::MAX as u64) - depth;
                (bucket << 62) | (inv_depth << 46) | (pipe << 32) | (mat << 16) | mesh_lod
            }
        };
        Self(bits)
    }

    /// Returns the raw packed `u64` sort key.
    #[inline]
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Extracts the [`RenderPassBucket`] encoded in the top 2 bits.
    #[inline]
    #[must_use]
    pub const fn pass_bucket(self) -> RenderPassBucket {
        RenderPassBucket::from_bits(((self.0 >> 62) & 0x3) as u8)
    }

    /// Quantizes a view distance into `[0, 65535]` deterministically.
    ///
    /// Non-finite or non-positive distances resolve to `0`.
    #[inline]
    #[must_use]
    pub fn quantize_depth_u16(distance: f32, max_distance: f32) -> u16 {
        if !distance.is_finite()
            || distance <= 0.0
            || !max_distance.is_finite()
            || max_distance <= 1e-6
        {
            return 0;
        }
        let norm = (distance / max_distance).clamp(0.0, 1.0);
        (norm * (u16::MAX as f32)).round() as u16
    }
}

/// Candidate renderable instance submitted to [`RenderBatchPipeline`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderableInstanceInput {
    /// Stable per-instance identifier (used for LOD hysteresis tracking and deterministic tie-breaking).
    pub instance_id: u32,
    /// World-space bounding box used for frustum culling and camera distance evaluation.
    pub world_aabb: Aabb,
    /// Pass bucket (`Opaque`, `AlphaTest`, or `Transparent`).
    pub pass_bucket: RenderPassBucket,
    /// Pipeline / shader identifier (`0..=16383` encoded directly in sort key).
    pub pipeline_id: u16,
    /// Material / descriptor set identifier.
    pub material_id: u16,
    /// Mesh IDs for LOD levels `0..MAX_LOD_LEVELS` (`0` = highest detail).
    pub lod_meshes: [MeshId; MAX_LOD_LEVELS],
    /// Coarse visibility toggle.
    pub visible: bool,
    /// Render layer bitmask.
    pub layers: RenderLayer,
    /// Whether this instance casts shadows.
    pub cast_shadow: bool,
}

impl RenderableInstanceInput {
    /// Constructs a visible opaque renderable instance using `mesh_id` across all LOD slots.
    #[must_use]
    pub const fn new(instance_id: u32, mesh_id: MeshId, world_aabb: Aabb) -> Self {
        Self {
            instance_id,
            world_aabb,
            pass_bucket: RenderPassBucket::Opaque,
            pipeline_id: 0,
            material_id: 0,
            lod_meshes: [mesh_id; MAX_LOD_LEVELS],
            visible: true,
            layers: RenderLayer::DEFAULT,
            cast_shadow: true,
        }
    }

    /// Sets the pass bucket (`Opaque`, `AlphaTest`, `Transparent`).
    #[must_use]
    pub const fn with_pass_bucket(mut self, bucket: RenderPassBucket) -> Self {
        self.pass_bucket = bucket;
        self
    }

    /// Sets the pipeline identifier.
    #[must_use]
    pub const fn with_pipeline(mut self, pipeline_id: u16) -> Self {
        self.pipeline_id = pipeline_id;
        self
    }

    /// Sets the material identifier.
    #[must_use]
    pub const fn with_material(mut self, material_id: u16) -> Self {
        self.material_id = material_id;
        self
    }

    /// Sets per-LOD mesh identifiers (`[LOD0, LOD1, LOD2, LOD3]`).
    #[must_use]
    pub const fn with_lod_meshes(mut self, lod_meshes: [MeshId; MAX_LOD_LEVELS]) -> Self {
        self.lod_meshes = lod_meshes;
        self
    }

    /// Sets the coarse visibility toggle.
    #[must_use]
    pub const fn with_visible(mut self, visible: bool) -> Self {
        self.visible = visible;
        self
    }

    /// Sets the render layer bitmask.
    #[must_use]
    pub const fn with_layers(mut self, layers: RenderLayer) -> Self {
        self.layers = layers;
        self
    }

    /// Sets whether the instance casts shadows.
    #[must_use]
    pub const fn with_cast_shadow(mut self, cast_shadow: bool) -> Self {
        self.cast_shadow = cast_shadow;
        self
    }
}

/// Post-culling, LOD-resolved, and sorted draw item ready for instanced batching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortedDrawItem {
    /// Deterministic 64-bit draw sort key.
    pub sort_key: DrawSortKey,
    /// Stable instance identifier.
    pub instance_id: u32,
    /// Resolved mesh identifier for the selected LOD level.
    pub mesh_id: MeshId,
    /// Selected LOD level (`0..MAX_LOD_LEVELS`).
    pub lod_level: u8,
    /// Pass bucket (`Opaque`, `AlphaTest`, `Transparent`).
    pub pass_bucket: RenderPassBucket,
    /// Pipeline identifier.
    pub pipeline_id: u16,
    /// Material identifier.
    pub material_id: u16,
    /// Quantized view depth in `[0, 65535]`.
    pub quantized_depth: u16,
}

impl SortedDrawItem {
    #[inline]
    fn batch_compatible_with(&self, other: &Self) -> bool {
        self.pass_bucket == other.pass_bucket
            && self.pipeline_id == other.pipeline_id
            && self.material_id == other.material_id
            && self.mesh_id == other.mesh_id
            && self.lod_level == other.lod_level
    }
}

/// Contiguous instanced draw batch over [`RenderBatchPipeline::sorted_items`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstancedDrawBatch {
    /// Pass bucket of all instances in this batch.
    pub pass_bucket: RenderPassBucket,
    /// Pipeline identifier shared by this batch.
    pub pipeline_id: u16,
    /// Material identifier shared by this batch.
    pub material_id: u16,
    /// Mesh identifier shared by this batch.
    pub mesh_id: MeshId,
    /// LOD level shared by this batch.
    pub lod_level: u8,
    /// Starting index inside [`RenderBatchPipeline::sorted_items`].
    pub first_item: usize,
    /// Number of contiguous instances in this batch.
    pub instance_count: usize,
}

/// Per-frame culling, LOD, and instanced batching statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchPipelineStats {
    /// Total candidate instances evaluated this frame.
    pub total_candidates: usize,
    /// Candidates rejected by coarse visibility or render layer mask.
    pub culled_by_visibility: usize,
    /// Candidates rejected due to non-finite bounds or non-finite camera position.
    pub culled_by_invalid_bounds: usize,
    /// Candidates rejected by view frustum culling.
    pub culled_by_frustum: usize,
    /// Surviving visible instances emitted to sorted draw items.
    pub visible_instances: usize,
    /// Number of coalesced opaque instanced batches.
    pub opaque_batches: usize,
    /// Number of coalesced alpha-test instanced batches.
    pub alpha_test_batches: usize,
    /// Number of coalesced transparent instanced batches.
    pub transparent_batches: usize,
    /// Total coalesced instanced batches (`opaque + alpha_test + transparent`).
    pub total_batches: usize,
    /// Distribution of visible instances across LOD levels `0..MAX_LOD_LEVELS`.
    pub lod_histogram: [usize; MAX_LOD_LEVELS],
}

/// Deterministic CPU frustum culling + LOD hysteresis + draw-key sorting + instancing batcher.
///
/// Uses `BTreeMap` / `BTreeSet` exclusively so multi-frame LOD hysteresis and sorted draw
/// lists are bit-exact deterministic across runs and input permutations.
#[derive(Debug, Clone, PartialEq)]
pub struct RenderBatchPipeline {
    lod_selector: LodHysteresisSelector,
    lod_cache: BTreeMap<u32, usize>,
    max_sort_distance: f32,
    last_items: Vec<SortedDrawItem>,
    last_batches: Vec<InstancedDrawBatch>,
    last_stats: BatchPipelineStats,
    frame_count: u64,
}

impl Default for RenderBatchPipeline {
    fn default() -> Self {
        Self::new(LodHysteresisSelector::default(), 500.0)
    }
}

impl RenderBatchPipeline {
    /// Creates a new batching pipeline with the given LOD hysteresis selector and depth range.
    #[must_use]
    pub fn new(lod_selector: LodHysteresisSelector, max_sort_distance: f32) -> Self {
        let safe_max_dist = if max_sort_distance.is_finite() && max_sort_distance > 1e-3 {
            max_sort_distance
        } else {
            500.0
        };
        Self {
            lod_selector,
            lod_cache: BTreeMap::new(),
            max_sort_distance: safe_max_dist,
            last_items: Vec::new(),
            last_batches: Vec::new(),
            last_stats: BatchPipelineStats::default(),
            frame_count: 0,
        }
    }

    /// Returns the active [`LodHysteresisSelector`].
    #[inline]
    #[must_use]
    pub const fn lod_selector(&self) -> &LodHysteresisSelector {
        &self.lod_selector
    }

    /// Returns the sorted visible draw items from the most recent frame.
    #[inline]
    #[must_use]
    pub fn sorted_items(&self) -> &[SortedDrawItem] {
        &self.last_items
    }

    /// Returns the coalesced instanced draw batches from the most recent frame.
    #[inline]
    #[must_use]
    pub fn batches(&self) -> &[InstancedDrawBatch] {
        &self.last_batches
    }

    /// Returns the latest per-frame culling and batching statistics.
    #[inline]
    #[must_use]
    pub const fn last_stats(&self) -> &BatchPipelineStats {
        &self.last_stats
    }

    /// Returns the cached hysteresis LOD level for `instance_id`, if tracked.
    #[inline]
    #[must_use]
    pub fn cached_lod(&self, instance_id: u32) -> Option<usize> {
        self.lod_cache.get(&instance_id).copied()
    }

    /// Returns the number of instances currently tracked in the LOD hysteresis cache.
    #[inline]
    #[must_use]
    pub fn lod_cache_len(&self) -> usize {
        self.lod_cache.len()
    }

    /// Returns the total number of processed frames since creation or last PIE reset.
    #[inline]
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }

    /// Executes frustum culling, LOD hysteresis selection, deterministic draw-key sorting,
    /// and instanced batch coalescing for `candidates`.
    pub fn process_frame(
        &mut self,
        frustum: &ViewFrustumPlanes,
        camera_pos: Vec3,
        enabled_layers: RenderLayer,
        candidates: &[RenderableInstanceInput],
    ) -> BatchPipelineStats {
        self.frame_count = self.frame_count.saturating_add(1);
        self.last_items.clear();
        self.last_batches.clear();

        let mut stats = BatchPipelineStats {
            total_candidates: candidates.len(),
            ..BatchPipelineStats::default()
        };

        // Prune stale LOD cache entries for instances no longer in the candidate set.
        let mut seen_ids = BTreeSet::new();
        for c in candidates {
            seen_ids.insert(c.instance_id);
        }
        self.lod_cache.retain(|id, _| seen_ids.contains(id));

        if !camera_pos.is_finite() {
            stats.culled_by_invalid_bounds = candidates.len();
            self.last_stats = stats;
            return stats;
        }

        if !frustum.is_valid() {
            stats.culled_by_frustum = candidates.len();
            self.last_stats = stats;
            return stats;
        }

        self.last_items.reserve(candidates.len());

        for c in candidates {
            if !c.visible || !enabled_layers.intersects(c.layers) {
                stats.culled_by_visibility = stats.culled_by_visibility.saturating_add(1);
                continue;
            }
            if !aabb_is_finite(c.world_aabb) {
                stats.culled_by_invalid_bounds = stats.culled_by_invalid_bounds.saturating_add(1);
                continue;
            }
            if !frustum.intersects_aabb(c.world_aabb) {
                stats.culled_by_frustum = stats.culled_by_frustum.saturating_add(1);
                continue;
            }

            let center = aabb_center(c.world_aabb);
            let distance = (center - camera_pos).length();
            let prev_lod = self.lod_cache.get(&c.instance_id).copied();
            let selected_lod = self
                .lod_selector
                .select_or_init(prev_lod, distance)
                .min(MAX_LOD_LEVELS - 1);
            self.lod_cache.insert(c.instance_id, selected_lod);

            let mesh_id = c.lod_meshes[selected_lod];
            let lod_u8 = selected_lod as u8;
            let quantized_depth = DrawSortKey::quantize_depth_u16(distance, self.max_sort_distance);
            let sort_key = DrawSortKey::encode(
                c.pass_bucket,
                c.pipeline_id,
                c.material_id,
                mesh_id,
                lod_u8,
                quantized_depth,
            );

            stats.lod_histogram[selected_lod] = stats.lod_histogram[selected_lod].saturating_add(1);
            self.last_items.push(SortedDrawItem {
                sort_key,
                instance_id: c.instance_id,
                mesh_id,
                lod_level: lod_u8,
                pass_bucket: c.pass_bucket,
                pipeline_id: c.pipeline_id,
                material_id: c.material_id,
                quantized_depth,
            });
        }

        // Strict total-order sort: sort_key primary, then (mesh_id, lod_level, instance_id)
        // tie-breaker guarantees bit-exact invariance to candidate input ordering.
        self.last_items.sort_unstable_by(|a, b| {
            a.sort_key
                .cmp(&b.sort_key)
                .then_with(|| a.mesh_id.raw().cmp(&b.mesh_id.raw()))
                .then_with(|| a.lod_level.cmp(&b.lod_level))
                .then_with(|| a.instance_id.cmp(&b.instance_id))
        });

        // Coalesce contiguous compatible draw items into instanced batches.
        let mut idx = 0;
        while idx < self.last_items.len() {
            let head = self.last_items[idx];
            let mut count = 1usize;
            while idx + count < self.last_items.len()
                && head.batch_compatible_with(&self.last_items[idx + count])
            {
                count += 1;
            }

            match head.pass_bucket {
                RenderPassBucket::Opaque => {
                    stats.opaque_batches = stats.opaque_batches.saturating_add(1);
                }
                RenderPassBucket::AlphaTest => {
                    stats.alpha_test_batches = stats.alpha_test_batches.saturating_add(1);
                }
                RenderPassBucket::Transparent => {
                    stats.transparent_batches = stats.transparent_batches.saturating_add(1);
                }
            }

            self.last_batches.push(InstancedDrawBatch {
                pass_bucket: head.pass_bucket,
                pipeline_id: head.pipeline_id,
                material_id: head.material_id,
                mesh_id: head.mesh_id,
                lod_level: head.lod_level,
                first_item: idx,
                instance_count: count,
            });

            idx += count;
        }

        stats.visible_instances = self.last_items.len();
        stats.total_batches = self.last_batches.len();
        self.last_stats = stats;
        stats
    }

    /// Computes a deterministic 64-bit FNV-1a hash over sorted items, batches, LOD cache, and stats.
    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.frame_count);
        fnv_u64(&mut h, self.last_items.len() as u64);
        for item in &self.last_items {
            fnv_u64(&mut h, item.sort_key.raw());
            fnv_u64(&mut h, u64::from(item.instance_id));
            fnv_u64(&mut h, u64::from(item.mesh_id.raw()));
            fnv_u64(&mut h, u64::from(item.lod_level));
            fnv_u64(&mut h, u64::from(item.quantized_depth));
        }
        fnv_u64(&mut h, self.last_batches.len() as u64);
        for batch in &self.last_batches {
            fnv_u64(&mut h, batch.pass_bucket as u64);
            fnv_u64(&mut h, u64::from(batch.pipeline_id));
            fnv_u64(&mut h, u64::from(batch.material_id));
            fnv_u64(&mut h, u64::from(batch.mesh_id.raw()));
            fnv_u64(&mut h, u64::from(batch.lod_level));
            fnv_u64(&mut h, batch.first_item as u64);
            fnv_u64(&mut h, batch.instance_count as u64);
        }
        fnv_u64(&mut h, self.lod_cache.len() as u64);
        for (&id, &lod) in &self.lod_cache {
            fnv_u64(&mut h, u64::from(id));
            fnv_u64(&mut h, lod as u64);
        }
        h
    }

    /// Clears LOD hysteresis cache, sorted items, batches, stats, and frame counter for PIE isolation.
    pub fn reset_for_pie(&mut self) {
        self.lod_cache.clear();
        self.last_items.clear();
        self.last_batches.clear();
        self.last_stats = BatchPipelineStats::default();
        self.frame_count = 0;
    }
}

#[inline]
fn aabb_is_finite(aabb: Aabb) -> bool {
    aabb.min.iter().all(|v| v.is_finite()) && aabb.max.iter().all(|v| v.is_finite())
}

#[inline]
fn aabb_center(aabb: Aabb) -> Vec3 {
    Vec3::new(
        (aabb.min[0] + aabb.max[0]) * 0.5,
        (aabb.min[1] + aabb.max[1]) * 0.5,
        (aabb.min[2] + aabb.max[2]) * 0.5,
    )
}

#[inline]
fn fnv_u64(hash: &mut u64, value: u64) {
    for b in value.to_le_bytes() {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

use std::collections::{BTreeMap, BTreeSet};

use glam::{UVec3, Vec3 as GlamVec3, Vec3A};
use rerecast::{Aabb3d, AreaType, ConfigBuilder, DetailNavmesh, HeightfieldBuilder, TriMesh};
use unbound_engine_core::math::Vec3;
use unbound_engine_core::{HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant};

use crate::navmesh::{
    NavMeshAsset, NavMeshBakeConfig, NavMeshError, NavMeshInputGeometry, NavRuntime,
    convert_recast_to_asset, validate_bake_inputs,
};

pub const DEFAULT_TILE_SIZE_CELLS: u16 = 32;

const MIN_TILE_SIZE_CELLS: u16 = 4;
const MAX_OVERLAPPING_TILES: usize = 65_536;
const MAX_BAFFLE_LAYERS: usize = 512;

const TILED_NAVMESH_SNAPSHOT_MAGIC: [u8; 4] = *b"UETN";
const TILED_NAVMESH_SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NavTileCoord {
    pub x: i32,
    pub z: i32,
}

impl NavTileCoord {
    #[must_use]
    pub const fn new(x: i32, z: i32) -> Self {
        Self { x, z }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavWorldBounds {
    pub min: Vec3,
    pub max: Vec3,
}

impl NavWorldBounds {
    #[must_use]
    pub fn new(a: Vec3, b: Vec3) -> Self {
        if !a.is_finite() || !b.is_finite() {
            return Self { min: a, max: b };
        }
        Self {
            min: Vec3::new(a.x.min(b.x), a.y.min(b.y), a.z.min(b.z)),
            max: Vec3::new(a.x.max(b.x), a.y.max(b.y), a.z.max(b.z)),
        }
    }

    #[must_use]
    pub fn from_xz(min_x: f32, max_x: f32, min_z: f32, max_z: f32) -> Self {
        Self::new(
            Vec3::new(min_x, -1_000.0, min_z),
            Vec3::new(max_x, 1_000.0, max_z),
        )
    }

    #[must_use]
    pub fn expanded_xz(self, margin: f32) -> Self {
        let safe_margin = if margin.is_finite() {
            margin.max(0.0)
        } else {
            0.0
        };
        Self {
            min: Vec3::new(
                self.min.x - safe_margin,
                self.min.y,
                self.min.z - safe_margin,
            ),
            max: Vec3::new(
                self.max.x + safe_margin,
                self.max.y,
                self.max.z + safe_margin,
            ),
        }
    }

    #[must_use]
    pub fn is_finite(self) -> bool {
        self.min.is_finite() && self.max.is_finite()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DynamicNavObstacle {
    pub id: u64,
    pub bounds: NavWorldBounds,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TiledNavMeshConfig {
    pub bake: NavMeshBakeConfig,
    pub tile_size_cells: u16,
    pub origin_xz: [f32; 2],
}

impl Default for TiledNavMeshConfig {
    fn default() -> Self {
        Self {
            bake: NavMeshBakeConfig::default(),
            tile_size_cells: DEFAULT_TILE_SIZE_CELLS,
            origin_xz: [0.0, 0.0],
        }
    }
}

impl TiledNavMeshConfig {
    #[must_use]
    pub fn cell_size(&self) -> f32 {
        self.bake.agent_radius / self.bake.cell_size_fraction
    }

    #[must_use]
    pub fn border_cells(&self) -> u16 {
        let cell_size = self.cell_size();
        let walkable_radius = (self.bake.agent_radius / cell_size).ceil().max(0.0) as u16;
        walkable_radius.saturating_add(3)
    }

    #[must_use]
    pub fn border_world_size(&self) -> f32 {
        f32::from(self.border_cells()) * self.cell_size()
    }

    #[must_use]
    pub fn tile_world_size(&self) -> f32 {
        f32::from(self.tile_size_cells) * self.cell_size()
    }

    #[must_use]
    pub fn tile_coord_for_xz(&self, x: f32, z: f32) -> NavTileCoord {
        let tile_world = self.tile_world_size();
        let tx = ((x - self.origin_xz[0]) / tile_world).floor() as i32;
        let tz = ((z - self.origin_xz[1]) / tile_world).floor() as i32;
        NavTileCoord::new(tx, tz)
    }

    #[must_use]
    pub fn tile_world_xz_bounds(&self, coord: NavTileCoord) -> (f32, f32, f32, f32) {
        let tile_world = self.tile_world_size();
        let min_x = self.origin_xz[0] + coord.x as f32 * tile_world;
        let max_x = min_x + tile_world;
        let min_z = self.origin_xz[1] + coord.z as f32 * tile_world;
        let max_z = min_z + tile_world;
        (min_x, max_x, min_z, max_z)
    }

    fn for_each_overlapping_tile(&self, bounds: NavWorldBounds, mut f: impl FnMut(NavTileCoord)) {
        let tile_world = self.tile_world_size();
        if !bounds.is_finite() || !tile_world.is_finite() || tile_world <= 0.0 {
            return;
        }
        let expanded = bounds.expanded_xz(self.border_world_size());
        if !expanded.is_finite() {
            return;
        }
        let min_tile = self.tile_coord_for_xz(expanded.min.x, expanded.min.z);
        let max_tile = self.tile_coord_for_xz(expanded.max.x, expanded.max.z);
        let mut count = 0_usize;
        for tx in min_tile.x..=max_tile.x {
            for tz in min_tile.z..=max_tile.z {
                if count >= MAX_OVERLAPPING_TILES {
                    return;
                }
                f(NavTileCoord::new(tx, tz));
                count += 1;
            }
        }
    }

    pub fn tiles_overlapping_bounds_into(
        &self,
        bounds: NavWorldBounds,
        out: &mut Vec<NavTileCoord>,
    ) {
        out.clear();
        self.for_each_overlapping_tile(bounds, |coord| out.push(coord));
    }

    #[must_use]
    pub fn tiles_overlapping_bounds(&self, bounds: NavWorldBounds) -> BTreeSet<NavTileCoord> {
        let mut tiles = BTreeSet::new();
        self.for_each_overlapping_tile(bounds, |coord| {
            tiles.insert(coord);
        });
        tiles
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TileRebakeReport {
    pub rebaked_tiles: BTreeSet<NavTileCoord>,
    pub added_tiles: BTreeSet<NavTileCoord>,
    pub updated_tiles: BTreeSet<NavTileCoord>,
    pub removed_tiles: BTreeSet<NavTileCoord>,
    pub untouched_tile_count: usize,
}

impl TileRebakeReport {
    #[must_use]
    pub fn changed_tile_count(&self) -> usize {
        self.added_tiles.len() + self.updated_tiles.len() + self.removed_tiles.len()
    }
}

#[derive(Debug, Clone)]
struct TiledNavMeshPieSnapshot {
    config: TiledNavMeshConfig,
    tiles: BTreeMap<NavTileCoord, NavMeshAsset>,
    next_obstacle_id: u64,
    dynamic_obstacles: BTreeMap<u64, NavWorldBounds>,
    dirty_tiles: BTreeSet<NavTileCoord>,
}

#[derive(Debug, Clone)]
pub struct TiledNavMesh {
    config: TiledNavMeshConfig,
    tiles: BTreeMap<NavTileCoord, NavMeshAsset>,
    next_obstacle_id: u64,
    dynamic_obstacles: BTreeMap<u64, NavWorldBounds>,
    dirty_tiles: BTreeSet<NavTileCoord>,
    pie_snapshot: Option<TiledNavMeshPieSnapshot>,
}

impl PartialEq for TiledNavMesh {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config
            && self.tiles == other.tiles
            && self.next_obstacle_id == other.next_obstacle_id
            && self.dynamic_obstacles == other.dynamic_obstacles
            && self.dirty_tiles == other.dirty_tiles
    }
}

impl TiledNavMesh {
    pub fn bake_all(
        geometry: &NavMeshInputGeometry,
        config: TiledNavMeshConfig,
    ) -> Result<Self, NavMeshError> {
        validate_tiled_config(&config)?;
        validate_bake_inputs(geometry, &config.bake)?;

        let geom_bounds = compute_geometry_bounds(geometry).ok_or(NavMeshError::EmptyGeometry)?;
        let min_tile = config.tile_coord_for_xz(geom_bounds.min.x, geom_bounds.min.z);
        let max_tile = config.tile_coord_for_xz(geom_bounds.max.x, geom_bounds.max.z);
        let empty_obstacles = BTreeMap::new();

        let mut tiles = BTreeMap::new();
        for tx in min_tile.x..=max_tile.x {
            for tz in min_tile.z..=max_tile.z {
                let coord = NavTileCoord::new(tx, tz);
                if let Some(asset) =
                    bake_single_tile(geometry, &config, coord, geom_bounds, &empty_obstacles)?
                {
                    tiles.insert(coord, asset);
                }
            }
        }

        if tiles.is_empty() {
            return Err(NavMeshError::EmptyBakedMesh);
        }

        Ok(Self {
            config,
            tiles,
            next_obstacle_id: 1,
            dynamic_obstacles: BTreeMap::new(),
            dirty_tiles: BTreeSet::new(),
            pie_snapshot: None,
        })
    }

    pub fn register_dynamic_obstacle(
        &mut self,
        bounds: NavWorldBounds,
    ) -> Result<u64, NavMeshError> {
        if !bounds.is_finite() {
            return Err(NavMeshError::InvalidBakeConfig(
                "dynamic obstacle bounds must contain finite coordinates",
            ));
        }
        let normalized = NavWorldBounds::new(bounds.min, bounds.max);
        let id = self.next_obstacle_id;
        self.next_obstacle_id = self.next_obstacle_id.saturating_add(1);
        self.dynamic_obstacles.insert(id, normalized);
        self.config.for_each_overlapping_tile(normalized, |coord| {
            self.dirty_tiles.insert(coord);
        });
        Ok(id)
    }

    pub fn update_dynamic_obstacle(
        &mut self,
        obstacle_id: u64,
        new_bounds: NavWorldBounds,
    ) -> Result<bool, NavMeshError> {
        if !new_bounds.is_finite() {
            return Err(NavMeshError::InvalidBakeConfig(
                "dynamic obstacle bounds must contain finite coordinates",
            ));
        }
        let Some(prev_bounds) = self.dynamic_obstacles.get(&obstacle_id).copied() else {
            return Ok(false);
        };
        let normalized = NavWorldBounds::new(new_bounds.min, new_bounds.max);
        if prev_bounds == normalized {
            return Ok(true);
        }
        self.config.for_each_overlapping_tile(prev_bounds, |coord| {
            self.dirty_tiles.insert(coord);
        });
        self.config.for_each_overlapping_tile(normalized, |coord| {
            self.dirty_tiles.insert(coord);
        });
        self.dynamic_obstacles.insert(obstacle_id, normalized);
        Ok(true)
    }

    pub fn remove_dynamic_obstacle(&mut self, obstacle_id: u64) -> bool {
        let Some(bounds) = self.dynamic_obstacles.remove(&obstacle_id) else {
            return false;
        };
        self.config.for_each_overlapping_tile(bounds, |coord| {
            self.dirty_tiles.insert(coord);
        });
        true
    }

    pub fn clear_dynamic_obstacles(&mut self) -> usize {
        let count = self.dynamic_obstacles.len();
        for &bounds in self.dynamic_obstacles.values() {
            self.config.for_each_overlapping_tile(bounds, |coord| {
                self.dirty_tiles.insert(coord);
            });
        }
        self.dynamic_obstacles.clear();
        count
    }

    pub fn mark_region_dirty(&mut self, bounds: NavWorldBounds) -> Result<usize, NavMeshError> {
        if !bounds.is_finite() {
            return Err(NavMeshError::InvalidBakeConfig(
                "dirty region bounds must contain finite coordinates",
            ));
        }
        let mut newly_marked = 0_usize;
        self.config.for_each_overlapping_tile(bounds, |coord| {
            if self.dirty_tiles.insert(coord) {
                newly_marked += 1;
            }
        });
        Ok(newly_marked)
    }

    #[must_use]
    pub fn dynamic_obstacles(&self) -> &BTreeMap<u64, NavWorldBounds> {
        &self.dynamic_obstacles
    }

    #[must_use]
    pub fn dynamic_obstacle_list(&self) -> Vec<DynamicNavObstacle> {
        self.dynamic_obstacles
            .iter()
            .map(|(&id, &bounds)| DynamicNavObstacle { id, bounds })
            .collect()
    }

    #[must_use]
    pub fn dynamic_obstacle_count(&self) -> usize {
        self.dynamic_obstacles.len()
    }

    #[must_use]
    pub fn dirty_tiles(&self) -> &BTreeSet<NavTileCoord> {
        &self.dirty_tiles
    }

    #[must_use]
    pub fn has_dirty_tiles(&self) -> bool {
        !self.dirty_tiles.is_empty()
    }

    pub fn rebuild_dirty_tiles(
        &mut self,
        base_geometry: &NavMeshInputGeometry,
    ) -> Result<TileRebakeReport, NavMeshError> {
        if self.dirty_tiles.is_empty() {
            return Ok(TileRebakeReport {
                untouched_tile_count: self.tiles.len(),
                ..TileRebakeReport::default()
            });
        }
        let target_tiles = std::mem::take(&mut self.dirty_tiles);
        match self.rebake_tiles(base_geometry, &target_tiles) {
            Ok(report) => Ok(report),
            Err(err) => {
                self.dirty_tiles.extend(target_tiles);
                Err(err)
            }
        }
    }

    pub fn rebuild_dirty_tiles_and_sync(
        &mut self,
        base_geometry: &NavMeshInputGeometry,
        runtime: &mut NavRuntime,
        tile_islands: &mut BTreeMap<NavTileCoord, u64>,
    ) -> Result<TileRebakeReport, NavMeshError> {
        let report = self.rebuild_dirty_tiles(base_geometry)?;
        if report.changed_tile_count() > 0 {
            self.apply_rebake_to_runtime(&report, runtime, tile_islands)?;
        }
        Ok(report)
    }

    pub fn rebake_tiles(
        &mut self,
        geometry: &NavMeshInputGeometry,
        target_tiles: &BTreeSet<NavTileCoord>,
    ) -> Result<TileRebakeReport, NavMeshError> {
        validate_tiled_config(&self.config)?;
        validate_bake_inputs(geometry, &self.config.bake)?;

        let geom_bounds = compute_geometry_bounds(geometry).ok_or(NavMeshError::EmptyGeometry)?;
        let mut report = TileRebakeReport::default();

        for &coord in target_tiles {
            report.rebaked_tiles.insert(coord);
            let baked = bake_single_tile(
                geometry,
                &self.config,
                coord,
                geom_bounds,
                &self.dynamic_obstacles,
            )?;
            match (self.tiles.get(&coord), baked) {
                (None, Some(asset)) => {
                    self.tiles.insert(coord, asset);
                    report.added_tiles.insert(coord);
                }
                (Some(existing), Some(asset)) => {
                    if !existing.bit_eq(&asset) {
                        self.tiles.insert(coord, asset);
                        report.updated_tiles.insert(coord);
                    }
                }
                (Some(_), None) => {
                    self.tiles.remove(&coord);
                    report.removed_tiles.insert(coord);
                }
                (None, None) => {}
            }
            self.dirty_tiles.remove(&coord);
        }

        report.untouched_tile_count = self
            .tiles
            .keys()
            .filter(|coord| !report.rebaked_tiles.contains(coord))
            .count();

        Ok(report)
    }

    pub fn rebake_region(
        &mut self,
        geometry: &NavMeshInputGeometry,
        dirty_bounds: NavWorldBounds,
    ) -> Result<TileRebakeReport, NavMeshError> {
        if !dirty_bounds.is_finite() {
            return Err(NavMeshError::InvalidBakeConfig(
                "dirty_bounds must contain finite coordinates",
            ));
        }
        let target_tiles = self.config.tiles_overlapping_bounds(dirty_bounds);
        self.rebake_tiles(geometry, &target_tiles)
    }

    #[must_use]
    pub fn tile(&self, coord: NavTileCoord) -> Option<&NavMeshAsset> {
        self.tiles.get(&coord)
    }

    #[must_use]
    pub fn tiles(&self) -> &BTreeMap<NavTileCoord, NavMeshAsset> {
        &self.tiles
    }

    #[must_use]
    pub fn tile_coords(&self) -> Vec<NavTileCoord> {
        self.tiles.keys().copied().collect()
    }

    #[must_use]
    pub fn tile_count(&self) -> usize {
        self.tiles.len()
    }

    #[must_use]
    pub const fn config(&self) -> &TiledNavMeshConfig {
        &self.config
    }

    #[must_use]
    pub fn deterministic_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.config.tile_size_cells.to_le_bytes());
        hasher.update(&canonical_f32_bits(self.config.origin_xz[0]).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.config.origin_xz[1]).to_le_bytes());
        hasher.update(&(self.tiles.len() as u64).to_le_bytes());
        for (&coord, asset) in &self.tiles {
            hasher.update(&coord.x.to_le_bytes());
            hasher.update(&coord.z.to_le_bytes());
            let bytes = asset.to_bytes();
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        if !self.dynamic_obstacles.is_empty() || !self.dirty_tiles.is_empty() {
            hasher.update(&(self.dynamic_obstacles.len() as u64).to_le_bytes());
            for (&id, bounds) in &self.dynamic_obstacles {
                hasher.update(&id.to_le_bytes());
                hash_bounds(&mut hasher, *bounds);
            }
            hasher.update(&(self.dirty_tiles.len() as u64).to_le_bytes());
            for &coord in &self.dirty_tiles {
                hasher.update(&coord.x.to_le_bytes());
                hasher.update(&coord.z.to_le_bytes());
            }
        }
        *hasher.finalize().as_bytes()
    }

    pub fn sync_to_runtime(
        &self,
        runtime: &mut NavRuntime,
        tile_islands: &mut BTreeMap<NavTileCoord, u64>,
    ) -> Result<(), NavMeshError> {
        for (_, island_handle) in std::mem::take(tile_islands) {
            let _ = runtime.remove_island(island_handle);
        }
        for (&coord, asset) in &self.tiles {
            let island_handle = runtime.add_island(asset, Vec3::ZERO, 0.0)?;
            tile_islands.insert(coord, island_handle);
        }
        Ok(())
    }

    pub fn apply_rebake_to_runtime(
        &self,
        report: &TileRebakeReport,
        runtime: &mut NavRuntime,
        tile_islands: &mut BTreeMap<NavTileCoord, u64>,
    ) -> Result<(), NavMeshError> {
        for &coord in &report.removed_tiles {
            if let Some(island_handle) = tile_islands.remove(&coord) {
                let _ = runtime.remove_island(island_handle);
            }
        }
        for &coord in report.updated_tiles.iter().chain(report.added_tiles.iter()) {
            if let Some(old_handle) = tile_islands.remove(&coord) {
                let _ = runtime.remove_island(old_handle);
            }
            if let Some(asset) = self.tiles.get(&coord) {
                let new_handle = runtime.add_island(asset, Vec3::ZERO, 0.0)?;
                tile_islands.insert(coord, new_handle);
            }
        }
        Ok(())
    }
}

impl PieParticipant for TiledNavMesh {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::tiled_navmesh"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TiledNavMeshPieSnapshot {
            config: self.config,
            tiles: self.tiles.clone(),
            next_obstacle_id: self.next_obstacle_id,
            dynamic_obstacles: self.dynamic_obstacles.clone(),
            dirty_tiles: self.dirty_tiles.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.tiles.clear();
        self.next_obstacle_id = 1;
        self.dynamic_obstacles.clear();
        self.dirty_tiles.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.tiles = saved.tiles;
            self.next_obstacle_id = saved.next_obstacle_id;
            self.dynamic_obstacles = saved.dynamic_obstacles;
            self.dirty_tiles = saved.dirty_tiles;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hash_bake_config(&mut hasher, &self.config.bake);
        hasher.update(&self.config.tile_size_cells.to_le_bytes());
        hasher.update(&canonical_f32_bits(self.config.origin_xz[0]).to_le_bytes());
        hasher.update(&canonical_f32_bits(self.config.origin_xz[1]).to_le_bytes());
        hasher.update(&self.next_obstacle_id.to_le_bytes());
        hasher.update(&(self.tiles.len() as u64).to_le_bytes());
        for (&coord, asset) in &self.tiles {
            hasher.update(&coord.x.to_le_bytes());
            hasher.update(&coord.z.to_le_bytes());
            let bytes = asset.to_bytes();
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        hasher.update(&(self.dynamic_obstacles.len() as u64).to_le_bytes());
        for (&id, bounds) in &self.dynamic_obstacles {
            hasher.update(&id.to_le_bytes());
            hash_bounds(&mut hasher, *bounds);
        }
        hasher.update(&(self.dirty_tiles.len() as u64).to_le_bytes());
        for &coord in &self.dirty_tiles {
            hasher.update(&coord.x.to_le_bytes());
            hasher.update(&coord.z.to_le_bytes());
        }
        *hasher.finalize().as_bytes()
    }
}

impl TimeMachineParticipant for TiledNavMesh {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Nav
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TILED_NAVMESH_SNAPSHOT_MAGIC);
        out.extend_from_slice(&TILED_NAVMESH_SNAPSHOT_VERSION.to_le_bytes());

        write_bake_config(&mut out, &self.config.bake);
        out.extend_from_slice(&self.config.tile_size_cells.to_le_bytes());
        write_f32(&mut out, self.config.origin_xz[0]);
        write_f32(&mut out, self.config.origin_xz[1]);

        out.extend_from_slice(&self.next_obstacle_id.to_le_bytes());

        out.extend_from_slice(&(self.tiles.len() as u32).to_le_bytes());
        for (&coord, asset) in &self.tiles {
            out.extend_from_slice(&coord.x.to_le_bytes());
            out.extend_from_slice(&coord.z.to_le_bytes());
            let bytes = asset.to_bytes();
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&bytes);
        }

        out.extend_from_slice(&(self.dynamic_obstacles.len() as u32).to_le_bytes());
        for (&id, bounds) in &self.dynamic_obstacles {
            out.extend_from_slice(&id.to_le_bytes());
            write_vec3(&mut out, bounds.min);
            write_vec3(&mut out, bounds.max);
        }

        out.extend_from_slice(&(self.dirty_tiles.len() as u32).to_le_bytes());
        for &coord in &self.dirty_tiles {
            out.extend_from_slice(&coord.x.to_le_bytes());
            out.extend_from_slice(&coord.z.to_le_bytes());
        }

        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let participant_name = self.participant_name();
        let mut reader = TiledSnapshotReader::new(bytes, participant_name);

        let magic = reader.read_exact::<4>()?;
        if magic != TILED_NAVMESH_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid tiled navmesh snapshot magic"));
        }
        let version = reader.read_u32()?;
        if version != TILED_NAVMESH_SNAPSHOT_VERSION {
            return Err(reader.err(format!(
                "unsupported tiled navmesh snapshot version {version}"
            )));
        }

        let bake = read_bake_config(&mut reader)?;
        let tile_size_cells = reader.read_u16()?;
        let origin_x = reader.read_f32()?;
        let origin_z = reader.read_f32()?;
        let config = TiledNavMeshConfig {
            bake,
            tile_size_cells,
            origin_xz: [origin_x, origin_z],
        };
        validate_tiled_config(&config).map_err(|err| reader.err(err.to_string()))?;

        let next_obstacle_id = reader.read_u64()?;

        let tile_count = reader.read_checked_count(12)?;
        let mut tiles = BTreeMap::new();
        for _ in 0..tile_count {
            let x = reader.read_i32()?;
            let z = reader.read_i32()?;
            let blob_len = reader.read_checked_count(1)?;
            let blob = reader.read_slice(blob_len)?;
            let asset =
                NavMeshAsset::from_bytes(blob).map_err(|err| reader.err(err.to_string()))?;
            tiles.insert(NavTileCoord::new(x, z), asset);
        }

        let obstacle_count = reader.read_checked_count(32)?;
        let mut dynamic_obstacles = BTreeMap::new();
        for _ in 0..obstacle_count {
            let id = reader.read_u64()?;
            let min = reader.read_vec3()?;
            let max = reader.read_vec3()?;
            dynamic_obstacles.insert(id, NavWorldBounds::new(min, max));
        }

        let dirty_count = reader.read_checked_count(8)?;
        let mut dirty_tiles = BTreeSet::new();
        for _ in 0..dirty_count {
            let x = reader.read_i32()?;
            let z = reader.read_i32()?;
            dirty_tiles.insert(NavTileCoord::new(x, z));
        }

        if !reader.is_eof() {
            return Err(reader.err("unexpected trailing bytes in tiled navmesh snapshot"));
        }

        self.config = config;
        self.tiles = tiles;
        self.next_obstacle_id = next_obstacle_id;
        self.dynamic_obstacles = dynamic_obstacles;
        self.dirty_tiles = dirty_tiles;
        self.pie_snapshot = None;
        Ok(())
    }
}

fn validate_tiled_config(config: &TiledNavMeshConfig) -> Result<(), NavMeshError> {
    if config.tile_size_cells < MIN_TILE_SIZE_CELLS {
        return Err(NavMeshError::InvalidBakeConfig(
            "tile_size_cells must be at least 4",
        ));
    }
    if !config.origin_xz[0].is_finite() || !config.origin_xz[1].is_finite() {
        return Err(NavMeshError::InvalidBakeConfig(
            "tile origin_xz must be finite",
        ));
    }
    Ok(())
}

fn compute_geometry_bounds(geometry: &NavMeshInputGeometry) -> Option<NavWorldBounds> {
    let mut iter = geometry.vertices.iter().copied();
    let first = iter.next()?;
    let mut min = first;
    let mut max = first;
    for v in iter {
        min = Vec3::new(min.x.min(v.x), min.y.min(v.y), min.z.min(v.z));
        max = Vec3::new(max.x.max(v.x), max.y.max(v.y), max.z.max(v.z));
    }
    Some(NavWorldBounds { min, max })
}

fn append_non_walkable_box(trimesh: &mut TriMesh, min: Vec3, max: Vec3, baffle_step: f32) {
    let x0 = min.x.min(max.x);
    let x1 = min.x.max(max.x);
    let y0 = min.y.min(max.y);
    let y1 = min.y.max(max.y);
    let z0 = min.z.min(max.z);
    let z1 = min.z.max(max.z);

    let mut add_quad = |a: Vec3, b: Vec3, c: Vec3, d: Vec3| {
        let base = trimesh.vertices.len() as u32;
        trimesh.vertices.push(Vec3A::new(a.x, a.y, a.z));
        trimesh.vertices.push(Vec3A::new(b.x, b.y, b.z));
        trimesh.vertices.push(Vec3A::new(c.x, c.y, c.z));
        trimesh.vertices.push(Vec3A::new(d.x, d.y, d.z));
        trimesh.indices.push(UVec3::new(base, base + 1, base + 2));
        trimesh.indices.push(UVec3::new(base, base + 2, base + 3));
        trimesh.area_types.push(AreaType::NOT_WALKABLE);
        trimesh.area_types.push(AreaType::NOT_WALKABLE);
    };

    add_quad(
        Vec3::new(x0, y1, z0),
        Vec3::new(x0, y1, z1),
        Vec3::new(x1, y1, z1),
        Vec3::new(x1, y1, z0),
    );
    add_quad(
        Vec3::new(x0, y0, z0),
        Vec3::new(x1, y0, z0),
        Vec3::new(x1, y0, z1),
        Vec3::new(x0, y0, z1),
    );
    add_quad(
        Vec3::new(x0, y0, z1),
        Vec3::new(x1, y0, z1),
        Vec3::new(x1, y1, z1),
        Vec3::new(x0, y1, z1),
    );
    add_quad(
        Vec3::new(x1, y0, z0),
        Vec3::new(x0, y0, z0),
        Vec3::new(x0, y1, z0),
        Vec3::new(x1, y1, z0),
    );
    add_quad(
        Vec3::new(x1, y0, z1),
        Vec3::new(x1, y0, z0),
        Vec3::new(x1, y1, z0),
        Vec3::new(x1, y1, z1),
    );
    add_quad(
        Vec3::new(x0, y0, z0),
        Vec3::new(x0, y0, z1),
        Vec3::new(x0, y1, z1),
        Vec3::new(x0, y1, z0),
    );

    if baffle_step.is_finite() && baffle_step > 1e-3 {
        let mut y = y0 + baffle_step;
        let mut layers = 0_usize;
        while y < y1 - 1e-3 && layers < MAX_BAFFLE_LAYERS {
            add_quad(
                Vec3::new(x0, y, z0),
                Vec3::new(x0, y, z1),
                Vec3::new(x1, y, z1),
                Vec3::new(x1, y, z0),
            );
            let next_y = y + baffle_step;
            if !next_y.is_finite() || next_y <= y {
                break;
            }
            y = next_y;
            layers += 1;
        }
    }
}

fn bake_single_tile(
    geometry: &NavMeshInputGeometry,
    config: &TiledNavMeshConfig,
    coord: NavTileCoord,
    geom_bounds: NavWorldBounds,
    dynamic_obstacles: &BTreeMap<u64, NavWorldBounds>,
) -> Result<Option<NavMeshAsset>, NavMeshError> {
    let (tile_min_x, tile_max_x, tile_min_z, tile_max_z) = config.tile_world_xz_bounds(coord);
    let border_world = config.border_world_size();
    let pad_min_x = tile_min_x - border_world;
    let pad_max_x = tile_max_x + border_world;
    let pad_min_z = tile_min_z - border_world;
    let pad_max_z = tile_max_z + border_world;

    let mut vertex_remap: Vec<Option<u32>> = vec![None; geometry.vertices.len()];
    let mut local_vertices: Vec<Vec3A> = Vec::new();
    let mut local_indices: Vec<UVec3> = Vec::new();

    for tri in &geometry.indices {
        let a = geometry.vertices[tri[0] as usize];
        let b = geometry.vertices[tri[1] as usize];
        let c = geometry.vertices[tri[2] as usize];

        let tri_min_x = a.x.min(b.x).min(c.x);
        let tri_max_x = a.x.max(b.x).max(c.x);
        let tri_min_z = a.z.min(b.z).min(c.z);
        let tri_max_z = a.z.max(b.z).max(c.z);

        if tri_max_x < pad_min_x
            || tri_min_x > pad_max_x
            || tri_max_z < pad_min_z
            || tri_min_z > pad_max_z
        {
            continue;
        }

        let mut mapped = [0_u32; 3];
        for (slot, &orig_idx) in tri.iter().enumerate() {
            let idx = orig_idx as usize;
            let local_idx = if let Some(existing) = vertex_remap[idx] {
                existing
            } else {
                let v = geometry.vertices[idx];
                let new_idx = local_vertices.len() as u32;
                local_vertices.push(Vec3A::new(v.x, v.y, v.z));
                vertex_remap[idx] = Some(new_idx);
                new_idx
            };
            mapped[slot] = local_idx;
        }
        local_indices.push(UVec3::new(mapped[0], mapped[1], mapped[2]));
    }

    if local_indices.is_empty() {
        return Ok(None);
    }

    let mut trimesh = TriMesh {
        vertices: local_vertices,
        area_types: vec![AreaType::NOT_WALKABLE; local_indices.len()],
        indices: local_indices,
    };
    trimesh.mark_walkable_triangles(config.bake.walkable_slope_angle_rad);

    let mut tile_min_y = geom_bounds.min.y;
    let mut tile_max_y = geom_bounds.max.y;
    let max_carve_y = geom_bounds.max.y + config.bake.agent_height * 2.0 + 1.0;
    let min_carve_y = geom_bounds.min.y - 0.5;
    let baffle_step = (config.bake.agent_height * 0.5)
        .max(config.bake.walkable_climb + 0.2)
        .min((config.bake.agent_height * 0.85).max(0.2));

    for bounds in dynamic_obstacles.values() {
        if bounds.max.x < pad_min_x
            || bounds.min.x > pad_max_x
            || bounds.max.z < pad_min_z
            || bounds.min.z > pad_max_z
        {
            continue;
        }
        let obs_min_y = bounds.min.y.max(min_carve_y);
        let obs_max_y = bounds.max.y.min(max_carve_y);
        if obs_max_y <= obs_min_y {
            continue;
        }
        tile_min_y = tile_min_y.min(obs_min_y);
        tile_max_y = tile_max_y.max(obs_max_y);
        append_non_walkable_box(
            &mut trimesh,
            Vec3::new(bounds.min.x, obs_min_y, bounds.min.z),
            Vec3::new(bounds.max.x, obs_max_y, bounds.max.z),
            baffle_step,
        );
    }

    let tile_aabb = Aabb3d {
        min: GlamVec3::new(pad_min_x, tile_min_y, pad_min_z),
        max: GlamVec3::new(pad_max_x, tile_max_y, pad_max_z),
    };

    let recast_config = ConfigBuilder {
        aabb: tile_aabb,
        agent_radius: config.bake.agent_radius,
        agent_height: config.bake.agent_height,
        walkable_climb: config.bake.walkable_climb,
        walkable_slope_angle: config.bake.walkable_slope_angle_rad,
        cell_size_fraction: config.bake.cell_size_fraction,
        cell_height_fraction: config.bake.cell_height_fraction,
        min_region_size: config.bake.min_region_size,
        merge_region_size: config.bake.merge_region_size,
        max_vertices_per_polygon: config.bake.max_vertices_per_polygon,
        detail_sample_dist: config.bake.detail_sample_dist,
        detail_sample_max_error: config.bake.detail_sample_max_error,
        tile_size: config.tile_size_cells,
        tiling: true,
        ..ConfigBuilder::default()
    }
    .build();

    let mut heightfield = HeightfieldBuilder {
        aabb: recast_config.aabb,
        cell_size: recast_config.cell_size,
        cell_height: recast_config.cell_height,
    }
    .build()
    .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    heightfield
        .rasterize_triangles(&trimesh, recast_config.walkable_climb)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;
    heightfield.filter_low_hanging_walkable_obstacles(recast_config.walkable_climb);
    heightfield.filter_ledge_spans(recast_config.walkable_height, recast_config.walkable_climb);
    heightfield.filter_walkable_low_height_spans(recast_config.walkable_height);

    let mut compact_heightfield = heightfield
        .into_compact(recast_config.walkable_height, recast_config.walkable_climb)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;
    compact_heightfield.erode_walkable_area(recast_config.walkable_radius);
    compact_heightfield.build_distance_field();
    compact_heightfield
        .build_regions(
            recast_config.border_size,
            recast_config.min_region_area,
            recast_config.merge_region_area,
        )
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    let contours = compact_heightfield.build_contours(
        recast_config.max_simplification_error,
        recast_config.max_edge_len,
        recast_config.contour_flags,
    );
    let poly_mesh = contours
        .into_polygon_mesh(recast_config.max_vertices_per_polygon)
        .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    if poly_mesh.polygon_count() == 0 {
        return Ok(None);
    }

    let detail_mesh = DetailNavmesh::new(
        &poly_mesh,
        &compact_heightfield,
        recast_config.detail_sample_dist,
        recast_config.detail_sample_max_error,
    )
    .map_err(|err| NavMeshError::BakeFailed(err.to_string()))?;

    match convert_recast_to_asset(&poly_mesh, &detail_mesh, &config.bake) {
        Ok(asset) => Ok(Some(asset)),
        Err(NavMeshError::EmptyBakedMesh) => Ok(None),
        Err(err) => Err(err),
    }
}

fn hash_bake_config(hasher: &mut blake3::Hasher, cfg: &NavMeshBakeConfig) {
    hasher.update(&canonical_f32_bits(cfg.agent_radius).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.agent_height).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.walkable_climb).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.walkable_slope_angle_rad).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.cell_size_fraction).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.cell_height_fraction).to_le_bytes());
    hasher.update(&cfg.min_region_size.to_le_bytes());
    hasher.update(&cfg.merge_region_size.to_le_bytes());
    hasher.update(&cfg.max_vertices_per_polygon.to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.detail_sample_dist).to_le_bytes());
    hasher.update(&canonical_f32_bits(cfg.detail_sample_max_error).to_le_bytes());
}

fn write_bake_config(out: &mut Vec<u8>, cfg: &NavMeshBakeConfig) {
    write_f32(out, cfg.agent_radius);
    write_f32(out, cfg.agent_height);
    write_f32(out, cfg.walkable_climb);
    write_f32(out, cfg.walkable_slope_angle_rad);
    write_f32(out, cfg.cell_size_fraction);
    write_f32(out, cfg.cell_height_fraction);
    out.extend_from_slice(&cfg.min_region_size.to_le_bytes());
    out.extend_from_slice(&cfg.merge_region_size.to_le_bytes());
    out.extend_from_slice(&cfg.max_vertices_per_polygon.to_le_bytes());
    write_f32(out, cfg.detail_sample_dist);
    write_f32(out, cfg.detail_sample_max_error);
}

fn read_bake_config(
    reader: &mut TiledSnapshotReader<'_>,
) -> Result<NavMeshBakeConfig, TimeMachineError> {
    Ok(NavMeshBakeConfig {
        agent_radius: reader.read_f32()?,
        agent_height: reader.read_f32()?,
        walkable_climb: reader.read_f32()?,
        walkable_slope_angle_rad: reader.read_f32()?,
        cell_size_fraction: reader.read_f32()?,
        cell_height_fraction: reader.read_f32()?,
        min_region_size: reader.read_u16()?,
        merge_region_size: reader.read_u16()?,
        max_vertices_per_polygon: reader.read_u16()?,
        detail_sample_dist: reader.read_f32()?,
        detail_sample_max_error: reader.read_f32()?,
    })
}

fn hash_bounds(hasher: &mut blake3::Hasher, bounds: NavWorldBounds) {
    hasher.update(&canonical_f32_bits(bounds.min.x).to_le_bytes());
    hasher.update(&canonical_f32_bits(bounds.min.y).to_le_bytes());
    hasher.update(&canonical_f32_bits(bounds.min.z).to_le_bytes());
    hasher.update(&canonical_f32_bits(bounds.max.x).to_le_bytes());
    hasher.update(&canonical_f32_bits(bounds.max.y).to_le_bytes());
    hasher.update(&canonical_f32_bits(bounds.max.z).to_le_bytes());
}

#[inline]
fn write_f32(out: &mut Vec<u8>, value: f32) {
    out.extend_from_slice(&canonical_f32_bits(value).to_le_bytes());
}

#[inline]
fn write_vec3(out: &mut Vec<u8>, v: Vec3) {
    write_f32(out, v.x);
    write_f32(out, v.y);
    write_f32(out, v.z);
}

#[inline]
fn canonical_f32_bits(value: f32) -> u32 {
    if value.is_nan() {
        0x7FC0_0000
    } else if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

struct TiledSnapshotReader<'a> {
    data: &'a [u8],
    offset: usize,
    participant_name: &'static str,
}

impl<'a> TiledSnapshotReader<'a> {
    const fn new(data: &'a [u8], participant_name: &'static str) -> Self {
        Self {
            data,
            offset: 0,
            participant_name,
        }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.data.len()
    }

    fn err(&self, detail: impl Into<String>) -> TimeMachineError {
        TimeMachineError::ParticipantDecodeFailed {
            participant_name: self.participant_name.to_owned(),
            detail: detail.into(),
        }
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], TimeMachineError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or_else(|| self.err("snapshot cursor overflow"))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| self.err("unexpected end of tiled navmesh snapshot"))?;
        self.offset = end;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], TimeMachineError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| self.err("snapshot slice offset overflow"))?;
        let slice = self
            .data
            .get(self.offset..end)
            .ok_or_else(|| self.err("truncated slice in tiled navmesh snapshot"))?;
        self.offset = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16, TimeMachineError> {
        Ok(u16::from_le_bytes(self.read_exact::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_i32(&mut self) -> Result<i32, TimeMachineError> {
        Ok(i32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_f32(&mut self) -> Result<f32, TimeMachineError> {
        let value = f32::from_le_bytes(self.read_exact::<4>()?);
        if !value.is_finite() {
            return Err(self.err("non-finite float in tiled navmesh snapshot"));
        }
        Ok(value)
    }

    fn read_vec3(&mut self) -> Result<Vec3, TimeMachineError> {
        Ok(Vec3::new(
            self.read_f32()?,
            self.read_f32()?,
            self.read_f32()?,
        ))
    }

    fn read_checked_count(&mut self, min_bytes_per_item: usize) -> Result<usize, TimeMachineError> {
        let count = self.read_u32()? as usize;
        let required = count
            .checked_mul(min_bytes_per_item)
            .ok_or_else(|| self.err("count overflow in tiled navmesh snapshot"))?;
        if required > self.remaining() {
            return Err(self.err("truncated table in tiled navmesh snapshot"));
        }
        Ok(count)
    }
}

#[cfg(test)]
mod stability_tests {
    use super::*;

    #[test]
    fn tiles_overlapping_bounds_is_bounded_on_extreme_extents() {
        let config = TiledNavMeshConfig::default();
        let extreme = NavWorldBounds::new(Vec3::splat(-1.0e9), Vec3::splat(1.0e9));
        let tiles = config.tiles_overlapping_bounds(extreme);
        assert_eq!(tiles.len(), MAX_OVERLAPPING_TILES);
    }

    #[test]
    fn append_non_walkable_box_caps_baffle_layers_and_terminates_at_large_y() {
        let mut trimesh = TriMesh::default();
        append_non_walkable_box(
            &mut trimesh,
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(2.0, 1.0e6, 2.0),
            0.25,
        );
        // 6 outer faces + at most MAX_BAFFLE_LAYERS interior baffles; 4 vertices per quad.
        assert_eq!(trimesh.vertices.len(), (6 + MAX_BAFFLE_LAYERS) * 4);

        // Large-coordinate f32 precision stagnation: 1e9 + 0.25 == 1e9 must not loop forever.
        let mut high_trimesh = TriMesh::default();
        append_non_walkable_box(
            &mut high_trimesh,
            Vec3::new(0.0, 1.0e9, 0.0),
            Vec3::new(2.0, 1.0e9 + 500.0, 2.0),
            0.25,
        );
        assert!(high_trimesh.vertices.len() <= (6 + MAX_BAFFLE_LAYERS) * 4);
    }
}

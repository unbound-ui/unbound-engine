use std::collections::{BTreeMap, BTreeSet};

use glam::{UVec3, Vec3 as GlamVec3, Vec3A};
use rerecast::{Aabb3d, AreaType, ConfigBuilder, DetailNavmesh, HeightfieldBuilder, TriMesh};
use unbound_engine_core::math::Vec3;

use crate::navmesh::{
    NavMeshAsset, NavMeshBakeConfig, NavMeshError, NavMeshInputGeometry, NavRuntime,
    convert_recast_to_asset, validate_bake_inputs,
};

pub const DEFAULT_TILE_SIZE_CELLS: u16 = 32;

const MIN_TILE_SIZE_CELLS: u16 = 4;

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

    #[must_use]
    pub fn tiles_overlapping_bounds(&self, bounds: NavWorldBounds) -> BTreeSet<NavTileCoord> {
        let mut tiles = BTreeSet::new();
        if !bounds.is_finite() {
            return tiles;
        }
        let expanded = bounds.expanded_xz(self.border_world_size());
        let min_tile = self.tile_coord_for_xz(expanded.min.x, expanded.min.z);
        let max_tile = self.tile_coord_for_xz(expanded.max.x, expanded.max.z);
        for tx in min_tile.x..=max_tile.x {
            for tz in min_tile.z..=max_tile.z {
                tiles.insert(NavTileCoord::new(tx, tz));
            }
        }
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

#[derive(Debug, Clone, PartialEq)]
pub struct TiledNavMesh {
    config: TiledNavMeshConfig,
    tiles: BTreeMap<NavTileCoord, NavMeshAsset>,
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

        let mut tiles = BTreeMap::new();
        for tx in min_tile.x..=max_tile.x {
            for tz in min_tile.z..=max_tile.z {
                let coord = NavTileCoord::new(tx, tz);
                if let Some(asset) = bake_single_tile(geometry, &config, coord, geom_bounds)? {
                    tiles.insert(coord, asset);
                }
            }
        }

        if tiles.is_empty() {
            return Err(NavMeshError::EmptyBakedMesh);
        }

        Ok(Self { config, tiles })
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
            let baked = bake_single_tile(geometry, &self.config, coord, geom_bounds)?;
            match (self.tiles.get(&coord), baked) {
                (None, Some(asset)) => {
                    self.tiles.insert(coord, asset);
                    report.added_tiles.insert(coord);
                }
                (Some(existing), Some(asset)) => {
                    if existing.to_bytes() != asset.to_bytes() {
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

fn bake_single_tile(
    geometry: &NavMeshInputGeometry,
    config: &TiledNavMeshConfig,
    coord: NavTileCoord,
    geom_bounds: NavWorldBounds,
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

    let tile_aabb = Aabb3d {
        min: GlamVec3::new(pad_min_x, geom_bounds.min.y, pad_min_z),
        max: GlamVec3::new(pad_max_x, geom_bounds.max.y, pad_max_z),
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

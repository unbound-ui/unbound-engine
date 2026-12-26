use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use unbound_engine_core::math::Vec3;
use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};
use unbound_engine_nav::{
    NAVMESH_FORMAT_VERSION, NAVMESH_MAGIC, NavMeshAsset, NavMeshBakeConfig, NavMeshError,
    NavMeshInputGeometry, NavTileCoord, NavWorldBounds, TiledNavMesh, TiledNavMeshConfig,
};

use crate::HubError;
use crate::doctor::normalize_display_path;
use crate::json::JsonValue;

pub const NAV_BAKE_MANIFEST_FILE: &str = "navmesh-manifest.json";
pub const NAV_BAKE_TILES_DIR: &str = "tiles";
pub const NAV_BAKE_MANIFEST_SCHEMA_VERSION: u64 = 1;
pub const NAV_BAKE_COMMAND_JSON_SCHEMA_VERSION: u64 = 1;
pub const NAV_VERIFY_COMMAND_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_NAV_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NAV_MANIFEST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavBakeOptions {
    pub out_dir: PathBuf,
    pub input_path: Option<PathBuf>,
    pub tile_size_cells: Option<u16>,
    pub force: bool,
    pub verify: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavTileManifestEntry {
    pub coord_x: i32,
    pub coord_z: i32,
    pub path: String,
    pub input_hash: String,
    pub ubnm_checksum: String,
    pub ubnm_payload_len: u32,
    pub byte_len: usize,
    pub polygon_count: usize,
    pub vertex_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavBakeManifest {
    pub schema_version: u64,
    pub format: String,
    pub format_version: u32,
    pub config_hash: String,
    pub tile_size_cells: u16,
    pub origin_x_bits: u32,
    pub origin_z_bits: u32,
    pub manifest_hash: String,
    pub tiles: BTreeMap<String, NavTileManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavBakeReport {
    pub out_dir: String,
    pub manifest_path: String,
    pub input_source: String,
    pub config_hash: String,
    pub manifest_hash: String,
    pub format: String,
    pub format_version: u32,
    pub total_tiles: usize,
    pub baked_tiles: usize,
    pub cached_tiles: usize,
    pub removed_tiles: usize,
    pub cache_hit_rate_bps: u64,
    pub total_polygons: usize,
    pub total_bytes: usize,
    pub verified: bool,
    pub tiles: BTreeMap<String, NavTileManifestEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavVerifyReport {
    pub out_dir: String,
    pub manifest_path: String,
    pub config_hash: String,
    pub manifest_hash: String,
    pub format: String,
    pub format_version: u32,
    pub verified_tiles: usize,
    pub total_polygons: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavBakeError {
    pub code: &'static str,
    pub message: String,
    pub is_io: bool,
    pub is_verify: bool,
}

impl NavBakeError {
    fn bake(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            is_io: false,
            is_verify: false,
        }
    }

    fn io(message: impl Into<String>) -> Self {
        Self {
            code: "IO_ERROR",
            message: message.into(),
            is_io: true,
            is_verify: false,
        }
    }

    fn verify(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            is_io: false,
            is_verify: true,
        }
    }
}

impl fmt::Display for NavBakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for NavBakeError {}

impl NavBakeManifest {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut tiles_map = BTreeMap::new();
        for (key, entry) in &self.tiles {
            tiles_map.insert(key.clone(), entry.to_json_value());
        }
        JsonValue::object([
            ("config_hash", JsonValue::string(self.config_hash.clone())),
            ("format", JsonValue::string(self.format.clone())),
            (
                "format_version",
                JsonValue::U64(u64::from(self.format_version)),
            ),
            (
                "manifest_hash",
                JsonValue::string(self.manifest_hash.clone()),
            ),
            (
                "origin_x_bits",
                JsonValue::U64(u64::from(self.origin_x_bits)),
            ),
            (
                "origin_z_bits",
                JsonValue::U64(u64::from(self.origin_z_bits)),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("tile_count", JsonValue::usize(self.tiles.len())),
            (
                "tile_size_cells",
                JsonValue::U64(u64::from(self.tile_size_cells)),
            ),
            ("tiles", JsonValue::Object(tiles_map)),
        ])
        .to_pretty_string()
    }
}

impl NavTileManifestEntry {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("byte_len", JsonValue::usize(self.byte_len)),
            ("coord_x", JsonValue::I64(i64::from(self.coord_x))),
            ("coord_z", JsonValue::I64(i64::from(self.coord_z))),
            ("input_hash", JsonValue::string(self.input_hash.clone())),
            ("path", JsonValue::string(self.path.clone())),
            ("polygon_count", JsonValue::usize(self.polygon_count)),
            (
                "ubnm_checksum",
                JsonValue::string(self.ubnm_checksum.clone()),
            ),
            (
                "ubnm_payload_len",
                JsonValue::U64(u64::from(self.ubnm_payload_len)),
            ),
            ("vertex_count", JsonValue::usize(self.vertex_count)),
        ])
    }
}

impl NavBakeReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let hit_whole = self.cache_hit_rate_bps / 100;
        let hit_frac = self.cache_hit_rate_bps % 100;
        let verify_label = if self.verified { "passed" } else { "skipped" };
        let mut lines = Vec::with_capacity(self.tiles.len() + 3);
        lines.push(format!(
            "nav-bake: status=ok format={} v{} out={} source={} total_tiles={} baked={} cached={} removed={} cache_hit={hit_whole}.{hit_frac:02}% polygons={} bytes={} verify={verify_label}",
            self.format,
            self.format_version,
            self.out_dir,
            self.input_source,
            self.total_tiles,
            self.baked_tiles,
            self.cached_tiles,
            self.removed_tiles,
            self.total_polygons,
            self.total_bytes
        ));
        lines.push(format!(
            "  manifest={} config_hash={} manifest_hash={}",
            self.manifest_path, self.config_hash, self.manifest_hash
        ));
        for (key, entry) in &self.tiles {
            lines.push(format!(
                "  tile {key}: path={} polygons={} vertices={} bytes={} ubnm_checksum={}",
                entry.path,
                entry.polygon_count,
                entry.vertex_count,
                entry.byte_len,
                entry.ubnm_checksum
            ));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut tiles_map = BTreeMap::new();
        for (key, entry) in &self.tiles {
            tiles_map.insert(key.clone(), entry.to_json_value());
        }
        let hit_whole = self.cache_hit_rate_bps / 100;
        let hit_frac = self.cache_hit_rate_bps % 100;
        JsonValue::object([
            ("baked_tiles", JsonValue::usize(self.baked_tiles)),
            (
                "cache_hit_rate_bps",
                JsonValue::U64(self.cache_hit_rate_bps),
            ),
            (
                "cache_hit_rate_percent",
                JsonValue::string(format!("{hit_whole}.{hit_frac:02}")),
            ),
            ("cached_tiles", JsonValue::usize(self.cached_tiles)),
            ("command", JsonValue::string("nav-bake")),
            ("config_hash", JsonValue::string(self.config_hash.clone())),
            ("format", JsonValue::string(self.format.clone())),
            (
                "format_version",
                JsonValue::U64(u64::from(self.format_version)),
            ),
            ("input_source", JsonValue::string(self.input_source.clone())),
            (
                "manifest_hash",
                JsonValue::string(self.manifest_hash.clone()),
            ),
            (
                "manifest_path",
                JsonValue::string(self.manifest_path.clone()),
            ),
            ("out_dir", JsonValue::string(self.out_dir.clone())),
            ("removed_tiles", JsonValue::usize(self.removed_tiles)),
            (
                "schema_version",
                JsonValue::U64(NAV_BAKE_COMMAND_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("tiles", JsonValue::Object(tiles_map)),
            ("total_bytes", JsonValue::usize(self.total_bytes)),
            ("total_polygons", JsonValue::usize(self.total_polygons)),
            ("total_tiles", JsonValue::usize(self.total_tiles)),
            ("verified", JsonValue::Bool(self.verified)),
        ])
        .to_pretty_string()
    }
}

impl NavVerifyReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        format!(
            "nav-verify: status=ok format={} v{} out={} verified_tiles={} polygons={} bytes={} manifest_hash={}",
            self.format,
            self.format_version,
            self.out_dir,
            self.verified_tiles,
            self.total_polygons,
            self.total_bytes,
            self.manifest_hash
        )
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("command", JsonValue::string("nav-verify")),
            ("config_hash", JsonValue::string(self.config_hash.clone())),
            ("format", JsonValue::string(self.format.clone())),
            (
                "format_version",
                JsonValue::U64(u64::from(self.format_version)),
            ),
            (
                "manifest_hash",
                JsonValue::string(self.manifest_hash.clone()),
            ),
            (
                "manifest_path",
                JsonValue::string(self.manifest_path.clone()),
            ),
            ("out_dir", JsonValue::string(self.out_dir.clone())),
            (
                "schema_version",
                JsonValue::U64(NAV_VERIFY_COMMAND_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("total_bytes", JsonValue::usize(self.total_bytes)),
            ("total_polygons", JsonValue::usize(self.total_polygons)),
            ("verified_tiles", JsonValue::usize(self.verified_tiles)),
        ])
        .to_pretty_string()
    }
}

#[must_use]
pub fn default_deterministic_nav_scene() -> (NavMeshInputGeometry, TiledNavMeshConfig) {
    let mut geometry = NavMeshInputGeometry::new();
    geometry.add_horizontal_plate(-12.0, 12.0, -12.0, 12.0, 0.0);
    geometry.add_box(Vec3::new(-2.0, 0.0, -2.0), Vec3::new(2.0, 3.0, 2.0));
    geometry.add_box(Vec3::new(5.0, 0.0, -6.0), Vec3::new(7.5, 2.5, -3.5));
    (geometry, TiledNavMeshConfig::default())
}

pub fn bake_navmesh_incremental(options: &NavBakeOptions) -> Result<NavBakeReport, NavBakeError> {
    let (geometry, mut config, input_source) = match &options.input_path {
        Some(path) => {
            let (geom, cfg) = load_nav_scene_config(path)?;
            (geom, cfg, normalize_display_path(path))
        }
        None => {
            let (geom, cfg) = default_deterministic_nav_scene();
            (geom, cfg, String::from("builtin:default"))
        }
    };

    if let Some(tile_size) = options.tile_size_cells {
        config.tile_size_cells = tile_size;
    }

    let geom_bounds = compute_geometry_bounds(&geometry).ok_or_else(|| {
        NavBakeError::bake("EMPTY_GEOMETRY", "input geometry contains no triangles")
    })?;

    if config.tile_size_cells < 4 {
        return Err(NavBakeError::bake(
            "INVALID_CONFIG",
            "tile_size_cells must be at least 4",
        ));
    }

    let config_hash = compute_config_hash(&config);
    let min_tile = config.tile_coord_for_xz(geom_bounds.min.x, geom_bounds.min.z);
    let max_tile = config.tile_coord_for_xz(geom_bounds.max.x, geom_bounds.max.z);

    let mut candidate_hashes: BTreeMap<NavTileCoord, String> = BTreeMap::new();
    for tx in min_tile.x..=max_tile.x {
        for tz in min_tile.z..=max_tile.z {
            let coord = NavTileCoord::new(tx, tz);
            let input_hash =
                compute_tile_input_hash(&config_hash, coord, geom_bounds, &geometry, &config);
            candidate_hashes.insert(coord, input_hash);
        }
    }

    let tiles_dir = options.out_dir.join(NAV_BAKE_TILES_DIR);
    fs::create_dir_all(&tiles_dir).map_err(|err| {
        NavBakeError::io(format!(
            "failed to create navmesh tiles directory `{}`: {err}",
            tiles_dir.display()
        ))
    })?;

    let manifest_path = options.out_dir.join(NAV_BAKE_MANIFEST_FILE);
    let previous_manifest = if options.force || !manifest_path.is_file() {
        None
    } else {
        load_and_validate_manifest(&manifest_path).ok()
    };

    let mut reused_tiles: BTreeMap<NavTileCoord, NavTileManifestEntry> = BTreeMap::new();
    let mut dirty_coords: BTreeSet<NavTileCoord> = BTreeSet::new();
    let mut removed_tiles = 0_usize;

    let mut prev_by_coord: BTreeMap<NavTileCoord, NavTileManifestEntry> = BTreeMap::new();
    if let Some(prev) = &previous_manifest
        && prev.config_hash == config_hash
    {
        for entry in prev.tiles.values() {
            prev_by_coord.insert(
                NavTileCoord::new(entry.coord_x, entry.coord_z),
                entry.clone(),
            );
        }
    }

    for (&coord, current_input_hash) in &candidate_hashes {
        let mut can_reuse = false;
        if let Some(prev_entry) = prev_by_coord.get(&coord)
            && prev_entry.input_hash == *current_input_hash
            && is_safe_relative_tile_path(&prev_entry.path)
        {
            let tile_path = options.out_dir.join(&prev_entry.path);
            if verify_cached_tile_file(&tile_path, prev_entry).is_ok() {
                reused_tiles.insert(coord, prev_entry.clone());
                can_reuse = true;
            }
        }
        if !can_reuse {
            dirty_coords.insert(coord);
        }
    }

    for (&old_coord, old_entry) in &prev_by_coord {
        if !candidate_hashes.contains_key(&old_coord) && is_safe_relative_tile_path(&old_entry.path)
        {
            let old_path = options.out_dir.join(&old_entry.path);
            if old_path.is_file() {
                let _ = fs::remove_file(&old_path);
                removed_tiles += 1;
            }
        }
    }

    let mut final_entries: BTreeMap<String, NavTileManifestEntry> = BTreeMap::new();
    let mut baked_tiles = 0_usize;
    let mut cached_tiles = 0_usize;

    if dirty_coords.is_empty() && !reused_tiles.is_empty() {
        for (&coord, entry) in &reused_tiles {
            final_entries.insert(tile_key(coord), entry.clone());
            cached_tiles += 1;
        }
    } else {
        let tiled = TiledNavMesh::bake_all(&geometry, config)
            .map_err(|err| map_navmesh_error("NAV_BAKE_FAILED", err))?;

        let mut produced_coords: BTreeSet<NavTileCoord> = BTreeSet::new();
        for (&coord, asset) in tiled.tiles() {
            produced_coords.insert(coord);
            let key = tile_key(coord);
            if let Some(reused) = reused_tiles.get(&coord) {
                final_entries.insert(key, reused.clone());
                cached_tiles += 1;
                continue;
            }

            let bytes = asset.to_bytes();
            let header = NavMeshAsset::verify_bytes(&bytes)
                .map_err(|err| map_navmesh_error("UBNM_VERIFY_FAILED", err))?;
            let rel_path = tile_rel_path(coord);
            let abs_path = options.out_dir.join(&rel_path);
            fs::write(&abs_path, &bytes).map_err(|err| {
                NavBakeError::io(format!(
                    "failed to write navmesh tile `{}`: {err}",
                    abs_path.display()
                ))
            })?;

            let input_hash = candidate_hashes.get(&coord).cloned().unwrap_or_else(|| {
                compute_tile_input_hash(&config_hash, coord, geom_bounds, &geometry, &config)
            });

            final_entries.insert(
                key,
                NavTileManifestEntry {
                    coord_x: coord.x,
                    coord_z: coord.z,
                    path: rel_path,
                    input_hash,
                    ubnm_checksum: hash_to_hex(&header.checksum),
                    ubnm_payload_len: header.payload_len,
                    byte_len: bytes.len(),
                    polygon_count: asset.polygon_count(),
                    vertex_count: asset.vertices.len(),
                },
            );
            baked_tiles += 1;
        }

        for (&old_coord, old_entry) in &prev_by_coord {
            if candidate_hashes.contains_key(&old_coord)
                && !produced_coords.contains(&old_coord)
                && is_safe_relative_tile_path(&old_entry.path)
            {
                let stale_path = options.out_dir.join(&old_entry.path);
                if stale_path.is_file() {
                    let _ = fs::remove_file(&stale_path);
                    removed_tiles += 1;
                }
            }
        }
    }

    let expected_tile_files: BTreeSet<String> = final_entries
        .values()
        .map(|entry| entry.path.clone())
        .collect();
    if let Ok(dir_entries) = fs::read_dir(&tiles_dir) {
        let mut stale_paths: Vec<PathBuf> = Vec::new();
        for dir_entry in dir_entries.flatten() {
            let path = dir_entry.path();
            if path.is_file()
                && let Some(file_name) = path.file_name().and_then(|n| n.to_str())
            {
                let rel = format!("{NAV_BAKE_TILES_DIR}/{file_name}");
                if !expected_tile_files.contains(&rel) {
                    stale_paths.push(path);
                }
            }
        }
        stale_paths.sort();
        for stale in stale_paths {
            let _ = fs::remove_file(&stale);
            removed_tiles += 1;
        }
    }

    let origin_x_bits = canonical_f32_bits(config.origin_xz[0]);
    let origin_z_bits = canonical_f32_bits(config.origin_xz[1]);
    let manifest_hash = compute_manifest_hash(
        &config_hash,
        config.tile_size_cells,
        origin_x_bits,
        origin_z_bits,
        &final_entries,
    );

    let manifest = NavBakeManifest {
        schema_version: NAV_BAKE_MANIFEST_SCHEMA_VERSION,
        format: String::from_utf8_lossy(&NAVMESH_MAGIC).into_owned(),
        format_version: NAVMESH_FORMAT_VERSION,
        config_hash: config_hash.clone(),
        tile_size_cells: config.tile_size_cells,
        origin_x_bits,
        origin_z_bits,
        manifest_hash: manifest_hash.clone(),
        tiles: final_entries.clone(),
    };

    let manifest_json = manifest.to_json_string();
    let should_write_manifest = match fs::read_to_string(&manifest_path) {
        Ok(existing) => existing != manifest_json,
        Err(_) => true,
    };
    if should_write_manifest {
        fs::write(&manifest_path, manifest_json.as_bytes()).map_err(|err| {
            NavBakeError::io(format!(
                "failed to write navmesh manifest `{}`: {err}",
                manifest_path.display()
            ))
        })?;
    }

    let verified = if options.verify {
        let _ = verify_nav_bake_output(&options.out_dir)?;
        true
    } else {
        false
    };

    let total_tiles = final_entries.len();
    let cache_hit_rate_bps = if total_tiles == 0 {
        0
    } else {
        ((cached_tiles as u64) * 10_000) / (total_tiles as u64)
    };
    let total_polygons: usize = final_entries.values().map(|e| e.polygon_count).sum();
    let total_bytes: usize = final_entries.values().map(|e| e.byte_len).sum();

    Ok(NavBakeReport {
        out_dir: normalize_display_path(&options.out_dir),
        manifest_path: normalize_display_path(&manifest_path),
        input_source,
        config_hash,
        manifest_hash,
        format: manifest.format,
        format_version: manifest.format_version,
        total_tiles,
        baked_tiles,
        cached_tiles,
        removed_tiles,
        cache_hit_rate_bps,
        total_polygons,
        total_bytes,
        verified,
        tiles: final_entries,
    })
}

pub fn verify_nav_bake_output(out_dir: &Path) -> Result<NavVerifyReport, NavBakeError> {
    let manifest_path = out_dir.join(NAV_BAKE_MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(NavBakeError::verify(
            "MISSING_MANIFEST",
            format!(
                "navmesh manifest `{}` does not exist",
                manifest_path.display()
            ),
        ));
    }

    let manifest = load_and_validate_manifest(&manifest_path)?;
    let mut expected_tile_files: BTreeSet<String> = BTreeSet::new();
    let mut total_polygons = 0_usize;
    let mut total_bytes = 0_usize;

    for (key, entry) in &manifest.tiles {
        let expected_key = tile_key(NavTileCoord::new(entry.coord_x, entry.coord_z));
        if key != &expected_key {
            return Err(NavBakeError::verify(
                "MANIFEST_KEY_MISMATCH",
                format!(
                    "manifest tile key `{key}` does not match coordinates ({}, {})",
                    entry.coord_x, entry.coord_z
                ),
            ));
        }
        if !is_safe_relative_tile_path(&entry.path) {
            return Err(NavBakeError::verify(
                "UNSAFE_TILE_PATH",
                format!("tile `{key}` has unsafe relative path `{}`", entry.path),
            ));
        }
        expected_tile_files.insert(entry.path.clone());

        let tile_path = out_dir.join(&entry.path);
        verify_cached_tile_file(&tile_path, entry)?;
        total_polygons += entry.polygon_count;
        total_bytes += entry.byte_len;
    }

    let tiles_dir = out_dir.join(NAV_BAKE_TILES_DIR);
    if tiles_dir.is_dir() {
        let entries = fs::read_dir(&tiles_dir).map_err(|err| {
            NavBakeError::io(format!(
                "failed to read tiles directory `{}`: {err}",
                tiles_dir.display()
            ))
        })?;
        let mut unexpected: Vec<String> = Vec::new();
        for dir_entry in entries.flatten() {
            let path = dir_entry.path();
            if path.is_file()
                && let Some(file_name) = path.file_name().and_then(|n| n.to_str())
            {
                let rel = format!("{NAV_BAKE_TILES_DIR}/{file_name}");
                if !expected_tile_files.contains(&rel) {
                    unexpected.push(rel);
                }
            }
        }
        if !unexpected.is_empty() {
            unexpected.sort();
            return Err(NavBakeError::verify(
                "UNEXPECTED_TILE_FILE",
                format!(
                    "tiles directory contains untracked file(s): {}",
                    unexpected.join(", ")
                ),
            ));
        }
    }

    Ok(NavVerifyReport {
        out_dir: normalize_display_path(out_dir),
        manifest_path: normalize_display_path(&manifest_path),
        config_hash: manifest.config_hash,
        manifest_hash: manifest.manifest_hash,
        format: manifest.format,
        format_version: manifest.format_version,
        verified_tiles: manifest.tiles.len(),
        total_polygons,
        total_bytes,
    })
}

pub(crate) fn run_nav_bake(args: &[String]) -> Result<String, HubError> {
    let mut out_dir: Option<&str> = None;
    let mut input_path: Option<&str> = None;
    let mut tile_size_cells: Option<u16> = None;
    let mut force = false;
    let mut verify = false;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            out_dir = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_dir = Some(value);
            idx += 1;
        } else if arg == "--input" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--input`",
                )));
            };
            input_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--input=") {
            input_path = Some(value);
            idx += 1;
        } else if arg == "--tile-size" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--tile-size`",
                )));
            };
            tile_size_cells = Some(parse_tile_size(value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--tile-size=") {
            tile_size_cells = Some(parse_tile_size(value)?);
            idx += 1;
        } else if arg == "--force" {
            force = true;
            idx += 1;
        } else if arg == "--verify" {
            verify = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `nav-bake`"
            )));
        } else if out_dir.is_none() {
            out_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `nav-bake`"
            )));
        }
    }

    let Some(out_dir) = out_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub nav-bake --out <out_dir> [--input <scene.navcfg>] [--tile-size <cells>] [--force] [--verify] [--json]",
        )));
    };

    let options = NavBakeOptions {
        out_dir: PathBuf::from(out_dir),
        input_path: input_path.map(PathBuf::from),
        tile_size_cells,
        force,
        verify,
    };

    match bake_navmesh_incremental(&options) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => Err(nav_error_to_hub_error(
            "nav-bake",
            out_dir,
            err,
            json_output,
        )),
    }
}

pub(crate) fn run_nav_verify(args: &[String]) -> Result<String, HubError> {
    let mut out_dir: Option<&str> = None;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            out_dir = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_dir = Some(value);
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `nav-verify`"
            )));
        } else if out_dir.is_none() {
            out_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `nav-verify`"
            )));
        }
    }

    let Some(out_dir) = out_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub nav-verify <out_dir> [--json]",
        )));
    };

    match verify_nav_bake_output(Path::new(out_dir)) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => Err(nav_error_to_hub_error(
            "nav-verify",
            out_dir,
            err,
            json_output,
        )),
    }
}

fn nav_error_to_hub_error(
    command: &'static str,
    out_dir: &str,
    err: NavBakeError,
    json_output: bool,
) -> HubError {
    let schema_version = if command == "nav-verify" {
        NAV_VERIFY_COMMAND_JSON_SCHEMA_VERSION
    } else {
        NAV_BAKE_COMMAND_JSON_SCHEMA_VERSION
    };
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(err.code)),
            ("message", JsonValue::string(err.message.clone())),
            ("out_dir", JsonValue::string(out_dir)),
            ("schema_version", JsonValue::U64(schema_version)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!(
            "{command}: status=failed code={} message={}",
            err.code, err.message
        )
    };

    if err.is_verify {
        HubError::NavVerifyFailed {
            code: err.code,
            report,
        }
    } else {
        HubError::NavBakeFailed {
            code: err.code,
            report,
            is_io: err.is_io,
        }
    }
}

fn parse_tile_size(raw: &str) -> Result<u16, HubError> {
    let parsed: u16 = raw.parse().map_err(|_| {
        HubError::InvalidArguments(format!(
            "invalid `--tile-size` value `{raw}` (expected u16 >= 4)"
        ))
    })?;
    if parsed < 4 {
        return Err(HubError::InvalidArguments(String::from(
            "`--tile-size` must be at least 4",
        )));
    }
    Ok(parsed)
}

fn load_nav_scene_config(
    path: &Path,
) -> Result<(NavMeshInputGeometry, TiledNavMeshConfig), NavBakeError> {
    let metadata = fs::metadata(path).map_err(|err| {
        NavBakeError::io(format!(
            "failed to stat nav scene config `{}`: {err}",
            path.display()
        ))
    })?;
    if metadata.len() as usize > MAX_NAV_INPUT_BYTES {
        return Err(NavBakeError::bake(
            "INPUT_TOO_LARGE",
            format!(
                "nav scene config `{}` exceeds maximum size of {MAX_NAV_INPUT_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let text = fs::read_to_string(path).map_err(|err| {
        NavBakeError::io(format!(
            "failed to read nav scene config `{}`: {err}",
            path.display()
        ))
    })?;
    parse_nav_scene_config(&text)
}

pub fn parse_nav_scene_config(
    text: &str,
) -> Result<(NavMeshInputGeometry, TiledNavMeshConfig), NavBakeError> {
    let mut geometry = NavMeshInputGeometry::new();
    let mut config = TiledNavMeshConfig::default();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            return Err(NavBakeError::bake(
                "INVALID_INPUT_SYNTAX",
                format!("line {line_no}: expected `key = value`"),
            ));
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        match key {
            "tile_size_cells" => {
                config.tile_size_cells = value.parse().map_err(|_| {
                    NavBakeError::bake(
                        "INVALID_INPUT_VALUE",
                        format!("line {line_no}: invalid u16 for `tile_size_cells`"),
                    )
                })?;
            }
            "origin_xz" => {
                let nums = parse_f32_list(value, 2, line_no, key)?;
                config.origin_xz = [nums[0], nums[1]];
            }
            "agent_radius" => {
                config.bake.agent_radius = parse_finite_f32(value, line_no, key)?;
            }
            "agent_height" => {
                config.bake.agent_height = parse_finite_f32(value, line_no, key)?;
            }
            "walkable_climb" => {
                config.bake.walkable_climb = parse_finite_f32(value, line_no, key)?;
            }
            "walkable_slope_deg" => {
                let deg = parse_finite_f32(value, line_no, key)?;
                config.bake.walkable_slope_angle_rad = deg.to_radians();
            }
            "cell_size_fraction" => {
                config.bake.cell_size_fraction = parse_finite_f32(value, line_no, key)?;
            }
            "cell_height_fraction" => {
                config.bake.cell_height_fraction = parse_finite_f32(value, line_no, key)?;
            }
            "min_region_size" => {
                config.bake.min_region_size = value.parse().map_err(|_| {
                    NavBakeError::bake(
                        "INVALID_INPUT_VALUE",
                        format!("line {line_no}: invalid u16 for `min_region_size`"),
                    )
                })?;
            }
            "merge_region_size" => {
                config.bake.merge_region_size = value.parse().map_err(|_| {
                    NavBakeError::bake(
                        "INVALID_INPUT_VALUE",
                        format!("line {line_no}: invalid u16 for `merge_region_size`"),
                    )
                })?;
            }
            "max_vertices_per_polygon" => {
                config.bake.max_vertices_per_polygon = value.parse().map_err(|_| {
                    NavBakeError::bake(
                        "INVALID_INPUT_VALUE",
                        format!("line {line_no}: invalid u16 for `max_vertices_per_polygon`"),
                    )
                })?;
            }
            "detail_sample_dist" => {
                config.bake.detail_sample_dist = parse_finite_f32(value, line_no, key)?;
            }
            "detail_sample_max_error" => {
                config.bake.detail_sample_max_error = parse_finite_f32(value, line_no, key)?;
            }
            "plate" => {
                let nums = parse_f32_list(value, 5, line_no, key)?;
                geometry.add_horizontal_plate(nums[0], nums[1], nums[2], nums[3], nums[4]);
            }
            "box" => {
                let nums = parse_f32_list(value, 6, line_no, key)?;
                geometry.add_box(
                    Vec3::new(nums[0], nums[1], nums[2]),
                    Vec3::new(nums[3], nums[4], nums[5]),
                );
            }
            "tri" => {
                let nums = parse_f32_list(value, 9, line_no, key)?;
                geometry.add_triangle(
                    Vec3::new(nums[0], nums[1], nums[2]),
                    Vec3::new(nums[3], nums[4], nums[5]),
                    Vec3::new(nums[6], nums[7], nums[8]),
                );
            }
            other => {
                return Err(NavBakeError::bake(
                    "UNKNOWN_INPUT_KEY",
                    format!("line {line_no}: unknown nav scene key `{other}`"),
                ));
            }
        }
    }

    if geometry.indices.is_empty() {
        return Err(NavBakeError::bake(
            "EMPTY_GEOMETRY",
            "nav scene config defines no geometry primitives (`plate`, `box`, or `tri`)",
        ));
    }

    Ok((geometry, config))
}

fn parse_finite_f32(raw: &str, line_no: usize, key: &str) -> Result<f32, NavBakeError> {
    let val: f32 = raw.parse().map_err(|_| {
        NavBakeError::bake(
            "INVALID_INPUT_VALUE",
            format!("line {line_no}: invalid float `{raw}` for `{key}`"),
        )
    })?;
    if !val.is_finite() {
        return Err(NavBakeError::bake(
            "INVALID_INPUT_VALUE",
            format!("line {line_no}: non-finite float for `{key}`"),
        ));
    }
    Ok(val)
}

fn parse_f32_list(
    raw: &str,
    expected: usize,
    line_no: usize,
    key: &str,
) -> Result<Vec<f32>, NavBakeError> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != expected {
        return Err(NavBakeError::bake(
            "INVALID_INPUT_VALUE",
            format!(
                "line {line_no}: `{key}` expects {expected} comma-separated floats, got {}",
                parts.len()
            ),
        ));
    }
    let mut out = Vec::with_capacity(expected);
    for part in parts {
        out.push(parse_finite_f32(part, line_no, key)?);
    }
    Ok(out)
}

fn verify_cached_tile_file(
    tile_path: &Path,
    entry: &NavTileManifestEntry,
) -> Result<(), NavBakeError> {
    if !tile_path.is_file() {
        return Err(NavBakeError::verify(
            "MISSING_TILE_FILE",
            format!("navmesh tile `{}` is missing", tile_path.display()),
        ));
    }
    let bytes = fs::read(tile_path).map_err(|err| {
        NavBakeError::io(format!(
            "failed to read navmesh tile `{}`: {err}",
            tile_path.display()
        ))
    })?;
    if bytes.len() != entry.byte_len {
        return Err(NavBakeError::verify(
            "TILE_SIZE_MISMATCH",
            format!(
                "navmesh tile `{}` size mismatch: expected {} bytes, got {} bytes",
                entry.path,
                entry.byte_len,
                bytes.len()
            ),
        ));
    }
    let header = NavMeshAsset::verify_bytes(&bytes).map_err(|err| {
        NavBakeError::verify("UBNM_VERIFY_FAILED", format!("{}: {err}", entry.path))
    })?;
    let expected_checksum = hex_to_hash(&entry.ubnm_checksum).ok_or_else(|| {
        NavBakeError::verify(
            "INVALID_MANIFEST_CHECKSUM",
            format!(
                "manifest tile `{}` contains invalid hex checksum `{}`",
                entry.path, entry.ubnm_checksum
            ),
        )
    })?;
    if header.checksum != expected_checksum {
        return Err(NavBakeError::verify(
            "MANIFEST_CHECKSUM_MISMATCH",
            format!(
                "navmesh tile `{}` checksum mismatch against manifest",
                entry.path
            ),
        ));
    }
    if header.payload_len != entry.ubnm_payload_len {
        return Err(NavBakeError::verify(
            "PAYLOAD_LEN_MISMATCH",
            format!(
                "navmesh tile `{}` payload_len mismatch: manifest={}, header={}",
                entry.path, entry.ubnm_payload_len, header.payload_len
            ),
        ));
    }
    let asset = NavMeshAsset::from_bytes(&bytes).map_err(|err| {
        NavBakeError::verify("UBNM_DECODE_FAILED", format!("{}: {err}", entry.path))
    })?;
    if asset.polygon_count() != entry.polygon_count || asset.vertices.len() != entry.vertex_count {
        return Err(NavBakeError::verify(
            "TILE_METADATA_MISMATCH",
            format!(
                "navmesh tile `{}` geometry counts mismatch manifest (polygons {}/{}, vertices {}/{})",
                entry.path,
                asset.polygon_count(),
                entry.polygon_count,
                asset.vertices.len(),
                entry.vertex_count
            ),
        ));
    }
    Ok(())
}

fn load_and_validate_manifest(path: &Path) -> Result<NavBakeManifest, NavBakeError> {
    let metadata = fs::metadata(path).map_err(|err| {
        NavBakeError::io(format!(
            "failed to stat navmesh manifest `{}`: {err}",
            path.display()
        ))
    })?;
    if metadata.len() as usize > MAX_NAV_MANIFEST_BYTES {
        return Err(NavBakeError::verify(
            "MANIFEST_TOO_LARGE",
            format!(
                "navmesh manifest `{}` exceeds {MAX_NAV_MANIFEST_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        NavBakeError::io(format!(
            "failed to read navmesh manifest `{}`: {err}",
            path.display()
        ))
    })?;
    let parsed =
        parse_json(&raw).map_err(|msg| NavBakeError::verify("INVALID_MANIFEST_JSON", msg))?;
    let root = parsed.as_object().ok_or_else(|| {
        NavBakeError::verify(
            "INVALID_MANIFEST_JSON",
            "manifest root must be a JSON object",
        )
    })?;

    let schema_version = read_u64_field(root, "schema_version")?;
    if schema_version != NAV_BAKE_MANIFEST_SCHEMA_VERSION {
        return Err(NavBakeError::verify(
            "UNSUPPORTED_MANIFEST_SCHEMA",
            format!(
                "unsupported manifest schema_version {schema_version} (expected {NAV_BAKE_MANIFEST_SCHEMA_VERSION})"
            ),
        ));
    }
    let format = read_string_field(root, "format")?;
    let expected_magic = String::from_utf8_lossy(&NAVMESH_MAGIC);
    if format != expected_magic.as_ref() {
        return Err(NavBakeError::verify(
            "UNSUPPORTED_FORMAT",
            format!("unsupported navmesh format `{format}` (expected `{expected_magic}`)"),
        ));
    }
    let format_version_u64 = read_u64_field(root, "format_version")?;
    let format_version = u32::try_from(format_version_u64).map_err(|_| {
        NavBakeError::verify(
            "UNSUPPORTED_FORMAT_VERSION",
            "format_version out of u32 range",
        )
    })?;
    if format_version != NAVMESH_FORMAT_VERSION {
        return Err(NavBakeError::verify(
            "UNSUPPORTED_FORMAT_VERSION",
            format!(
                "unsupported UBNM format_version {format_version} (expected {NAVMESH_FORMAT_VERSION})"
            ),
        ));
    }

    let config_hash = read_string_field(root, "config_hash")?;
    let manifest_hash = read_string_field(root, "manifest_hash")?;
    let tile_size_u64 = read_u64_field(root, "tile_size_cells")?;
    let tile_size_cells = u16::try_from(tile_size_u64).map_err(|_| {
        NavBakeError::verify("INVALID_MANIFEST_FIELD", "tile_size_cells out of u16 range")
    })?;
    let origin_x_bits = u32::try_from(read_u64_field(root, "origin_x_bits")?).map_err(|_| {
        NavBakeError::verify("INVALID_MANIFEST_FIELD", "origin_x_bits out of u32 range")
    })?;
    let origin_z_bits = u32::try_from(read_u64_field(root, "origin_z_bits")?).map_err(|_| {
        NavBakeError::verify("INVALID_MANIFEST_FIELD", "origin_z_bits out of u32 range")
    })?;
    let declared_tile_count = read_u64_field(root, "tile_count")? as usize;

    let tiles_obj = root
        .get("tiles")
        .and_then(ParsedJson::as_object)
        .ok_or_else(|| {
            NavBakeError::verify(
                "INVALID_MANIFEST_FIELD",
                "manifest `tiles` must be a JSON object",
            )
        })?;

    let mut tiles = BTreeMap::new();
    for (key, value) in tiles_obj {
        let obj = value.as_object().ok_or_else(|| {
            NavBakeError::verify(
                "INVALID_MANIFEST_FIELD",
                format!("manifest tile `{key}` must be a JSON object"),
            )
        })?;
        let coord_x = i32::try_from(read_i64_field(obj, "coord_x")?).map_err(|_| {
            NavBakeError::verify(
                "INVALID_MANIFEST_FIELD",
                format!("tile `{key}` coord_x out of i32 range"),
            )
        })?;
        let coord_z = i32::try_from(read_i64_field(obj, "coord_z")?).map_err(|_| {
            NavBakeError::verify(
                "INVALID_MANIFEST_FIELD",
                format!("tile `{key}` coord_z out of i32 range"),
            )
        })?;
        let path = read_string_field(obj, "path")?;
        let input_hash = read_string_field(obj, "input_hash")?;
        let ubnm_checksum = read_string_field(obj, "ubnm_checksum")?;
        let ubnm_payload_len =
            u32::try_from(read_u64_field(obj, "ubnm_payload_len")?).map_err(|_| {
                NavBakeError::verify(
                    "INVALID_MANIFEST_FIELD",
                    format!("tile `{key}` ubnm_payload_len out of u32 range"),
                )
            })?;
        let byte_len = read_u64_field(obj, "byte_len")? as usize;
        let polygon_count = read_u64_field(obj, "polygon_count")? as usize;
        let vertex_count = read_u64_field(obj, "vertex_count")? as usize;

        tiles.insert(
            key.clone(),
            NavTileManifestEntry {
                coord_x,
                coord_z,
                path,
                input_hash,
                ubnm_checksum,
                ubnm_payload_len,
                byte_len,
                polygon_count,
                vertex_count,
            },
        );
    }

    if tiles.len() != declared_tile_count {
        return Err(NavBakeError::verify(
            "TILE_COUNT_MISMATCH",
            format!(
                "manifest tile_count ({declared_tile_count}) does not match tiles map length ({})",
                tiles.len()
            ),
        ));
    }

    let expected_manifest_hash = compute_manifest_hash(
        &config_hash,
        tile_size_cells,
        origin_x_bits,
        origin_z_bits,
        &tiles,
    );
    if manifest_hash != expected_manifest_hash {
        return Err(NavBakeError::verify(
            "MANIFEST_HASH_MISMATCH",
            format!(
                "manifest_hash mismatch: declared `{manifest_hash}`, computed `{expected_manifest_hash}`"
            ),
        ));
    }

    Ok(NavBakeManifest {
        schema_version,
        format,
        format_version,
        config_hash,
        tile_size_cells,
        origin_x_bits,
        origin_z_bits,
        manifest_hash,
        tiles,
    })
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

fn compute_config_hash(config: &TiledNavMeshConfig) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"ubnm-tile-config:v2");
    hasher.write_u32(u32::from(config.tile_size_cells));
    hasher.write_u32(canonical_f32_bits(config.origin_xz[0]));
    hasher.write_u32(canonical_f32_bits(config.origin_xz[1]));
    hash_bake_config(&mut hasher, &config.bake);
    hash_to_hex(&hasher.finalize())
}

fn hash_bake_config(hasher: &mut Blake3Hasher, bake: &NavMeshBakeConfig) {
    hasher.write_u32(canonical_f32_bits(bake.agent_radius));
    hasher.write_u32(canonical_f32_bits(bake.agent_height));
    hasher.write_u32(canonical_f32_bits(bake.walkable_climb));
    hasher.write_u32(canonical_f32_bits(bake.walkable_slope_angle_rad));
    hasher.write_u32(canonical_f32_bits(bake.cell_size_fraction));
    hasher.write_u32(canonical_f32_bits(bake.cell_height_fraction));
    hasher.write_u32(u32::from(bake.min_region_size));
    hasher.write_u32(u32::from(bake.merge_region_size));
    hasher.write_u32(u32::from(bake.max_vertices_per_polygon));
    hasher.write_u32(canonical_f32_bits(bake.detail_sample_dist));
    hasher.write_u32(canonical_f32_bits(bake.detail_sample_max_error));
}

fn compute_tile_input_hash(
    config_hash: &str,
    coord: NavTileCoord,
    geom_bounds: NavWorldBounds,
    geometry: &NavMeshInputGeometry,
    config: &TiledNavMeshConfig,
) -> String {
    let (tile_min_x, tile_max_x, tile_min_z, tile_max_z) = config.tile_world_xz_bounds(coord);
    let border_world = config.border_world_size();
    let pad_min_x = tile_min_x - border_world;
    let pad_max_x = tile_max_x + border_world;
    let pad_min_z = tile_min_z - border_world;
    let pad_max_z = tile_max_z + border_world;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"ubnm-tile-input:v2");
    hasher.write_bytes(config_hash.as_bytes());
    hasher.write_i32(coord.x);
    hasher.write_i32(coord.z);
    hasher.write_u32(canonical_f32_bits(geom_bounds.min.y));
    hasher.write_u32(canonical_f32_bits(geom_bounds.max.y));

    let mut matched_tris = 0_u64;
    for tri in &geometry.indices {
        let Some(&a) = geometry.vertices.get(tri[0] as usize) else {
            continue;
        };
        let Some(&b) = geometry.vertices.get(tri[1] as usize) else {
            continue;
        };
        let Some(&c) = geometry.vertices.get(tri[2] as usize) else {
            continue;
        };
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
        matched_tris += 1;
        for v in [a, b, c] {
            hasher.write_u32(canonical_f32_bits(v.x));
            hasher.write_u32(canonical_f32_bits(v.y));
            hasher.write_u32(canonical_f32_bits(v.z));
        }
    }
    hasher.write_u64(matched_tris);
    hash_to_hex(&hasher.finalize())
}

fn compute_manifest_hash(
    config_hash: &str,
    tile_size_cells: u16,
    origin_x_bits: u32,
    origin_z_bits: u32,
    tiles: &BTreeMap<String, NavTileManifestEntry>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"ubnm-manifest:v1");
    hasher.write_u64(NAV_BAKE_MANIFEST_SCHEMA_VERSION);
    hasher.write_bytes(&NAVMESH_MAGIC);
    hasher.write_u32(NAVMESH_FORMAT_VERSION);
    hasher.write_bytes(config_hash.as_bytes());
    hasher.write_u32(u32::from(tile_size_cells));
    hasher.write_u32(origin_x_bits);
    hasher.write_u32(origin_z_bits);
    hasher.write_u64(tiles.len() as u64);
    for (key, entry) in tiles {
        hasher.write_u64(key.len() as u64);
        hasher.write_bytes(key.as_bytes());
        hasher.write_i32(entry.coord_x);
        hasher.write_i32(entry.coord_z);
        hasher.write_u64(entry.path.len() as u64);
        hasher.write_bytes(entry.path.as_bytes());
        hasher.write_bytes(entry.input_hash.as_bytes());
        hasher.write_bytes(entry.ubnm_checksum.as_bytes());
        hasher.write_u32(entry.ubnm_payload_len);
        hasher.write_u64(entry.byte_len as u64);
        hasher.write_u64(entry.polygon_count as u64);
        hasher.write_u64(entry.vertex_count as u64);
    }
    hash_to_hex(&hasher.finalize())
}

fn tile_key(coord: NavTileCoord) -> String {
    format!("tile_{}_{}", coord.x, coord.z)
}

fn tile_rel_path(coord: NavTileCoord) -> String {
    format!("{NAV_BAKE_TILES_DIR}/tile_{}_{}.navmesh", coord.x, coord.z)
}

fn is_safe_relative_tile_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return false;
        }
    }
    rel.starts_with("tiles/") && rel.ends_with(".navmesh")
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

fn map_navmesh_error(code: &'static str, err: NavMeshError) -> NavBakeError {
    match err {
        NavMeshError::IoError(msg) => NavBakeError::io(msg),
        other => NavBakeError::bake(code, other.to_string()),
    }
}

#[derive(Debug, Clone)]
enum ParsedJson {
    Null,
    Bool,
    I64(i64),
    String(String),
    Object(BTreeMap<String, ParsedJson>),
}

impl ParsedJson {
    fn as_object(&self) -> Option<&BTreeMap<String, ParsedJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(num) => Some(*num),
            _ => None,
        }
    }
}

fn read_string_field(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<String, NavBakeError> {
    obj.get(field)
        .and_then(ParsedJson::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            NavBakeError::verify(
                "INVALID_MANIFEST_FIELD",
                format!("manifest missing or invalid string field `{field}`"),
            )
        })
}

fn read_i64_field(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<i64, NavBakeError> {
    obj.get(field).and_then(ParsedJson::as_i64).ok_or_else(|| {
        NavBakeError::verify(
            "INVALID_MANIFEST_FIELD",
            format!("manifest missing or invalid integer field `{field}`"),
        )
    })
}

fn read_u64_field(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<u64, NavBakeError> {
    let signed = read_i64_field(obj, field)?;
    u64::try_from(signed).map_err(|_| {
        NavBakeError::verify(
            "INVALID_MANIFEST_FIELD",
            format!("manifest integer field `{field}` must be non-negative"),
        )
    })
}

fn parse_json(input: &str) -> Result<ParsedJson, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<ParsedJson, String> {
        if depth > 16 {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(String::from("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'"' => self.parse_string().map(ParsedJson::String),
            b'-' | b'0'..=b'9' => self.parse_i64().map(ParsedJson::I64),
            b't' => self.consume_literal(b"true", ParsedJson::Bool),
            b'f' => self.consume_literal(b"false", ParsedJson::Bool),
            b'n' => self.consume_literal(b"null", ParsedJson::Null),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: ParsedJson) -> Result<ParsedJson, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<ParsedJson, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(ParsedJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!("expected `:` at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at offset {}", self.pos)),
            }
        }
        Ok(ParsedJson::Object(map))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(String::from("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex_slice = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| String::from("truncated \\u escape"))?;
                        self.pos += 4;
                        let hex_str = std::str::from_utf8(hex_slice)
                            .map_err(|_| String::from("invalid UTF-8 in \\u escape"))?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| String::from("invalid hex in \\u escape"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| String::from("invalid unicode scalar"))?;
                        out.push(ch);
                    }
                    _ => return Err(format!("unsupported escape at offset {}", self.pos)),
                }
            } else if b < 0x80 {
                out.push(char::from(b));
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..])
                    .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in UTF-8 char"))?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_i64(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        slice
            .parse::<i64>()
            .map_err(|_| format!("invalid integer `{slice}` at offset {start}"))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::{
        NAV_BAKE_MANIFEST_FILE, NavBakeOptions, bake_navmesh_incremental, verify_nav_bake_output,
    };
    use crate::{EXIT_NAV_VERIFY_FAILED, HubError, run_hub_args};

    fn test_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "unbound_engine_hub_nav_bake_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    #[test]
    fn nav_bake_first_run_and_second_run_incremental_skip_100_percent() {
        let root = test_temp_dir("incremental_skip");
        let out_a = root.join("run_a");
        let out_b = root.join("run_b");

        let opts_a = NavBakeOptions {
            out_dir: out_a.clone(),
            input_path: None,
            tile_size_cells: None,
            force: false,
            verify: true,
        };
        let first = bake_navmesh_incremental(&opts_a).expect("first cold nav bake");
        assert!(first.total_tiles > 1);
        assert_eq!(first.baked_tiles, first.total_tiles);
        assert_eq!(first.cached_tiles, 0);
        assert_eq!(first.cache_hit_rate_bps, 0);
        assert!(first.verified);
        assert_eq!(first.format, "UBNM");
        assert_eq!(first.format_version, 2);

        let second = bake_navmesh_incremental(&opts_a).expect("second incremental nav bake");
        assert_eq!(second.total_tiles, first.total_tiles);
        assert_eq!(second.baked_tiles, 0);
        assert_eq!(second.cached_tiles, first.total_tiles);
        assert_eq!(second.cache_hit_rate_bps, 10_000);
        assert_eq!(second.manifest_hash, first.manifest_hash);
        assert!(second.verified);

        let opts_b = NavBakeOptions {
            out_dir: out_b.clone(),
            input_path: None,
            tile_size_cells: None,
            force: false,
            verify: true,
        };
        let cold_b = bake_navmesh_incremental(&opts_b).expect("second independent cold bake");
        assert_eq!(cold_b.manifest_hash, first.manifest_hash);
        let manifest_a =
            fs::read_to_string(out_a.join(NAV_BAKE_MANIFEST_FILE)).expect("read manifest a");
        let manifest_b =
            fs::read_to_string(out_b.join(NAV_BAKE_MANIFEST_FILE)).expect("read manifest b");
        assert_eq!(manifest_a, manifest_b);

        let verified = verify_nav_bake_output(&out_a).expect("verify nav bake output");
        assert_eq!(verified.verified_tiles, first.total_tiles);
        assert_eq!(verified.manifest_hash, first.manifest_hash);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nav_bake_partial_geometry_change_reuses_untouched_tiles() {
        let root = test_temp_dir("partial_change");
        let scene_path = root.join("scene.navcfg");
        let out_inc = root.join("out_inc");
        let out_full = root.join("out_full");

        let base_scene = "\
tile_size_cells = 32
plate = -12.0, 12.0, -12.0, 12.0, 0.0
box = -10.5, 0.0, -10.5, -8.0, 3.0, -8.0
";
        fs::write(&scene_path, base_scene).expect("write base scene");

        let opts_inc = NavBakeOptions {
            out_dir: out_inc.clone(),
            input_path: Some(scene_path.clone()),
            tile_size_cells: None,
            force: false,
            verify: true,
        };
        let first = bake_navmesh_incremental(&opts_inc).expect("bake base scene");
        assert!(first.total_tiles >= 4);
        assert_eq!(first.baked_tiles, first.total_tiles);

        let modified_scene = "\
tile_size_cells = 32
plate = -12.0, 12.0, -12.0, 12.0, 0.0
box = -10.5, 0.0, -10.5, -8.0, 3.0, -8.0
box = 8.0, 0.0, 8.0, 10.5, 2.5, 10.5
";
        fs::write(&scene_path, modified_scene).expect("write modified scene");

        let second = bake_navmesh_incremental(&opts_inc).expect("incremental rebake");
        assert!(second.cached_tiles > 0);
        assert!(second.baked_tiles > 0);
        assert!(second.baked_tiles < second.total_tiles);
        assert!(second.cache_hit_rate_bps > 0 && second.cache_hit_rate_bps < 10_000);
        assert!(second.verified);

        let opts_full = NavBakeOptions {
            out_dir: out_full.clone(),
            input_path: Some(scene_path),
            tile_size_cells: None,
            force: true,
            verify: true,
        };
        let full = bake_navmesh_incremental(&opts_full).expect("full bake for comparison");
        assert_eq!(second.manifest_hash, full.manifest_hash);
        assert_eq!(second.tiles, full.tiles);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nav_verify_detects_tampered_ubnm_tile_and_rebake_heals() {
        let root = test_temp_dir("tamper_heal");
        let out_dir = root.join("out");

        let opts = NavBakeOptions {
            out_dir: out_dir.clone(),
            input_path: None,
            tile_size_cells: None,
            force: false,
            verify: true,
        };
        let first = bake_navmesh_incremental(&opts).expect("initial bake");
        let first_entry = first.tiles.values().next().expect("at least one tile");
        let tile_path = out_dir.join(&first_entry.path);

        let mut raw = fs::read(&tile_path).expect("read baked tile");
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0xFF;
        fs::write(&tile_path, &raw).expect("tamper tile byte");

        let verify_err = verify_nav_bake_output(&out_dir).expect_err("tampered tile must fail");
        assert_eq!(verify_err.code, "UBNM_VERIFY_FAILED");

        let cli_err = run_hub_args(["nav-verify", out_dir.to_str().expect("utf8 path"), "--json"])
            .expect_err("cli nav-verify must fail on tampered tile");
        assert_eq!(cli_err.exit_code(), EXIT_NAV_VERIFY_FAILED);
        assert!(matches!(cli_err, HubError::NavVerifyFailed { .. }));

        let healed = bake_navmesh_incremental(&opts).expect("rebake heals tampered tile");
        assert_eq!(healed.baked_tiles, 1);
        assert_eq!(healed.cached_tiles, first.total_tiles - 1);
        assert_eq!(healed.manifest_hash, first.manifest_hash);
        assert!(healed.verified);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nav_bake_and_verify_cli_json_roundtrip() {
        let root = test_temp_dir("cli_json");
        let out_dir = root.join("out");
        let out_str = out_dir.to_str().expect("utf8 path");

        let bake_out = run_hub_args(["nav-bake", "--out", out_str, "--verify", "--json"])
            .expect("cli nav-bake json");
        assert!(bake_out.contains("\"command\": \"nav-bake\""));
        assert!(bake_out.contains("\"status\": \"ok\""));
        assert!(bake_out.contains("\"format\": \"UBNM\""));
        assert!(bake_out.contains("\"format_version\": 2"));
        assert!(bake_out.contains("\"verified\": true"));

        let second_out = run_hub_args(["nav-bake", "--out", out_str, "--json"])
            .expect("second cli nav-bake json");
        assert!(second_out.contains("\"baked_tiles\": 0"));
        assert!(second_out.contains("\"cache_hit_rate_bps\": 10000"));

        let verify_out =
            run_hub_args(["nav-verify", out_str, "--json"]).expect("cli nav-verify json");
        assert!(verify_out.contains("\"command\": \"nav-verify\""));
        assert!(verify_out.contains("\"status\": \"ok\""));

        let _ = fs::remove_dir_all(&root);
    }
}

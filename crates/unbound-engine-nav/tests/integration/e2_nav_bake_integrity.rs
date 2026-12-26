use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::math::Vec3;
use unbound_engine_nav::{
    AgentState, NAVMESH_CHECKSUM_LEN, NAVMESH_FORMAT_VERSION, NAVMESH_HEADER_SIZE, NAVMESH_MAGIC,
    NavAgentConfig, NavMeshAsset, NavMeshBakeConfig, NavMeshError, NavMeshInputGeometry,
    NavPathStep, NavRuntime, NavTileCoord, NavWorldBounds, TiledNavMesh, TiledNavMeshConfig,
    bake_navmesh,
};

fn build_arena_geometry(with_center_wall: bool) -> NavMeshInputGeometry {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, 32.0, 0.0, 32.0, 0.0);
    if with_center_wall {
        geom.add_box(Vec3::new(14.0, 0.0, 10.0), Vec3::new(18.0, 3.0, 22.0));
    }
    geom
}

fn default_tiled_config() -> TiledNavMeshConfig {
    TiledNavMeshConfig {
        bake: NavMeshBakeConfig {
            agent_radius: 0.4,
            agent_height: 1.8,
            walkable_climb: 0.4,
            walkable_slope_angle_rad: 45.0_f32.to_radians(),
            cell_size_fraction: 2.0,
            cell_height_fraction: 4.0,
            min_region_size: 4,
            merge_region_size: 12,
            max_vertices_per_polygon: 6,
            detail_sample_dist: 6.0,
            detail_sample_max_error: 1.0,
        },
        tile_size_cells: 32,
        origin_xz: [0.0, 0.0],
    }
}

#[test]
fn ubnm_v2_header_checksum_roundtrip_and_deterministic_bytes() {
    let geom = build_arena_geometry(true);
    let cfg = default_tiled_config().bake;
    let asset_a =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("first navmesh bake failed: {err}"));
    let asset_b =
        bake_navmesh(&geom, &cfg).unwrap_or_else(|err| panic!("second navmesh bake failed: {err}"));

    let bytes_a = asset_a.to_bytes();
    let bytes_b = asset_b.to_bytes();
    assert_eq!(bytes_a, bytes_b);
    assert!(bytes_a.len() > NAVMESH_HEADER_SIZE);

    let header = NavMeshAsset::inspect_header(&bytes_a)
        .unwrap_or_else(|err| panic!("inspect_header failed: {err}"));
    assert_eq!(header.magic, NAVMESH_MAGIC);
    assert_eq!(header.version, NAVMESH_FORMAT_VERSION);
    assert_eq!(header.version, 2);
    assert_eq!(header.flags, 0);
    assert_eq!(
        header.payload_len as usize,
        bytes_a.len() - NAVMESH_HEADER_SIZE
    );
    assert_eq!(header.checksum.len(), NAVMESH_CHECKSUM_LEN);

    let verified = NavMeshAsset::verify_bytes(&bytes_a)
        .unwrap_or_else(|err| panic!("verify_bytes failed: {err}"));
    assert_eq!(verified, header);

    let decoded =
        NavMeshAsset::from_bytes(&bytes_a).unwrap_or_else(|err| panic!("from_bytes failed: {err}"));
    assert_eq!(decoded, asset_a);
    assert_eq!(decoded.deterministic_hash(), asset_a.deterministic_hash());

    let temp_dir = tempfile::tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let path = temp_dir.path().join("arena_v2.navmesh");
    asset_a
        .save_to_file(&path)
        .unwrap_or_else(|err| panic!("save_to_file failed: {err}"));
    let loaded = NavMeshAsset::load_from_file(&path)
        .unwrap_or_else(|err| panic!("load_from_file failed: {err}"));
    assert_eq!(loaded.deterministic_hash(), asset_a.deterministic_hash());
}

#[test]
fn ubnm_detects_single_bit_tampering_in_header_and_payload() {
    let geom = build_arena_geometry(false);
    let asset = bake_navmesh(&geom, &default_tiled_config().bake)
        .unwrap_or_else(|err| panic!("bake failed: {err}"));
    let valid_bytes = asset.to_bytes();

    let payload_positions = [
        NAVMESH_HEADER_SIZE,
        NAVMESH_HEADER_SIZE + (valid_bytes.len() - NAVMESH_HEADER_SIZE) / 2,
        valid_bytes.len() - 1,
    ];
    for pos in payload_positions {
        let mut tampered = valid_bytes.clone();
        tampered[pos] ^= 0x01;
        let err = NavMeshAsset::from_bytes(&tampered).expect_err("tampered payload must fail");
        assert!(
            matches!(err, NavMeshError::ChecksumMismatch { .. }),
            "expected ChecksumMismatch at byte {pos}, got {err:?}"
        );
        assert!(
            err.remediation().is_some_and(|hint| !hint.is_empty()),
            "ChecksumMismatch must include remediation hint"
        );
        assert!(err.to_string().contains("remediation:"));
    }

    let mut bad_checksum = valid_bytes.clone();
    bad_checksum[16] ^= 0x80;
    let err = NavMeshAsset::from_bytes(&bad_checksum).expect_err("corrupted checksum must fail");
    assert!(matches!(err, NavMeshError::ChecksumMismatch { .. }));
    assert!(err.remediation().is_some());

    let mut bad_flags = valid_bytes.clone();
    bad_flags[12] = 0x01;
    let err = NavMeshAsset::from_bytes(&bad_flags).expect_err("non-zero flags must fail");
    assert!(matches!(err, NavMeshError::CorruptedAsset { .. }));
    assert!(err.remediation().is_some());

    let mut trailing = valid_bytes.clone();
    trailing.push(0xAA);
    let err = NavMeshAsset::from_bytes(&trailing).expect_err("trailing bytes must fail");
    assert!(matches!(err, NavMeshError::CorruptedAsset { .. }));
    assert!(err.remediation().is_some());
}

#[test]
fn ubnm_rejects_truncated_and_invalid_magic_files_with_remediation() {
    let geom = build_arena_geometry(false);
    let asset = bake_navmesh(&geom, &default_tiled_config().bake)
        .unwrap_or_else(|err| panic!("bake failed: {err}"));
    let valid_bytes = asset.to_bytes();

    for cut in [
        0_usize,
        3,
        6,
        12,
        NAVMESH_HEADER_SIZE - 1,
        valid_bytes.len() - 1,
    ] {
        let err =
            NavMeshAsset::from_bytes(&valid_bytes[..cut]).expect_err("truncated buffer must fail");
        assert!(
            matches!(err, NavMeshError::TruncatedAsset { actual_bytes, .. } if actual_bytes == cut),
            "expected TruncatedAsset for cut={cut}, got {err:?}"
        );
        assert!(err.remediation().is_some_and(|hint| !hint.is_empty()));
    }

    let mut bad_magic = valid_bytes;
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let err = NavMeshAsset::from_bytes(&bad_magic).expect_err("wrong magic must fail");
    assert!(matches!(
        err,
        NavMeshError::InvalidMagic {
            found: [b'N', b'O', b'P', b'E'],
            expected,
            ..
        } if expected == NAVMESH_MAGIC
    ));
    assert!(err.remediation().is_some_and(|hint| !hint.is_empty()));
}

#[test]
fn ubnm_diagnoses_legacy_v1_and_future_version_with_clear_remediation() {
    let mut legacy_v1 = Vec::new();
    legacy_v1.extend_from_slice(&NAVMESH_MAGIC);
    legacy_v1.extend_from_slice(&1_u32.to_le_bytes());
    legacy_v1.extend_from_slice(&[0_u8; 32]);

    let err_v1 = NavMeshAsset::from_bytes(&legacy_v1).expect_err("v1 asset must be rejected");
    assert!(matches!(
        err_v1,
        NavMeshError::UnsupportedFormatVersion {
            found: 1,
            expected: NAVMESH_FORMAT_VERSION,
            ..
        }
    ));
    let hint_v1 = err_v1.remediation().unwrap_or("");
    assert!(
        hint_v1.contains("v1") && hint_v1.contains("re-bake"),
        "expected v1 re-bake remediation, got: {hint_v1}"
    );

    let mut future_v99 = Vec::new();
    future_v99.extend_from_slice(&NAVMESH_MAGIC);
    future_v99.extend_from_slice(&99_u32.to_le_bytes());
    future_v99.extend_from_slice(&[0_u8; 64]);

    let err_v99 = NavMeshAsset::from_bytes(&future_v99).expect_err("v99 asset must be rejected");
    assert!(matches!(
        err_v99,
        NavMeshError::UnsupportedFormatVersion {
            found: 99,
            expected: NAVMESH_FORMAT_VERSION,
            ..
        }
    ));
    let hint_v99 = err_v99.remediation().unwrap_or("");
    assert!(
        hint_v99.contains("newer") && hint_v99.contains("upgrade"),
        "expected newer-version upgrade remediation, got: {hint_v99}"
    );
}

#[test]
fn ubnm_rejects_structurally_corrupt_payload_even_with_valid_checksum() {
    let empty_asset = NavMeshAsset {
        agent_radius: 0.4,
        agent_height: 1.8,
        vertices: Vec::new(),
        polygons: Vec::new(),
        polygon_type_indices: Vec::new(),
        height_mesh: None,
    };
    let err = NavMeshAsset::from_bytes(&empty_asset.to_bytes())
        .expect_err("empty polygon asset must fail integrity check");
    assert!(matches!(err, NavMeshError::CorruptedAsset { .. }));
    assert!(err.remediation().is_some());

    let oob_asset = NavMeshAsset {
        agent_radius: 0.4,
        agent_height: 1.8,
        vertices: vec![Vec3::new(0.0, 0.0, 0.0), Vec3::new(1.0, 0.0, 0.0)],
        polygons: vec![vec![0, 1, 99]],
        polygon_type_indices: vec![0],
        height_mesh: None,
    };
    let err = NavMeshAsset::from_bytes(&oob_asset.to_bytes())
        .expect_err("out-of-bounds vertex index must fail integrity check");
    assert!(matches!(err, NavMeshError::CorruptedAsset { .. }));
    assert!(err.remediation().is_some());

    let degenerate_asset = NavMeshAsset {
        agent_radius: 0.4,
        agent_height: 1.8,
        vertices: vec![Vec3::new(0.0, 0.0, 0.0), Vec3::new(1.0, 0.0, 0.0)],
        polygons: vec![vec![0, 1]],
        polygon_type_indices: vec![0],
        height_mesh: None,
    };
    let err = NavMeshAsset::from_bytes(&degenerate_asset.to_bytes())
        .expect_err("degenerate 2-vertex polygon must fail integrity check");
    assert!(matches!(err, NavMeshError::CorruptedAsset { .. }));
    assert!(err.remediation().is_some());
}

#[test]
fn tiled_navmesh_incremental_rebake_matches_full_bake_and_updates_runtime_paths() {
    let base_geom = build_arena_geometry(false);
    let wall_geom = build_arena_geometry(true);
    let cfg = default_tiled_config();

    let mut tiled = TiledNavMesh::bake_all(&base_geom, cfg)
        .unwrap_or_else(|err| panic!("initial tiled bake failed: {err}"));
    assert!(
        tiled.tile_count() >= 16,
        "expected multi-tile 32x32 arena, got {} tiles",
        tiled.tile_count()
    );
    let baseline_hash = tiled.deterministic_hash();

    let mut runtime = NavRuntime::new(cfg.bake.agent_radius);
    let mut tile_islands: BTreeMap<NavTileCoord, u64> = BTreeMap::new();
    tiled
        .sync_to_runtime(&mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("sync_to_runtime failed: {err}"));
    runtime.step(1.0 / 60.0);

    let start = Vec3::new(2.0, 0.0, 16.0);
    let goal = Vec3::new(30.0, 0.0, 16.0);
    let baseline_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("cross-tile baseline find_path failed: {err}"));
    assert!(!baseline_path.is_empty());

    let wall_bounds = NavWorldBounds::from_xz(14.0, 18.0, 10.0, 22.0);
    let report = tiled
        .rebake_region(&wall_geom, wall_bounds)
        .unwrap_or_else(|err| panic!("incremental wall rebake failed: {err}"));
    assert!(
        report.changed_tile_count() > 0,
        "inserting center wall must update at least one tile"
    );
    assert!(
        report.untouched_tile_count > 0,
        "incremental rebake must leave distant tiles untouched"
    );
    assert_ne!(tiled.deterministic_hash(), baseline_hash);

    let full_wall = TiledNavMesh::bake_all(&wall_geom, cfg)
        .unwrap_or_else(|err| panic!("full wall bake failed: {err}"));
    assert_eq!(
        tiled.deterministic_hash(),
        full_wall.deterministic_hash(),
        "incremental tile rebake must match full bake_all bit-for-bit"
    );

    tiled
        .apply_rebake_to_runtime(&report, &mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("apply_rebake_to_runtime failed: {err}"));
    runtime.step(1.0 / 60.0);

    let detour_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("detour find_path after wall rebake failed: {err}"));
    assert!(!detour_path.is_empty());
    assert_ne!(detour_path, baseline_path);
    for step in &detour_path {
        if let NavPathStep::Waypoint(p) = *step {
            let inside_wall = p.x > 14.3 && p.x < 17.7 && p.z > 10.3 && p.z < 21.7;
            assert!(
                !inside_wall,
                "detour waypoint must not lie inside solid wall: {p:?}"
            );
        }
    }

    let mut fresh_runtime = NavRuntime::new(cfg.bake.agent_radius);
    let mut fresh_islands: BTreeMap<NavTileCoord, u64> = BTreeMap::new();
    full_wall
        .sync_to_runtime(&mut fresh_runtime, &mut fresh_islands)
        .unwrap_or_else(|err| panic!("fresh sync_to_runtime failed: {err}"));
    fresh_runtime.step(1.0 / 60.0);
    let fresh_detour_path = fresh_runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("fresh detour find_path failed: {err}"));
    assert_eq!(
        detour_path, fresh_detour_path,
        "incremental runtime path must match fresh full-baked runtime path"
    );

    let restore_report = tiled
        .rebake_region(&base_geom, wall_bounds)
        .unwrap_or_else(|err| panic!("incremental restore rebake failed: {err}"));
    assert!(restore_report.changed_tile_count() > 0);
    assert_eq!(
        tiled.deterministic_hash(),
        baseline_hash,
        "removing wall and rebaking region must restore exact baseline hash"
    );

    tiled
        .apply_rebake_to_runtime(&restore_report, &mut runtime, &mut tile_islands)
        .unwrap_or_else(|err| panic!("apply restore rebake failed: {err}"));
    runtime.step(1.0 / 60.0);
    let restored_path = runtime
        .find_path(start, goal)
        .unwrap_or_else(|err| panic!("restored find_path failed: {err}"));
    assert_eq!(restored_path, baseline_path);
}

#[test]
fn tiled_navmesh_manual_rebake_tiles_and_invalid_config_guards() {
    let geom = build_arena_geometry(false);
    let mut bad_cfg = default_tiled_config();
    bad_cfg.tile_size_cells = 2;
    assert!(matches!(
        TiledNavMesh::bake_all(&geom, bad_cfg),
        Err(NavMeshError::InvalidBakeConfig(_))
    ));

    let mut bad_origin = default_tiled_config();
    bad_origin.origin_xz = [f32::NAN, 0.0];
    assert!(matches!(
        TiledNavMesh::bake_all(&geom, bad_origin),
        Err(NavMeshError::InvalidBakeConfig(_))
    ));

    let mut tiled = TiledNavMesh::bake_all(&geom, default_tiled_config())
        .unwrap_or_else(|err| panic!("bake_all failed: {err}"));
    assert!(matches!(
        tiled.rebake_region(&geom, NavWorldBounds::new(Vec3::NAN, Vec3::ZERO)),
        Err(NavMeshError::InvalidBakeConfig(_))
    ));

    let mut single_set = BTreeSet::new();
    single_set.insert(NavTileCoord::new(0, 0));
    let noop_report = tiled
        .rebake_tiles(&geom, &single_set)
        .unwrap_or_else(|err| panic!("noop rebake_tiles failed: {err}"));
    assert_eq!(noop_report.rebaked_tiles.len(), 1);
    assert_eq!(noop_report.changed_tile_count(), 0);
}

#[test]
fn tiled_bake_pathfinding_and_crowd_avoidance_dual_run_byte_exact_determinism() {
    let run_once = || -> ([u8; 32], Vec<NavPathStep>, [u8; 32], usize) {
        let base_geom = build_arena_geometry(false);
        let wall_geom = build_arena_geometry(true);
        let cfg = default_tiled_config();

        let mut tiled = TiledNavMesh::bake_all(&base_geom, cfg)
            .unwrap_or_else(|err| panic!("tiled bake_all failed: {err}"));
        let _ = tiled
            .rebake_region(&wall_geom, NavWorldBounds::from_xz(14.0, 18.0, 10.0, 22.0))
            .unwrap_or_else(|err| panic!("tiled rebake_region failed: {err}"));

        let tiled_hash = tiled.deterministic_hash();

        let mut runtime = NavRuntime::new(cfg.bake.agent_radius);
        for asset in tiled.tiles().values() {
            let bytes = asset.to_bytes();
            let decoded = NavMeshAsset::from_bytes(&bytes)
                .unwrap_or_else(|err| panic!("tile UBNM roundtrip failed: {err}"));
            let _ = runtime
                .add_island(&decoded, Vec3::ZERO, 0.0)
                .unwrap_or_else(|err| panic!("add tile island failed: {err}"));
        }
        runtime.step(1.0 / 60.0);

        let path = runtime
            .find_path(Vec3::new(3.0, 0.0, 16.0), Vec3::new(29.0, 0.0, 16.0))
            .unwrap_or_else(|err| panic!("cross-tile find_path failed: {err}"));

        let agent_cfg = NavAgentConfig {
            radius: 0.4,
            desired_speed: 3.4,
            max_speed: 4.8,
            target_reached_distance: Some(0.6),
        };
        let mut handles = Vec::new();
        for i in 0_u32..4 {
            let z = 4.0 + i as f32 * 1.4;
            let left = runtime.add_agent(Vec3::new(3.0, 0.0, z), agent_cfg);
            let right = runtime.add_agent(Vec3::new(29.0, 0.0, z), agent_cfg);
            let _ = runtime.set_agent_target(left, Some(Vec3::new(29.0, 0.0, z)));
            let _ = runtime.set_agent_target(right, Some(Vec3::new(3.0, 0.0, z)));
            handles.push(left);
            handles.push(right);
        }

        let dt = 1.0 / 60.0;
        for _ in 0..180 {
            runtime.step(dt);
            for &h in &handles {
                let _ = runtime.integrate_agent_motion(h, dt);
            }
        }

        let moving_or_reached = handles
            .iter()
            .filter(|&&h| {
                matches!(
                    runtime.agent_state(h),
                    Some(AgentState::Moving | AgentState::ReachedTarget)
                )
            })
            .count();

        (
            tiled_hash,
            path,
            runtime.deterministic_hash(),
            moving_or_reached,
        )
    };

    let (tiled_a, path_a, rt_a, active_a) = run_once();
    let (tiled_b, path_b, rt_b, active_b) = run_once();

    assert_eq!(tiled_a, tiled_b);
    assert_eq!(path_a, path_b);
    assert_eq!(rt_a, rt_b);
    assert_eq!(active_a, 8);
    assert_eq!(active_b, 8);
}

use unbound_engine_assets::{
    AssetChunkManifest, AssetChunkOverride, AssetDiffKind, AssetPackConfig, AssetPackDiffPlan,
    AssetPackPlanner, AssetPackPlannerError, ChunkDiffKind, LevelRootInput, OversizedAssetPolicy,
    PackAssetInput, diff_pack_manifests,
};
use unbound_engine_core::PieParticipant;

fn asset(key: &str, size_bytes: u64, deps: &[&str]) -> PackAssetInput {
    PackAssetInput::new(
        key,
        *blake3::hash(format!("payload:{key}:{size_bytes}").as_bytes()).as_bytes(),
        size_bytes,
        deps.iter().map(|s| (*s).to_owned()).collect(),
    )
}

#[test]
fn unordered_inputs_produce_byte_identical_manifests_hashes_and_roundtrips() {
    let shared_tex = asset("textures/common_noise.png", 250, &[]);
    let shared_mat = asset("materials/common.mat", 150, &["textures/common_noise.png"]);
    let lvl_a_root = asset(
        "levels/a.scene",
        500,
        &["materials/common.mat", "props/z.glb"],
    );
    let lvl_b_root = asset(
        "levels/b.scene",
        500,
        &["materials/common.mat", "props/a.glb"],
    );
    let prop_z = asset("props/z.glb", 400, &[]);
    let prop_a = asset("props/a.glb", 400, &[]);

    let order_1 = vec![
        prop_z.clone(),
        lvl_b_root.clone(),
        shared_tex.clone(),
        lvl_a_root.clone(),
        prop_a.clone(),
        shared_mat.clone(),
    ];
    let order_2 = vec![
        shared_mat.clone(),
        prop_a.clone(),
        lvl_a_root.clone(),
        shared_tex.clone(),
        lvl_b_root.clone(),
        prop_z.clone(),
    ];

    let levels_1 = vec![
        LevelRootInput::new("level_b", vec!["levels/b.scene".to_owned()]),
        LevelRootInput::new("level_a", vec!["levels/a.scene".to_owned()]),
    ];
    let levels_2 = vec![
        LevelRootInput::new("level_a", vec!["levels/a.scene".to_owned()]),
        LevelRootInput::new("level_b", vec!["levels/b.scene".to_owned()]),
    ];

    let planner = AssetPackPlanner::new(AssetPackConfig::new(900, 2, "pak_base")).expect("planner");
    let m1 = planner.plan_manifest(&order_1, &levels_1).expect("m1");
    let m2 = planner.plan_manifest(&order_2, &levels_2).expect("m2");

    assert_eq!(m1, m2);
    assert_eq!(m1.manifest_hash(), m2.manifest_hash());

    // Transitive shared assets (common.mat + common_noise.png) promoted to base chunk.
    assert!(m1.promoted_shared_assets.contains("materials/common.mat"));
    assert!(
        m1.promoted_shared_assets
            .contains("textures/common_noise.png")
    );
    assert_eq!(m1.chunks[0].chunk_id, "pak_base");
    assert!(m1.chunks[0].is_base_chunk);
    assert_eq!(m1.chunks[0].total_bytes, 400);

    // Remaining assets: levels/a.scene(500), levels/b.scene(500), props/a.glb(400), props/z.glb(400)
    // FFD with tie-break by asset_key ascending:
    // chunk_0000: levels/a.scene(500) + props/a.glb(400) = 900
    // chunk_0001: levels/b.scene(500) + props/z.glb(400) = 900
    assert_eq!(m1.chunks.len(), 3);
    assert_eq!(m1.chunks[1].chunk_id, "chunk_0000");
    let c0_keys: Vec<&str> = m1.chunks[1]
        .entries
        .iter()
        .map(|e| e.asset_key.as_str())
        .collect();
    assert_eq!(c0_keys, vec!["levels/a.scene", "props/a.glb"]);
    let c1_keys: Vec<&str> = m1.chunks[2]
        .entries
        .iter()
        .map(|e| e.asset_key.as_str())
        .collect();
    assert_eq!(c1_keys, vec!["levels/b.scene", "props/z.glb"]);

    // Level chunk requirements include base chunk + level-specific chunk.
    assert!(m1.level_chunks["level_a"].contains("pak_base"));
    assert!(m1.level_chunks["level_a"].contains("chunk_0000"));
    assert!(m1.level_chunks["level_b"].contains("pak_base"));
    assert!(m1.level_chunks["level_b"].contains("chunk_0001"));

    // RON & JSON canonical serialization and roundtrip byte-identity.
    let ron_1 = m1.to_ron_canonical().expect("ron 1");
    let ron_2 = m2.to_ron_canonical().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(!ron_1.contains('\r'));
    assert!(ron_1.ends_with('\n'));
    let from_ron = AssetChunkManifest::from_ron_str(&ron_1).expect("from ron");
    assert_eq!(from_ron, m1);
    assert_eq!(from_ron.manifest_hash(), m1.manifest_hash());

    let json_1 = m1.to_json_canonical();
    let json_2 = m2.to_json_canonical();
    assert_eq!(json_1, json_2);
    assert!(!json_1.contains('\r'));
    assert!(json_1.ends_with('\n'));
    let from_json = AssetChunkManifest::from_json_str(&json_1).expect("from json");
    assert_eq!(from_json, m1);
    assert_eq!(from_json.manifest_hash(), m1.manifest_hash());
}

#[test]
fn diff_pack_manifests_computes_chunk_and_asset_deltas_and_roundtrips() {
    let planner = AssetPackPlanner::new(AssetPackConfig::new(1000, 2, "base")).expect("planner");

    let shared = asset("shared/core.bin", 300, &[]);
    let lvl1_v1 = asset("levels/l1.scene", 500, &["shared/core.bin"]);
    let lvl2_v1 = asset("levels/l2.scene", 500, &["shared/core.bin"]);
    let old_only = asset("props/retired.glb", 450, &[]);

    let levels = vec![
        LevelRootInput::new("l1", vec!["levels/l1.scene".to_owned()]),
        LevelRootInput::new("l2", vec!["levels/l2.scene".to_owned()]),
    ];

    let m1 = planner
        .plan_manifest(
            &[shared.clone(), lvl1_v1.clone(), lvl2_v1.clone(), old_only],
            &levels,
        )
        .expect("m1");

    // Identical manifest diff must be empty and reuse all bytes.
    let noop = diff_pack_manifests(&m1, &m1);
    assert!(noop.is_empty());
    assert_eq!(noop.chunk_download_bytes, 0);
    assert_eq!(noop.asset_download_bytes, 0);
    assert_eq!(noop.chunk_reused_bytes, m1.total_bytes);
    assert_eq!(noop.asset_reused_bytes, m1.total_bytes);

    // v2: keep shared & lvl1 unchanged, modify lvl2 content, remove retired.glb, add dlc.glb.
    let mut lvl2_v2 = asset("levels/l2.scene", 520, &["shared/core.bin"]);
    lvl2_v2.content_blake3 = *blake3::hash(b"l2_v2_updated_bytes").as_bytes();
    let dlc_new = asset("props/dlc_boss.glb", 600, &[]);

    let m2 = planner
        .plan_manifest(&[shared, lvl1_v1, lvl2_v2, dlc_new], &levels)
        .expect("m2");

    let diff = diff_pack_manifests(&m1, &m2);
    assert!(!diff.is_empty());
    assert_eq!(diff.old_manifest_hash, m1.manifest_hash());
    assert_eq!(diff.new_manifest_hash, m2.manifest_hash());

    // Base chunk is untouched and reused!
    assert!(
        diff.reused_chunks
            .iter()
            .any(|c| c.chunk_id == "base" && c.kind == ChunkDiffKind::Reused)
    );

    assert_eq!(diff.added_assets.len(), 1);
    assert_eq!(diff.added_assets[0].asset_key, "props/dlc_boss.glb");
    assert_eq!(diff.added_assets[0].kind, AssetDiffKind::Added);

    assert_eq!(diff.modified_assets.len(), 1);
    assert_eq!(diff.modified_assets[0].asset_key, "levels/l2.scene");
    assert_eq!(diff.modified_assets[0].kind, AssetDiffKind::Modified);

    assert_eq!(diff.removed_assets.len(), 1);
    assert_eq!(diff.removed_assets[0].asset_key, "props/retired.glb");
    assert_eq!(diff.removed_assets[0].kind, AssetDiffKind::Removed);

    assert_eq!(diff.reused_assets.len(), 2);
    assert_eq!(diff.asset_download_bytes, 600 + 520);
    assert_eq!(diff.asset_reused_bytes, 300 + 500);
    assert_eq!(diff.asset_removed_bytes, 450);

    // RON & JSON canonical roundtrip for AssetPackDiffPlan.
    let ron = diff.to_ron_canonical().expect("diff ron");
    let from_ron = AssetPackDiffPlan::from_ron_str(&ron).expect("diff from ron");
    assert_eq!(from_ron, diff);
    assert_eq!(from_ron.diff_hash(), diff.diff_hash());

    let json = diff.to_json_canonical();
    let from_json = AssetPackDiffPlan::from_json_str(&json).expect("diff from json");
    assert_eq!(from_json, diff);
    assert_eq!(from_json.diff_hash(), diff.diff_hash());
}

#[test]
fn invalid_configs_cycles_dangling_keys_and_oversized_assets_return_structured_errors() {
    assert!(matches!(
        AssetPackPlanner::new(AssetPackConfig::new(0, 2, "base")),
        Err(AssetPackPlannerError::ZeroMaxChunkBytes)
    ));
    assert!(matches!(
        AssetPackPlanner::new(AssetPackConfig::new(1024, 0, "base")),
        Err(AssetPackPlannerError::InvalidSharedPromotionThreshold { threshold: 0 })
    ));
    assert!(matches!(
        AssetPackPlanner::new(AssetPackConfig::new(1024, 2, "")),
        Err(AssetPackPlannerError::EmptyBaseChunkId)
    ));

    let planner = AssetPackPlanner::new(AssetPackConfig::new(500, 2, "base")).expect("planner");

    // Empty asset key
    assert!(matches!(
        planner.plan_manifest(&[asset("", 100, &[])], &[]),
        Err(AssetPackPlannerError::EmptyAssetKey)
    ));

    // Duplicate asset key
    assert!(matches!(
        planner.plan_manifest(&[asset("dup", 100, &[]), asset("dup", 200, &[])], &[]),
        Err(AssetPackPlannerError::DuplicateAssetKey { asset_key }) if asset_key == "dup"
    ));

    // Dangling dependency key
    assert!(matches!(
        planner.plan_manifest(&[asset("a", 100, &["missing_dep"])], &[]),
        Err(AssetPackPlannerError::DanglingAssetKey { owner, missing_asset_key })
            if owner == "a" && missing_asset_key == "missing_dep"
    ));

    // Dangling level root key
    assert!(matches!(
        planner.plan_manifest(
            &[asset("a", 100, &[])],
            &[LevelRootInput::new("lvl1", vec!["missing_root".to_owned()])],
        ),
        Err(AssetPackPlannerError::DanglingAssetKey { owner, missing_asset_key })
            if owner == "level:lvl1" && missing_asset_key == "missing_root"
    ));

    // Self-cycle
    assert!(matches!(
        planner.plan_manifest(&[asset("self", 100, &["self"])], &[]),
        Err(AssetPackPlannerError::DependencyCycle { cycle }) if cycle == vec!["self", "self"]
    ));

    // Multi-node cycle (deterministic order regardless of input order)
    let cyc_err = planner
        .plan_manifest(
            &[
                asset("c", 100, &["a"]),
                asset("b", 100, &["c"]),
                asset("a", 100, &["b"]),
            ],
            &[],
        )
        .expect_err("must detect 3-node cycle");
    assert!(matches!(
        cyc_err,
        AssetPackPlannerError::DependencyCycle { cycle } if cycle == vec!["a", "b", "c", "a"]
    ));

    // Single asset exceeds max_chunk_bytes under Reject policy
    assert!(matches!(
        planner.plan_manifest(&[asset("huge.bin", 900, &[])], &[]),
        Err(AssetPackPlannerError::AssetExceedsMaxChunkBytes {
            asset_key,
            size_bytes: 900,
            max_chunk_bytes: 500
        }) if asset_key == "huge.bin"
    ));

    // Under Split policy, oversized asset splits into explicit parts <= max_chunk_bytes
    let split_planner = AssetPackPlanner::new(
        AssetPackConfig::new(500, 2, "base").with_oversized_policy(OversizedAssetPolicy::Split),
    )
    .expect("split planner");
    let split_manifest = split_planner
        .plan_manifest(&[asset("huge.bin", 1200, &[])], &[])
        .expect("split manifest");
    assert!(split_manifest.split_assets.contains("huge.bin"));
    assert_eq!(split_manifest.asset_to_chunks["huge.bin"].len(), 3);
    assert!(split_manifest.chunks.iter().all(|c| c.total_bytes <= 500));
    assert_eq!(split_manifest.total_bytes, 1200);
}

#[test]
fn pie_participant_roundtrip_eliminates_staged_cache_and_custom_overrides_residue() {
    let mut planner =
        AssetPackPlanner::new(AssetPackConfig::new(1024, 2, "pak_base")).expect("planner");
    planner.set_logical_tick(15);
    let baseline_assets = vec![
        asset("core/ui.bin", 256, &[]),
        asset("levels/l1.bin", 300, &[]),
    ];
    let _ = planner
        .plan_and_cache("v1_release", &baseline_assets, &[])
        .expect("cache baseline");

    let pre_pie_hash = PieParticipant::state_hash(&planner);
    let pre_pie_json = planner.to_json_canonical();
    let pre_pie_ron = planner.to_ron_canonical().expect("pre pie ron");

    // Verify planner RON & JSON roundtrip
    let from_json = AssetPackPlanner::from_json_str(&pre_pie_json).expect("planner from json");
    let from_ron = AssetPackPlanner::from_ron_str(&pre_pie_ron).expect("planner from ron");
    assert_eq!(from_json.state_hash(), pre_pie_hash);
    assert_eq!(from_ron.state_hash(), pre_pie_hash);

    planner.capture_pie_snapshot();

    // Mutate during PIE: add custom overrides, stage temporary manifest, advance logical tick.
    planner.set_logical_tick(88);
    planner
        .set_override("levels/l1.bin", AssetChunkOverride::PinToBaseChunk)
        .expect("override pin base");
    planner
        .set_override(
            "core/ui.bin",
            AssetChunkOverride::PinToChunkGroup {
                group_id: "pie_debug_group".to_owned(),
            },
        )
        .expect("override pin group");
    let pie_manifest = planner
        .plan_manifest(&baseline_assets, &[])
        .expect("pie plan");
    planner
        .stage_manifest("pie_transient_build", pie_manifest)
        .expect("stage pie manifest");

    assert_eq!(planner.override_count(), 2);
    assert_eq!(planner.staged_count(), 1);
    assert_ne!(PieParticipant::state_hash(&planner), pre_pie_hash);

    planner.reset_pie_state();
    assert_eq!(planner.logical_tick(), 0);
    assert_eq!(planner.override_count(), 0);
    assert_eq!(planner.cached_count(), 0);
    assert_eq!(planner.staged_count(), 0);

    planner.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&planner), pre_pie_hash);
    assert_eq!(planner.to_json_canonical(), pre_pie_json);
    assert_eq!(
        planner.to_ron_canonical().expect("post pie ron"),
        pre_pie_ron
    );
    assert_eq!(planner.logical_tick(), 15);
    assert_eq!(planner.override_count(), 0);
    assert_eq!(planner.staged_count(), 0);
    assert_eq!(planner.cached_count(), 1);
}

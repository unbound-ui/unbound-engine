use std::collections::BTreeMap;

use unbound_engine_assets::{
    AssetCookCacheError, AssetCookCacheIndex, CookAssetInput, CookCacheEntry,
    CookGcCandidateReason, CookGcPolicy, CookInvalidationReason, CookRecipeKey,
};
use unbound_engine_core::PieParticipant;

fn cook_entry_from_plan(
    input: &CookAssetInput,
    resolved: &BTreeMap<String, CookRecipeKey>,
    cooked_size_bytes: u64,
    last_used_tick: u64,
    pinned: bool,
) -> CookCacheEntry {
    let mut dep_digests = BTreeMap::new();
    for dep in &input.dependencies {
        dep_digests.insert(dep.clone(), resolved[dep]);
    }
    let payload_hash = *blake3::hash(format!("cooked:{}", input.asset_key).as_bytes()).as_bytes();
    CookCacheEntry::from_input(
        input,
        dep_digests,
        payload_hash,
        cooked_size_bytes,
        last_used_tick,
        pinned,
    )
}

#[test]
fn unordered_asset_tables_produce_byte_identical_plans_hashes_and_serializations() {
    let tex_z = CookAssetInput::from_source_bytes("textures/z_norm.png", b"nz", b"bc5", 1, vec![]);
    let tex_a =
        CookAssetInput::from_source_bytes("textures/a_albedo.png", b"al", b"bc7", 1, vec![]);
    let mat_b = CookAssetInput::from_source_bytes(
        "materials/b_body.mat",
        b"mb",
        b"pbr",
        1,
        vec![
            "textures/z_norm.png".to_owned(),
            "textures/a_albedo.png".to_owned(),
        ],
    );
    let mat_a = CookAssetInput::from_source_bytes(
        "materials/a_armor.mat",
        b"ma",
        b"pbr",
        1,
        vec![
            "textures/a_albedo.png".to_owned(),
            "textures/z_norm.png".to_owned(),
        ],
    );
    let prefab = CookAssetInput::from_source_bytes(
        "prefabs/hero.prefab",
        b"pf",
        b"v1",
        1,
        vec![
            "materials/b_body.mat".to_owned(),
            "materials/a_armor.mat".to_owned(),
        ],
    );

    let order_1 = vec![
        prefab.clone(),
        mat_b.clone(),
        tex_z.clone(),
        mat_a.clone(),
        tex_a.clone(),
    ];
    let order_2 = vec![
        tex_a.clone(),
        mat_a.clone(),
        tex_z.clone(),
        mat_b.clone(),
        prefab.clone(),
    ];

    let mut idx_1 = AssetCookCacheIndex::new();
    let mut idx_2 = AssetCookCacheIndex::new();
    let plan_1 = idx_1.plan_incremental_cook(&order_1).expect("plan 1");
    let plan_2 = idx_2.plan_incremental_cook(&order_2).expect("plan 2");

    assert_eq!(plan_1, plan_2);
    assert_eq!(plan_1.plan_hash, plan_2.plan_hash);

    let step_keys: Vec<&str> = plan_1.steps.iter().map(|s| s.asset_key.as_str()).collect();
    assert_eq!(
        step_keys,
        vec![
            "textures/a_albedo.png",
            "textures/z_norm.png",
            "materials/a_armor.mat",
            "materials/b_body.mat",
            "prefabs/hero.prefab",
        ]
    );
    assert_eq!(plan_1.steps[0].topo_layer, 0);
    assert_eq!(plan_1.steps[1].topo_layer, 0);
    assert_eq!(plan_1.steps[2].topo_layer, 1);
    assert_eq!(plan_1.steps[3].topo_layer, 1);
    assert_eq!(plan_1.steps[4].topo_layer, 2);

    for input in &order_1 {
        idx_1
            .record_cooked(cook_entry_from_plan(
                input,
                &plan_1.resolved_recipe_keys,
                1024,
                5,
                false,
            ))
            .expect("record idx_1");
    }
    for input in order_2.iter().rev() {
        idx_2
            .record_cooked(cook_entry_from_plan(
                input,
                &plan_2.resolved_recipe_keys,
                1024,
                5,
                false,
            ))
            .expect("record idx_2");
    }

    assert_eq!(idx_1.state_hash(), idx_2.state_hash());
    let ron_1 = idx_1.to_ron_canonical().expect("ron 1");
    let ron_2 = idx_2.to_ron_canonical().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(!ron_1.contains('\r'));
    assert!(ron_1.ends_with('\n'));

    let json_1 = idx_1.to_json_canonical();
    let json_2 = idx_2.to_json_canonical();
    assert_eq!(json_1, json_2);
    assert!(!json_1.contains('\r'));
    assert!(json_1.ends_with('\n'));

    let from_ron = AssetCookCacheIndex::from_ron_str(&ron_1).expect("ron roundtrip");
    let from_json = AssetCookCacheIndex::from_json_str(&json_1).expect("json roundtrip");
    assert_eq!(from_ron.state_hash(), idx_1.state_hash());
    assert_eq!(from_json.state_hash(), idx_1.state_hash());
    assert_eq!(from_ron, idx_1);
    assert_eq!(from_json, idx_1);
}

#[test]
fn transitive_invalidation_minimal_dirty_set_and_five_reasons() {
    let mut index = AssetCookCacheIndex::new();
    let tex_a = CookAssetInput::from_source_bytes("tex/a.png", b"a1", b"bc7", 1, vec![]);
    let tex_b = CookAssetInput::from_source_bytes("tex/b.png", b"b1", b"bc7", 1, vec![]);
    let mat_a = CookAssetInput::from_source_bytes(
        "mat/a.mat",
        b"ma1",
        b"std",
        1,
        vec!["tex/a.png".to_owned()],
    );
    let mat_b = CookAssetInput::from_source_bytes(
        "mat/b.mat",
        b"mb1",
        b"std",
        1,
        vec!["tex/b.png".to_owned()],
    );
    let scene = CookAssetInput::from_source_bytes(
        "scenes/main.scene",
        b"sc1",
        b"s1",
        1,
        vec!["mat/a.mat".to_owned(), "mat/b.mat".to_owned()],
    );
    let sfx = CookAssetInput::from_source_bytes("audio/sfx.wav", b"w1", b"pcm", 1, vec![]);

    let baseline_inputs = vec![
        tex_a.clone(),
        tex_b.clone(),
        mat_a.clone(),
        mat_b.clone(),
        scene.clone(),
        sfx.clone(),
    ];
    let init_plan = index
        .plan_incremental_cook(&baseline_inputs)
        .expect("init plan");
    for input in &baseline_inputs {
        index
            .record_cooked(cook_entry_from_plan(
                input,
                &init_plan.resolved_recipe_keys,
                512,
                1,
                false,
            ))
            .expect("record");
    }

    let tex_a_v2 = CookAssetInput::from_source_bytes("tex/a.png", b"a2", b"bc7", 1, vec![]);
    let tex_b_settings = CookAssetInput::from_source_bytes("tex/b.png", b"b1", b"astc", 1, vec![]);
    let sfx_upgraded = CookAssetInput::from_source_bytes("audio/sfx.wav", b"w1", b"pcm", 2, vec![]);

    let delta_plan = index
        .plan_incremental_cook(&[
            scene.clone(),
            mat_b.clone(),
            mat_a.clone(),
            tex_a_v2,
            tex_b_settings,
            sfx_upgraded,
        ])
        .expect("delta plan");

    assert_eq!(delta_plan.dirty_count, 6);
    assert_eq!(
        delta_plan.evaluations["tex/a.png"].reason,
        CookInvalidationReason::SourceChanged
    );
    assert_eq!(
        delta_plan.evaluations["tex/b.png"].reason,
        CookInvalidationReason::SettingsChanged
    );
    assert_eq!(
        delta_plan.evaluations["audio/sfx.wav"].reason,
        CookInvalidationReason::CookerUpgraded
    );
    assert_eq!(
        delta_plan.evaluations["mat/a.mat"].reason,
        CookInvalidationReason::TransitiveDepChanged
    );
    assert_eq!(
        delta_plan.evaluations["mat/b.mat"].reason,
        CookInvalidationReason::TransitiveDepChanged
    );
    assert_eq!(
        delta_plan.evaluations["scenes/main.scene"].reason,
        CookInvalidationReason::TransitiveDepChanged
    );

    let only_tex_a_changed = index
        .evaluate_incremental_cook(&[
            CookAssetInput::from_source_bytes("tex/a.png", b"a2", b"bc7", 1, vec![]),
            tex_b,
            mat_a,
            mat_b,
            scene,
            sfx,
        ])
        .expect("partial dirty plan");

    let dirty_keys: Vec<&str> = only_tex_a_changed
        .steps
        .iter()
        .map(|s| s.asset_key.as_str())
        .collect();
    assert_eq!(
        dirty_keys,
        vec!["tex/a.png", "mat/a.mat", "scenes/main.scene"]
    );
    assert_eq!(
        only_tex_a_changed.cache_hits,
        vec!["audio/sfx.wav", "mat/b.mat", "tex/b.png"]
    );
}

#[test]
fn invalid_graphs_and_cycles_return_structured_errors_without_panic() {
    let index = AssetCookCacheIndex::new();

    assert!(matches!(
        index.evaluate_incremental_cook(&[CookAssetInput::from_source_bytes(
            "",
            b"x",
            b"y",
            1,
            vec![]
        )]),
        Err(AssetCookCacheError::EmptyAssetKey)
    ));

    assert!(matches!(
        index.evaluate_incremental_cook(&[
            CookAssetInput::from_source_bytes("dup", b"1", b"s", 1, vec![]),
            CookAssetInput::from_source_bytes("dup", b"2", b"s", 1, vec![]),
        ]),
        Err(AssetCookCacheError::DuplicateAssetKey { asset_key }) if asset_key == "dup"
    ));

    assert!(matches!(
        index.evaluate_incremental_cook(&[CookAssetInput::from_source_bytes(
            "a",
            b"1",
            b"s",
            1,
            vec!["missing".to_owned()]
        )]),
        Err(AssetCookCacheError::MissingDependency { asset_key, dependency })
            if asset_key == "a" && dependency == "missing"
    ));

    assert!(matches!(
        index.evaluate_incremental_cook(&[CookAssetInput::from_source_bytes(
            "self_ref",
            b"1",
            b"s",
            1,
            vec!["self_ref".to_owned()]
        )]),
        Err(AssetCookCacheError::DependencyCycle { cycle })
            if cycle == vec!["self_ref", "self_ref"]
    ));

    let root = CookAssetInput::from_source_bytes("root", b"r", b"s", 1, vec!["x".to_owned()]);
    let x = CookAssetInput::from_source_bytes("x", b"x", b"s", 1, vec!["y".to_owned()]);
    let y = CookAssetInput::from_source_bytes("y", b"y", b"s", 1, vec!["x".to_owned()]);
    let err = index
        .evaluate_incremental_cook(&[y, root, x])
        .expect_err("must reject 2-node cycle");
    assert!(matches!(
        err,
        AssetCookCacheError::DependencyCycle { cycle } if cycle == vec!["x", "y", "x"]
    ));
}

#[test]
fn gc_planning_and_execution_honor_generations_age_pins_and_protected_keys() {
    let mut index = AssetCookCacheIndex::new();
    let a_v1 = CookAssetInput::from_source_bytes("a.tex", b"a1", b"s", 1, vec![]);
    let a_v2 = CookAssetInput::from_source_bytes("a.tex", b"a2", b"s", 1, vec![]);
    let a_v3 = CookAssetInput::from_source_bytes("a.tex", b"a3", b"s", 1, vec![]);
    let orphan_young = CookAssetInput::from_source_bytes("young.tex", b"y", b"s", 1, vec![]);
    let orphan_protected = CookAssetInput::from_source_bytes("prot.tex", b"p", b"s", 1, vec![]);
    let orphan_old = CookAssetInput::from_source_bytes("old.tex", b"o", b"s", 1, vec![]);

    let e_a1 = CookCacheEntry::from_input(&a_v1, BTreeMap::new(), [1; 32], 100, 1, false);
    let e_a2 = CookCacheEntry::from_input(&a_v2, BTreeMap::new(), [2; 32], 100, 10, false);
    let e_a3 = CookCacheEntry::from_input(&a_v3, BTreeMap::new(), [3; 32], 100, 20, false);
    let e_young =
        CookCacheEntry::from_input(&orphan_young, BTreeMap::new(), [4; 32], 100, 22, false);
    let e_prot =
        CookCacheEntry::from_input(&orphan_protected, BTreeMap::new(), [5; 32], 100, 1, false);
    let e_old = CookCacheEntry::from_input(&orphan_old, BTreeMap::new(), [6; 32], 100, 2, false);

    let a3_key = e_a3.recipe_key;
    let a2_key = e_a2.recipe_key;
    let a1_key = e_a1.recipe_key;
    let old_key = e_old.recipe_key;

    for entry in [e_a1, e_a2, e_a3, e_young, e_prot, e_old] {
        index.record_cooked(entry).expect("record");
    }

    let active = BTreeMap::from([("a.tex".to_owned(), a3_key)]);
    let policy = CookGcPolicy::new(5, 2, Some(350)).with_protected_asset("prot.tex");
    let plan = index.plan_gc(&active, 25, &policy);

    assert_eq!(plan.protected_skipped_count, 2);
    assert_eq!(plan.total_bytes_before, 600);
    assert_eq!(plan.reclaimable_bytes, 300);
    assert_eq!(plan.total_bytes_after, 300);

    let evicted: BTreeMap<CookRecipeKey, CookGcCandidateReason> = plan
        .evict_entries
        .iter()
        .map(|c| (c.recipe_key, c.reason))
        .collect();
    assert_eq!(
        evicted.get(&old_key),
        Some(&CookGcCandidateReason::OrphanAsset)
    );
    assert_eq!(
        evicted.get(&a1_key),
        Some(&CookGcCandidateReason::SupersededRecipe)
    );
    assert_eq!(
        evicted.get(&a2_key),
        Some(&CookGcCandidateReason::OverBudgetLru)
    );

    let removed = index.apply_gc_plan(&plan);
    assert_eq!(removed, 3);
    assert_eq!(index.entry_count(), 3);
    assert!(index.latest_for_asset("a.tex").is_some());
}

#[test]
fn pie_participant_roundtrip_clears_staged_and_dirty_state_completely() {
    let mut index = AssetCookCacheIndex::new();
    index.set_logical_tick(42);
    let base = CookAssetInput::from_source_bytes("meshes/hero.glb", b"m1", b"s", 1, vec![]);
    let base_entry = CookCacheEntry::from_input(&base, BTreeMap::new(), [9; 32], 2048, 42, true);
    index.record_cooked(base_entry).expect("record base");

    let pre_pie_hash = PieParticipant::state_hash(&index);
    let pre_pie_json = index.to_json_canonical();
    index.capture_pie_snapshot();

    let pie_temp = CookAssetInput::from_source_bytes("meshes/pie_fx.glb", b"fx", b"s", 1, vec![]);
    let pie_entry = CookCacheEntry::from_input(&pie_temp, BTreeMap::new(), [7; 32], 512, 50, false);
    index.stage_cooked(pie_entry).expect("stage pie entry");
    let _ = index
        .plan_incremental_cook(&[
            CookAssetInput::from_source_bytes("meshes/hero.glb", b"m2", b"s", 1, vec![]),
            pie_temp,
        ])
        .expect("pie dirty plan");
    index.set_logical_tick(99);

    assert_eq!(index.staged_count(), 1);
    assert_eq!(index.dirty_count(), 2);
    assert_ne!(PieParticipant::state_hash(&index), pre_pie_hash);

    index.reset_pie_state();
    assert_eq!(index.entry_count(), 0);
    assert_eq!(index.staged_count(), 0);
    assert_eq!(index.dirty_count(), 0);
    assert_eq!(index.logical_tick(), 0);

    index.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&index), pre_pie_hash);
    assert_eq!(index.to_json_canonical(), pre_pie_json);
    assert_eq!(index.staged_count(), 0);
    assert_eq!(index.dirty_count(), 0);
    assert_eq!(index.entry_count(), 1);
    assert_eq!(index.logical_tick(), 42);
}

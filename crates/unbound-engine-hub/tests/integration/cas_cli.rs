use std::collections::BTreeMap;
use std::fs;

use unbound_engine_assets::{
    AssetKind, CasCookProfile, CasLookupOutcome, CookedPayloadHash, DepsMerkleRoot, LocalCasStore,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_CAS_CORRUPTED, EXIT_CAS_GC_FAILED, EXIT_RELOAD_PLAN_FAILED, HubError, run_hub_args,
};

use crate::TempDir;

#[test]
fn cas_inspect_and_verify_pass_on_clean_deduplicated_store_and_detect_tampering() {
    let temp = TempDir::new("cas_verify");
    let cas_dir = temp.path().join("cas");
    fs::create_dir_all(&cas_dir).expect("create cas dir");

    let store = LocalCasStore::new(&cas_dir);
    let profile = CasCookProfile::new("unbound.test.cooker", 1, "desktop-v2");
    let empty_settings = BTreeMap::new();

    let recipe_a = profile.build_recipe_hash(
        b"source-a",
        1,
        AssetKind::RonData,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );
    let recipe_b = profile.build_recipe_hash(
        b"source-b",
        1,
        AssetKind::RonData,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );
    let recipe_c = profile.build_recipe_hash(
        b"source-c",
        1,
        AssetKind::Binary,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );

    // Recipes A and B produce identical cooked bytes to verify content deduplication metrics.
    let shared_payload = b"canonical-cooked-payload-shared-bytes";
    let unique_payload = b"unique-cooked-binary-payload";
    let rec_a = store.put(recipe_a, shared_payload).expect("put a");
    let rec_b = store.put(recipe_b, shared_payload).expect("put b");
    let rec_c = store.put(recipe_c, unique_payload).expect("put c");
    assert_eq!(rec_a.cooked_hash, rec_b.cooked_hash);
    assert_ne!(rec_a.cooked_hash, rec_c.cooked_hash);

    let cas_dir_str = cas_dir.to_string_lossy().into_owned();

    let inspect_json_1 = run_hub_args(["cas", "inspect", cas_dir_str.as_str(), "--json"])
        .expect("cas inspect should succeed on clean store");
    let inspect_json_2 = run_hub_args(["cook-cache", "inspect", cas_dir_str.as_str(), "--json"])
        .expect("cook-cache alias should succeed");
    assert_eq!(
        inspect_json_1, inspect_json_2,
        "inspect JSON output must be byte-for-byte deterministic"
    );

    let parsed = ParsedJson::parse(&inspect_json_1).expect("valid inspect json");
    let obj = parsed.as_object().expect("root object");
    assert_eq!(obj["command"].as_str().ok(), Some("cas-inspect"));
    assert_eq!(obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(obj["clean"].as_bool().ok(), Some(true));
    assert_eq!(obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(obj["valid_recipes"].as_u64().ok(), Some(3));
    assert_eq!(obj["valid_blobs"].as_u64().ok(), Some(2));
    assert_eq!(obj["referenced_blobs"].as_u64().ok(), Some(2));
    assert_eq!(obj["orphan_blobs"].as_u64().ok(), Some(0));
    assert_eq!(obj["dedup_shared_recipes"].as_u64().ok(), Some(1));
    assert_eq!(
        obj["dedup_saved_bytes"].as_u64().ok(),
        Some(shared_payload.len() as u64)
    );

    let verify_json = run_hub_args(["cas", "verify", cas_dir_str.as_str(), "--json"])
        .expect("cas verify should succeed on clean store");
    let parsed_verify = ParsedJson::parse(&verify_json).expect("valid verify json");
    let verify_obj = parsed_verify.as_object().expect("verify root object");
    assert_eq!(verify_obj["command"].as_str().ok(), Some("cas-verify"));
    assert_eq!(verify_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(verify_obj["clean"].as_bool().ok(), Some(true));

    // Tamper with one blob payload byte to simulate silent disk bit-rot / tampering.
    let blob_path = store.blob_path(rec_c.cooked_hash);
    let mut tampered_bytes = fs::read(&blob_path).expect("read blob");
    tampered_bytes[0] ^= 0xff;
    fs::write(&blob_path, &tampered_bytes).expect("write tampered blob");

    let err = run_hub_args(["cas", "verify", cas_dir_str.as_str(), "--json"])
        .expect_err("cas verify must reject tampered blob");
    assert_eq!(err.exit_code(), EXIT_CAS_CORRUPTED);
    match err {
        HubError::CasCorrupted { report, .. } => {
            let parsed_err = ParsedJson::parse(&report).expect("parse corrupted verify json");
            let err_obj = parsed_err.as_object().expect("corrupted root object");
            assert_eq!(err_obj["status"].as_str().ok(), Some("corrupted"));
            assert_eq!(err_obj["clean"].as_bool().ok(), Some(false));
            assert_eq!(
                err_obj["exit_code"].as_u64().ok(),
                Some(u64::from(EXIT_CAS_CORRUPTED))
            );
            assert_eq!(err_obj["corrupted_blobs"].as_u64().ok(), Some(1));
            assert_eq!(err_obj["corrupted_recipes"].as_u64().ok(), Some(1));
            let entries = err_obj["corrupted_entries"]
                .as_array()
                .expect("corrupted_entries array");
            assert!(
                entries.len() >= 2,
                "expected both blob hash mismatch and recipe verification failure"
            );
        }
        other => panic!("expected HubError::CasCorrupted, got {other:?}"),
    }

    // Read-only inspect still succeeds with exit 0 and reports corrupted status.
    let corrupted_inspect = run_hub_args(["cas", "inspect", cas_dir_str.as_str(), "--json"])
        .expect("cas inspect reports corruption without failing by default");
    let parsed_ci = ParsedJson::parse(&corrupted_inspect).expect("parse corrupted inspect json");
    let ci_obj = parsed_ci.as_object().expect("corrupted inspect object");
    assert_eq!(ci_obj["status"].as_str().ok(), Some("corrupted"));
    assert_eq!(ci_obj["clean"].as_bool().ok(), Some(false));
}

#[test]
fn cas_gc_dry_run_matches_applied_reclamation_and_preserves_live_objects() {
    let temp = TempDir::new("cas_gc");
    let cas_dir = temp.path().join("cas");
    fs::create_dir_all(&cas_dir).expect("create cas dir");

    let store = LocalCasStore::new(&cas_dir);
    let profile = CasCookProfile::new("unbound.gc.cooker", 1, "desktop-v2");
    let empty_settings = BTreeMap::new();

    let live_recipe = profile.build_recipe_hash(
        b"live-asset-source",
        1,
        AssetKind::Prefab,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );
    let dead_recipe_1 = profile.build_recipe_hash(
        b"dead-asset-1",
        1,
        AssetKind::Scene,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );
    let dead_recipe_2 = profile.build_recipe_hash(
        b"dead-asset-2",
        1,
        AssetKind::Texture,
        &empty_settings,
        DepsMerkleRoot::empty(),
    );

    let live_payload = b"live-cooked-payload-must-survive";
    let dead_payload_1 = b"dead-cooked-payload-one";
    let dead_payload_2 = b"dead-cooked-payload-two-extra-bytes";

    let live_rec = store.put(live_recipe, live_payload).expect("put live");
    let _dead_rec_1 = store.put(dead_recipe_1, dead_payload_1).expect("put dead1");
    let _dead_rec_2 = store.put(dead_recipe_2, dead_payload_2).expect("put dead2");

    // Write a JSON roots file referencing only the live recipe; its blob must be kept transitively.
    let roots_file = temp.path().join("active-roots.json");
    fs::write(
        &roots_file,
        format!("{{\n  \"recipes\": [\"{}\"]\n}}\n", live_recipe.to_hex()),
    )
    .expect("write roots file");

    let cas_dir_str = cas_dir.to_string_lossy().into_owned();
    let roots_file_str = roots_file.to_string_lossy().into_owned();

    // 1. Dry-run preview must not delete anything.
    let dry_run_out = run_hub_args([
        "cas",
        "gc",
        cas_dir_str.as_str(),
        "--roots-file",
        roots_file_str.as_str(),
        "--dry-run",
        "--json",
    ])
    .expect("cas gc --dry-run should succeed");
    let dry_parsed = ParsedJson::parse(&dry_run_out).expect("parse dry-run json");
    let dry_obj = dry_parsed.as_object().expect("dry-run object");
    assert_eq!(dry_obj["command"].as_str().ok(), Some("cas-gc"));
    assert_eq!(dry_obj["dry_run"].as_bool().ok(), Some(true));
    assert_eq!(dry_obj["kept_recipes"].as_u64().ok(), Some(1));
    assert_eq!(dry_obj["kept_blobs"].as_u64().ok(), Some(1));
    assert_eq!(dry_obj["removed_recipes"].as_u64().ok(), Some(2));
    assert_eq!(dry_obj["removed_blobs"].as_u64().ok(), Some(2));
    let dry_freed_bytes = dry_obj["freed_bytes"].as_u64().expect("dry freed_bytes");
    assert!(dry_freed_bytes > 0);

    // Confirm nothing was deleted during dry-run.
    let before_verify = run_hub_args(["cas", "verify", cas_dir_str.as_str(), "--json"])
        .expect("verify before real gc");
    let before_obj = ParsedJson::parse(&before_verify)
        .expect("parse verify")
        .as_object()
        .expect("object")
        .clone();
    assert_eq!(before_obj["valid_recipes"].as_u64().ok(), Some(3));
    assert_eq!(before_obj["valid_blobs"].as_u64().ok(), Some(3));

    // 2. Real GC execution must match dry-run counts, reclaimable lists, and freed bytes.
    let real_out = run_hub_args([
        "cas",
        "gc",
        cas_dir_str.as_str(),
        "--roots-file",
        roots_file_str.as_str(),
        "--json",
    ])
    .expect("cas gc should succeed");
    let real_parsed = ParsedJson::parse(&real_out).expect("parse real gc json");
    let real_obj = real_parsed.as_object().expect("real gc object");
    assert_eq!(real_obj["dry_run"].as_bool().ok(), Some(false));
    assert_eq!(real_obj["kept_recipes"], dry_obj["kept_recipes"]);
    assert_eq!(real_obj["kept_blobs"], dry_obj["kept_blobs"]);
    assert_eq!(real_obj["removed_recipes"], dry_obj["removed_recipes"]);
    assert_eq!(real_obj["removed_blobs"], dry_obj["removed_blobs"]);
    assert_eq!(real_obj["freed_bytes"], dry_obj["freed_bytes"]);
    assert_eq!(
        real_obj["reclaimable_recipes"],
        dry_obj["reclaimable_recipes"]
    );
    assert_eq!(real_obj["reclaimable_blobs"], dry_obj["reclaimable_blobs"]);

    // 3. Post-GC verification passes and live object is intact.
    let after_verify = run_hub_args(["cas", "verify", cas_dir_str.as_str(), "--json"])
        .expect("verify after real gc");
    let after_obj = ParsedJson::parse(&after_verify)
        .expect("parse after verify")
        .as_object()
        .expect("object")
        .clone();
    assert_eq!(after_obj["clean"].as_bool().ok(), Some(true));
    assert_eq!(after_obj["valid_recipes"].as_u64().ok(), Some(1));
    assert_eq!(after_obj["valid_blobs"].as_u64().ok(), Some(1));

    match store.get(live_recipe).expect("get live recipe") {
        CasLookupOutcome::Hit { record, payload } => {
            assert_eq!(record.cooked_hash, live_rec.cooked_hash);
            assert_eq!(payload, live_payload);
        }
        other => panic!("expected live recipe hit after GC, got {other:?}"),
    }
    assert_eq!(
        store.get(dead_recipe_1).expect("get dead1"),
        CasLookupOutcome::Miss
    );
    assert_eq!(
        store
            .get_blob_verified(CookedPayloadHash::compute(dead_payload_1))
            .expect("get dead1 blob"),
        None
    );

    // 4. Invalid hex digest fails with EXIT_CAS_GC_FAILED.
    let bad_err = run_hub_args([
        "cas",
        "gc",
        cas_dir_str.as_str(),
        "--keep-recipe",
        "not-a-hex-digest",
        "--json",
    ])
    .expect_err("invalid recipe hex must fail");
    assert_eq!(bad_err.exit_code(), EXIT_CAS_GC_FAILED);
}

#[test]
fn cas_plan_reload_reports_shadowing_slang_partition_and_deterministic_impact_closure() {
    let temp = TempDir::new("cas_plan_reload");
    let base_dir = temp.path().join("base_mount");
    let mod_dir = temp.path().join("mod_mount");
    fs::create_dir_all(base_dir.join("config")).expect("mkdir base config");
    fs::create_dir_all(base_dir.join("textures")).expect("mkdir base textures");
    fs::create_dir_all(mod_dir.join("config")).expect("mkdir mod config");

    fs::write(base_dir.join("config/weapons.ron"), b"base-weapons").expect("write base weapons");
    fs::write(base_dir.join("textures/steel.png"), b"steel-v1").expect("write steel");
    fs::write(mod_dir.join("config/weapons.ron"), b"mod-weapons").expect("write mod weapons");

    let mount_base = format!("base@base={}", base_dir.display());
    let mount_mod = format!("mod:balance@mod={}", mod_dir.display());

    let run_a = run_hub_args([
        "cas",
        "plan-reload",
        "--mount",
        mount_base.as_str(),
        "--mount",
        mount_mod.as_str(),
        "--dep",
        "prefabs/weapon.prefab.ron=textures/steel.png",
        "--dep",
        "scenes/arena.scene.ron=prefabs/weapon.prefab.ron",
        "--change",
        "base@config/weapons.ron",
        "--change",
        "base@textures/steel.png",
        "--change",
        "base@shaders/pbr_main.slang",
        "--json",
    ])
    .expect("plan-reload run A should succeed");

    // Reverse change order to assert 100% deterministic JSON output.
    let run_b = run_hub_args([
        "cas",
        "plan-reload",
        "--mount",
        mount_mod.as_str(),
        "--mount",
        mount_base.as_str(),
        "--dep",
        "scenes/arena.scene.ron=prefabs/weapon.prefab.ron",
        "--dep",
        "prefabs/weapon.prefab.ron=textures/steel.png",
        "--change",
        "base@shaders/pbr_main.slang",
        "--change",
        "base@textures/steel.png",
        "--change",
        "base@config/weapons.ron",
        "--json",
    ])
    .expect("plan-reload run B should succeed");

    assert_eq!(
        run_a, run_b,
        "plan-reload JSON must be byte-for-byte deterministic regardless of input order"
    );

    let parsed = ParsedJson::parse(&run_a).expect("parse plan-reload json");
    let obj = parsed.as_object().expect("plan-reload root object");
    assert_eq!(obj["command"].as_str().ok(), Some("cas-plan-reload"));
    assert_eq!(obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(
        obj["planned_action"].as_str().ok(),
        Some("commit_at_safepoint")
    );
    assert_eq!(obj["replay_locked"].as_bool().ok(), Some(false));
    assert_eq!(obj["accepted_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["slang_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["shadowed_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["closure_size"].as_u64().ok(), Some(3));

    let slang_paths = obj["slang_paths"].as_array().expect("slang_paths");
    assert_eq!(slang_paths[0].as_str().ok(), Some("shaders/pbr_main.slang"));

    let shadowed = obj["shadowed"].as_array().expect("shadowed");
    let shadowed_0 = shadowed[0].as_object().expect("shadowed entry");
    assert_eq!(shadowed_0["path"].as_str().ok(), Some("config/weapons.ron"));
    assert_eq!(shadowed_0["source_mount_id"].as_str().ok(), Some("base"));
    assert_eq!(
        shadowed_0["winning_mount_id"].as_str().ok(),
        Some("mod:balance")
    );
    assert_eq!(shadowed_0["winning_priority"].as_i64().ok(), Some(100));

    let topo = obj["topological_order"]
        .as_array()
        .expect("topological_order");
    assert_eq!(topo.len(), 3);
    assert_eq!(
        topo[0].as_object().expect("n0")["path"].as_str().ok(),
        Some("textures/steel.png")
    );
    assert_eq!(
        topo[0].as_object().expect("n0")["depth"].as_u64().ok(),
        Some(0)
    );
    assert_eq!(
        topo[1].as_object().expect("n1")["path"].as_str().ok(),
        Some("prefabs/weapon.prefab.ron")
    );
    assert_eq!(
        topo[1].as_object().expect("n1")["depth"].as_u64().ok(),
        Some(1)
    );
    assert_eq!(
        topo[2].as_object().expect("n2")["path"].as_str().ok(),
        Some("scenes/arena.scene.ron")
    );
    assert_eq!(
        topo[2].as_object().expect("n2")["depth"].as_u64().ok(),
        Some(2)
    );

    // Replay-locked mode must defer commit and emit HotReloadDeferredDuringReplay diagnostic.
    let replay_out = run_hub_args([
        "cas",
        "plan-reload",
        "--mount",
        mount_base.as_str(),
        "--change",
        "base@textures/steel.png",
        "--replay-locked",
        "--json",
    ])
    .expect("plan-reload --replay-locked should succeed");
    let replay_parsed = ParsedJson::parse(&replay_out).expect("parse replay plan json");
    let replay_obj = replay_parsed.as_object().expect("replay object");
    assert_eq!(
        replay_obj["planned_action"].as_str().ok(),
        Some("deferred_during_replay")
    );
    assert_eq!(replay_obj["replay_locked"].as_bool().ok(), Some(true));

    // Dependency cycle must fail with EXIT_RELOAD_PLAN_FAILED.
    let cycle_err = run_hub_args([
        "cas",
        "plan-reload",
        "--dep",
        "a.ron=b.ron",
        "--dep",
        "b.ron=a.ron",
        "--change",
        "a.ron",
        "--json",
    ])
    .expect_err("dependency cycle must fail");
    assert_eq!(cycle_err.exit_code(), EXIT_RELOAD_PLAN_FAILED);
}

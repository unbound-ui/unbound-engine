use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    CONFIG_PATCH_SCHEMA_VERSION, ConfigPatchOp, ConfigPatchValue, MOD_MANIFEST_FILE_NAME,
    MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_MOD, ModCapability, ModConfigPatch, ModDependency,
    ModId, ModLoadOrder, ModManifest, ModSemVer, build_mod_integrity_manifest,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_AUDIT_CONFLICT, EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, EXIT_OK, HubError,
    load_mod_baseline_from_path, run_hub_args,
};

use crate::TempDir;

fn write_mod_fixture(
    dir: &Path,
    mod_id: &str,
    version: ModSemVer,
    deps: &[(&str, ModLoadOrder)],
    with_config_patch_cap: bool,
    files: &[(&str, &str)],
) {
    fs::create_dir_all(dir).expect("create mod dir");
    for (rel_path, content) in files {
        let full = dir.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dir");
        }
        fs::write(&full, content.as_bytes()).expect("write mod file");
    }

    let integrity = build_mod_integrity_manifest(dir).expect("build integrity");
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    if with_config_patch_cap {
        capabilities.insert(ModCapability::ConfigPatch);
    }

    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        dependencies.insert(
            ModId::parse(*dep_id).expect("valid dep id"),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(mod_id).expect("valid mod id"),
        name: format!("Mod {mod_id}"),
        version,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity,
    };
    let ron_text = manifest.to_ron_pretty().expect("serialize mod.ron");
    fs::write(dir.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
}

fn make_patch_ron(
    patch_id: &str,
    mod_id: &str,
    target_config: &str,
    extends: &[&str],
    ops: Vec<ConfigPatchOp>,
) -> String {
    let mut ext = BTreeSet::new();
    for parent in extends {
        ext.insert((*parent).to_owned());
    }
    let patch = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: patch_id.to_owned(),
        mod_id: ModId::parse(mod_id).expect("valid mod id"),
        priority: MOUNT_PRIORITY_MOD,
        target_config: target_config.to_owned(),
        extends: ext,
        ops,
    };
    patch.to_ron_pretty().expect("serialize patch ron")
}

fn normalize_root(text: &str, root: &Path) -> String {
    let raw_root = root.to_string_lossy();
    let posix_root = raw_root.replace('\\', "/");
    let json_escaped_root = raw_root.replace('\\', "\\\\").replace('"', "\\\"");
    let json_posix_root = posix_root.replace('"', "\\\"");
    text.replace(&json_escaped_root, "<ROOT>")
        .replace(&json_posix_root, "<ROOT>")
        .replace(raw_root.as_ref(), "<ROOT>")
        .replace(&posix_root, "<ROOT>")
        .replace("\\\\", "/")
        .replace('\\', "/")
}

#[test]
fn mod_audit_multi_mod_override_chain_and_arg_order_invariance() {
    let temp = TempDir::new("mod_audit_chain");
    let base_dir = temp.path().join("base");
    fs::create_dir_all(base_dir.join("config")).expect("create base config dir");
    fs::write(
        base_dir.join("config/gameplay.json"),
        "{\n  \"combat\": {\"damage\": 100, \"armor\": 20},\n  \"economy\": {\"gold_rate\": 1.0}\n}\n",
    )
    .expect("write base config");

    let mut loot_entries = BTreeMap::new();
    loot_entries.insert(String::from("alpha"), ConfigPatchValue::Uint(1));
    let alpha_patch = make_patch_ron(
        "alpha.init",
        "community.alpha",
        "config/gameplay.json",
        &[],
        vec![
            ConfigPatchOp::Set {
                path: String::from("combat.crit_chance"),
                value: ConfigPatchValue::from_f64(0.25).expect("f64"),
            },
            ConfigPatchOp::MergeMap {
                path: String::from("loot"),
                entries: loot_entries,
            },
        ],
    );
    let mod_a = temp.path().join("mod_alpha");
    write_mod_fixture(
        &mod_a,
        "community.alpha",
        ModSemVer::new(1, 0, 0),
        &[],
        true,
        &[("patches/alpha.ron", &alpha_patch)],
    );

    let beta_patch = make_patch_ron(
        "beta.extend",
        "community.beta",
        "config/gameplay.json",
        &["alpha.init"],
        vec![
            ConfigPatchOp::CopyFrom {
                path: String::from("combat.backup_armor"),
                source_path: String::from("combat.armor"),
            },
            ConfigPatchOp::Set {
                path: String::from("economy.tax"),
                value: ConfigPatchValue::Int(5),
            },
        ],
    );
    let mod_b = temp.path().join("mod_beta");
    write_mod_fixture(
        &mod_b,
        "community.beta",
        ModSemVer::new(1, 1, 0),
        &[("community.alpha", ModLoadOrder::LoadAfter)],
        true,
        &[("patches/beta.ron", &beta_patch)],
    );

    let base_str = base_dir.to_string_lossy().into_owned();
    let mod_a_str = mod_a.to_string_lossy().into_owned();
    let mod_b_str = mod_b.to_string_lossy().into_owned();

    let out_ab = run_hub_args([
        "mod-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        mod_a_str.as_str(),
        "--mod",
        mod_b_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("mod-audit A,B should pass");

    let out_ba = run_hub_args([
        "mod-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        mod_b_str.as_str(),
        "--mod",
        mod_a_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("mod-audit B,A should pass");

    let parsed_ab = ParsedJson::parse(&out_ab).expect("parse AB json");
    let parsed_ba = ParsedJson::parse(&out_ba).expect("parse BA json");
    let obj_ab = parsed_ab.as_object().expect("AB object");
    let obj_ba = parsed_ba.as_object().expect("BA object");

    assert_eq!(obj_ab["command"].as_str().ok(), Some("mod-audit"));
    assert_eq!(obj_ab["status"].as_str().ok(), Some("ok"));
    assert_eq!(obj_ab["exit_code"].as_u64().ok(), Some(u64::from(EXIT_OK)));
    assert_eq!(obj_ab["total_conflicts"].as_u64().ok(), Some(0));

    // Active mod stack order and digests must be invariant to CLI argument order.
    assert_eq!(obj_ab["active_mods"], obj_ba["active_mods"]);
    assert_eq!(obj_ab["fingerprint"], obj_ba["fingerprint"]);
    assert_eq!(obj_ab["config_targets"], obj_ba["config_targets"]);

    let active_mods = obj_ab["active_mods"].as_array().expect("active_mods array");
    assert_eq!(active_mods.len(), 2);
    assert_eq!(
        active_mods[0].as_object().expect("mod0")["mod_id"]
            .as_str()
            .ok(),
        Some("community.alpha")
    );
    assert_eq!(
        active_mods[1].as_object().expect("mod1")["mod_id"]
            .as_str()
            .ok(),
        Some("community.beta")
    );

    let targets = obj_ab["config_targets"]
        .as_array()
        .expect("config_targets array");
    assert_eq!(targets.len(), 1);
    let target0 = targets[0].as_object().expect("target0 object");
    assert_eq!(
        target0["target_config"].as_str().ok(),
        Some("config/gameplay.json")
    );
    let origins = target0["key_origins"].as_object().expect("key_origins");
    assert_eq!(
        origins["combat.damage"].as_object().expect("damage")["kind"]
            .as_str()
            .ok(),
        Some("base")
    );
    assert_eq!(
        origins["combat.crit_chance"].as_object().expect("crit")["mod_id"]
            .as_str()
            .ok(),
        Some("community.alpha")
    );
    assert_eq!(
        origins["combat.backup_armor"].as_object().expect("backup")["mod_id"]
            .as_str()
            .ok(),
        Some("community.beta")
    );
}

#[test]
fn mod_audit_conflict_warn_and_strict_modes() {
    let temp = TempDir::new("mod_audit_conflicts");
    let base_dir = temp.path().join("base");
    fs::create_dir_all(base_dir.join("config")).expect("create base config dir");
    fs::write(
        base_dir.join("config/gameplay.json"),
        "{\n  \"combat\": {\"damage\": 100, \"legacy_flag\": true}\n}\n",
    )
    .expect("write base config");

    let balance_patch = make_patch_ron(
        "balance.low",
        "community.balance",
        "config/gameplay.json",
        &[],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.damage"),
            value: ConfigPatchValue::Int(125),
        }],
    );
    let mod_balance = temp.path().join("mod_balance");
    write_mod_fixture(
        &mod_balance,
        "community.balance",
        ModSemVer::new(1, 0, 0),
        &[],
        true,
        &[("patches/balance.ron", &balance_patch)],
    );

    let overhaul_patch = make_patch_ron(
        "overhaul.mid",
        "community.overhaul",
        "config/gameplay.json",
        &[],
        vec![
            ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::String(String::from("scaling")),
            },
            ConfigPatchOp::Remove {
                path: String::from("combat.legacy_flag"),
            },
        ],
    );
    let mod_overhaul = temp.path().join("mod_overhaul");
    write_mod_fixture(
        &mod_overhaul,
        "community.overhaul",
        ModSemVer::new(1, 0, 0),
        &[("community.balance", ModLoadOrder::LoadAfter)],
        true,
        &[("patches/overhaul.ron", &overhaul_patch)],
    );

    let tweak_patch = make_patch_ron(
        "tweak.high",
        "community.tweak",
        "config/gameplay.json",
        &["overhaul.mid"],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.damage"),
            value: ConfigPatchValue::Int(180),
        }],
    );
    let mod_tweak = temp.path().join("mod_tweak");
    write_mod_fixture(
        &mod_tweak,
        "community.tweak",
        ModSemVer::new(1, 0, 0),
        &[("community.overhaul", ModLoadOrder::LoadAfter)],
        true,
        &[("patches/tweak.ron", &tweak_patch)],
    );

    let base_str = base_dir.to_string_lossy().into_owned();
    let b_str = mod_balance.to_string_lossy().into_owned();
    let o_str = mod_overhaul.to_string_lossy().into_owned();
    let t_str = mod_tweak.to_string_lossy().into_owned();

    // Warn mode (default) succeeds with status="warn" and full override chain.
    let warn_out = run_hub_args([
        "mod-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        b_str.as_str(),
        "--mod",
        o_str.as_str(),
        "--mod",
        t_str.as_str(),
        "--json",
    ])
    .expect("warn mode should return Ok");
    let warn_json = ParsedJson::parse(&warn_out).expect("parse warn json");
    let warn_obj = warn_json.as_object().expect("warn object");
    assert_eq!(warn_obj["status"].as_str().ok(), Some("warn"));
    assert_eq!(
        warn_obj["exit_code"].as_u64().ok(),
        Some(u64::from(EXIT_OK))
    );
    assert_eq!(warn_obj["strict"].as_bool().ok(), Some(false));
    let total_conflicts = warn_obj["total_conflicts"]
        .as_u64()
        .expect("total_conflicts");
    assert!(total_conflicts >= 3);

    let target0 = warn_obj["config_targets"].as_array().expect("targets")[0]
        .as_object()
        .expect("target0");
    let chains = target0["key_override_chains"]
        .as_object()
        .expect("key_override_chains");
    let damage_chain = chains["combat.damage"].as_array().expect("damage chain");
    assert_eq!(damage_chain.len(), 4);
    assert_eq!(
        damage_chain[0].as_object().expect("c0")["kind"]
            .as_str()
            .ok(),
        Some("base")
    );
    assert_eq!(
        damage_chain[1].as_object().expect("c1")["mod_id"]
            .as_str()
            .ok(),
        Some("community.balance")
    );
    assert_eq!(
        damage_chain[2].as_object().expect("c2")["mod_id"]
            .as_str()
            .ok(),
        Some("community.overhaul")
    );
    assert_eq!(
        damage_chain[3].as_object().expect("c3")["mod_id"]
            .as_str()
            .ok(),
        Some("community.tweak")
    );

    // Strict mode fails with EXIT_MOD_AUDIT_CONFLICT and structured JSON report.
    let strict_err = run_hub_args([
        "mod-audit",
        "--base",
        base_str.as_str(),
        "--mod",
        b_str.as_str(),
        "--mod",
        o_str.as_str(),
        "--mod",
        t_str.as_str(),
        "--strict",
        "--json",
    ])
    .expect_err("strict mode must fail on conflicts");
    assert_eq!(strict_err.exit_code(), EXIT_MOD_AUDIT_CONFLICT);
    match strict_err {
        HubError::ModAuditConflict { report, .. } => {
            let strict_json = ParsedJson::parse(&report).expect("parse strict json");
            let strict_obj = strict_json.as_object().expect("strict object");
            assert_eq!(strict_obj["status"].as_str().ok(), Some("failed"));
            assert_eq!(strict_obj["strict"].as_bool().ok(), Some(true));
            assert_eq!(
                strict_obj["exit_code"].as_u64().ok(),
                Some(u64::from(EXIT_MOD_AUDIT_CONFLICT))
            );
            assert_eq!(
                strict_obj["total_conflicts"].as_u64().ok(),
                Some(total_conflicts)
            );
        }
        other => panic!("expected HubError::ModAuditConflict, got {other:?}"),
    }
}

#[test]
fn mod_audit_fault_injection_malformed_illegal_and_tampered() {
    let temp = TempDir::new("mod_audit_faults");

    // 1. Broken RON syntax in patch file
    let broken_mod = temp.path().join("mod_broken_ron");
    write_mod_fixture(
        &broken_mod,
        "community.broken",
        ModSemVer::new(1, 0, 0),
        &[],
        true,
        &[("patches/broken.ron", "not valid ron (((")],
    );
    let broken_err = run_hub_args([
        "mod-audit",
        "--mod",
        broken_mod.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect_err("broken RON patch must fail");
    assert_eq!(broken_err.exit_code(), EXIT_MOD_INVALID);
    match broken_err {
        HubError::ModInvalid { report, .. } => {
            assert!(report.contains("CONFIG_PATCH_PARSE_ERROR"));
        }
        other => panic!("expected HubError::ModInvalid, got {other:?}"),
    }

    // 2. Missing ConfigPatch capability
    let valid_patch = make_patch_ron(
        "nocap.p1",
        "community.nocap",
        "config/gameplay.json",
        &[],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.damage"),
            value: ConfigPatchValue::Int(50),
        }],
    );
    let nocap_mod = temp.path().join("mod_nocap");
    write_mod_fixture(
        &nocap_mod,
        "community.nocap",
        ModSemVer::new(1, 0, 0),
        &[],
        false,
        &[("patches/illegal.ron", &valid_patch)],
    );
    let nocap_err = run_hub_args([
        "mod-audit",
        "--mod",
        nocap_mod.to_string_lossy().as_ref(),
        "--strict",
        "--json",
    ])
    .expect_err("missing ConfigPatch capability must fail");
    assert_eq!(nocap_err.exit_code(), EXIT_MOD_INVALID);
    match nocap_err {
        HubError::ModInvalid { report, .. } => {
            assert!(report.contains("CONFIG_PATCH_MISSING_CAPABILITY"));
        }
        other => panic!("expected HubError::ModInvalid, got {other:?}"),
    }

    // 3. Reserved config path violation
    let reserved_patch = make_patch_ron(
        "reserved.p1",
        "community.reserved",
        "config/gameplay.json",
        &[],
        vec![ConfigPatchOp::Set {
            path: String::from("engine.internal.seed"),
            value: ConfigPatchValue::Int(42),
        }],
    );
    let reserved_mod = temp.path().join("mod_reserved");
    write_mod_fixture(
        &reserved_mod,
        "community.reserved",
        ModSemVer::new(1, 0, 0),
        &[],
        true,
        &[("patches/reserved.ron", &reserved_patch)],
    );
    let reserved_err = run_hub_args([
        "mod-audit",
        "--mod",
        reserved_mod.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect_err("reserved config path must fail");
    assert_eq!(reserved_err.exit_code(), EXIT_MOD_INVALID);
    match reserved_err {
        HubError::ModInvalid { report, .. } => {
            assert!(report.contains("CONFIG_PATCH_RESERVED_PATH"));
        }
        other => panic!("expected HubError::ModInvalid, got {other:?}"),
    }

    // 4. Cyclic patch extends
    let cyc_a = make_patch_ron(
        "cyc.a",
        "community.cyclic",
        "config/gameplay.json",
        &["cyc.b"],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.a"),
            value: ConfigPatchValue::Int(1),
        }],
    );
    let cyc_b = make_patch_ron(
        "cyc.b",
        "community.cyclic",
        "config/gameplay.json",
        &["cyc.a"],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.b"),
            value: ConfigPatchValue::Int(2),
        }],
    );
    let cyclic_mod = temp.path().join("mod_cyclic");
    write_mod_fixture(
        &cyclic_mod,
        "community.cyclic",
        ModSemVer::new(1, 0, 0),
        &[],
        true,
        &[("patches/a.ron", &cyc_a), ("patches/b.ron", &cyc_b)],
    );
    let cyclic_err = run_hub_args([
        "mod-audit",
        "--mod",
        cyclic_mod.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect_err("cyclic patch extends must fail");
    assert_eq!(cyclic_err.exit_code(), EXIT_MOD_INVALID);
    match cyclic_err {
        HubError::ModInvalid { report, .. } => {
            assert!(report.contains("CONFIG_PATCH_CYCLIC"));
        }
        other => panic!("expected HubError::ModInvalid, got {other:?}"),
    }

    // 5. Tampered mod file
    fs::write(cyclic_mod.join("patches/a.ron"), b"tampered").expect("tamper file");
    let tamper_err = run_hub_args([
        "mod-audit",
        "--mod",
        cyclic_mod.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect_err("tampered mod must fail");
    assert_eq!(tamper_err.exit_code(), EXIT_MOD_TAMPERED);
}

#[test]
fn mod_audit_export_fingerprint_determinism_and_replay_baseline_compat() {
    let temp = TempDir::new("mod_audit_export");
    let base_dir = temp.path().join("base");
    fs::create_dir_all(base_dir.join("config")).expect("create base dir");
    fs::write(
        base_dir.join("config/gameplay.json"),
        "{\"combat\": {\"damage\": 100}}\n",
    )
    .expect("write base");

    let patch_ron = make_patch_ron(
        "p1",
        "community.export_sample",
        "config/gameplay.json",
        &[],
        vec![ConfigPatchOp::Set {
            path: String::from("combat.crit"),
            value: ConfigPatchValue::Int(15),
        }],
    );
    let mod_dir = temp.path().join("mod_sample");
    write_mod_fixture(
        &mod_dir,
        "community.export_sample",
        ModSemVer::new(1, 2, 3),
        &[],
        true,
        &[("patches/p1.ron", &patch_ron)],
    );

    let fp_a = temp.path().join("exports/run_a/fingerprint.json");
    let fp_b = temp.path().join("exports/run_b/fingerprint.json");

    let out_a = run_hub_args([
        "mod-audit",
        "--base",
        base_dir.to_string_lossy().as_ref(),
        "--mod",
        mod_dir.to_string_lossy().as_ref(),
        "--export-fingerprint",
        fp_a.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("first export run");
    let out_a_repeat = run_hub_args([
        "mod-audit",
        "--base",
        base_dir.to_string_lossy().as_ref(),
        "--mod",
        mod_dir.to_string_lossy().as_ref(),
        "--export-fingerprint",
        fp_a.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("second identical run");
    assert_eq!(out_a, out_a_repeat);

    let _out_b = run_hub_args([
        "mod-audit",
        "--base",
        base_dir.to_string_lossy().as_ref(),
        "--mod",
        mod_dir.to_string_lossy().as_ref(),
        "--export-fingerprint",
        fp_b.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("second export path run");

    let bytes_a = fs::read(&fp_a).expect("read fp_a");
    let bytes_b = fs::read(&fp_b).expect("read fp_b");
    assert_eq!(
        bytes_a, bytes_b,
        "exported fingerprint must be bit-identical"
    );
    assert!(
        !bytes_a.contains(&b'\r'),
        "exported fingerprint must use LF only"
    );
    assert!(
        bytes_a.ends_with(b"\n"),
        "exported fingerprint must end with LF"
    );

    // Verify exported fingerprint is directly consumable by hub replay baseline loader.
    let loaded = load_mod_baseline_from_path(&fp_a)
        .expect("load exported fingerprint as replay baseline")
        .expect("non-null replay fingerprint");
    let parsed_report = ParsedJson::parse(&out_a).expect("parse report");
    let fp_obj = parsed_report.as_object().expect("report obj")["fingerprint"]
        .as_object()
        .expect("fingerprint obj");
    assert_eq!(
        loaded.vfs_snapshot_blake3_hex(),
        fp_obj["vfs_snapshot_blake3"].as_str().expect("vfs hex")
    );
    assert_eq!(
        loaded.compute_stack_digest_hex().expect("replay digest"),
        fp_obj["replay_stack_digest"].as_str().expect("replay hex")
    );
    assert_eq!(loaded.active_mod_count(), 1);
    assert_eq!(loaded.active_mods[0].mod_id, "community.export_sample");
    assert_eq!(loaded.active_mods[0].version, "1.2.3");
}

#[test]
fn mod_audit_cross_platform_path_determinism() {
    let temp_a = TempDir::new("mod_audit_xplat_a");
    let temp_b = TempDir::new("mod_audit_xplat_b");

    let setup_tree = |root: &Path| {
        let base_dir = root.join("base");
        fs::create_dir_all(base_dir.join("config")).expect("create base");
        fs::write(
            base_dir.join("config/gameplay.json"),
            "{\"combat\": {\"damage\": 100}}\n",
        )
        .expect("write base");

        let patch_ron = make_patch_ron(
            "xplat.p1",
            "community.xplat",
            "config/gameplay.json",
            &[],
            vec![ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::Int(110),
            }],
        );
        let mod_dir = root.join("mods/xplat_mod");
        write_mod_fixture(
            &mod_dir,
            "community.xplat",
            ModSemVer::new(1, 0, 0),
            &[],
            true,
            &[("patches/xplat.ron", &patch_ron)],
        );
        let export_path = root.join("out/fp.json");
        (base_dir, mod_dir, export_path)
    };

    let (base_a, mod_a, exp_a) = setup_tree(temp_a.path());
    let (base_b, mod_b, exp_b) = setup_tree(temp_b.path());

    let out_a = run_hub_args([
        "mod-audit",
        "--base",
        base_a.to_string_lossy().as_ref(),
        "--mod",
        mod_a.to_string_lossy().as_ref(),
        "--export-fingerprint",
        exp_a.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("run A");
    let out_b = run_hub_args([
        "mod-audit",
        "--base",
        base_b.to_string_lossy().as_ref(),
        "--mod",
        mod_b.to_string_lossy().as_ref(),
        "--export-fingerprint",
        exp_b.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("run B");

    // All path fields in JSON must use normalized '/' separators with no raw backslashes.
    assert!(
        !out_a.contains("\\\\"),
        "JSON must not contain Windows backslashes:\n{out_a}"
    );
    assert!(
        !out_b.contains("\\\\"),
        "JSON must not contain Windows backslashes:\n{out_b}"
    );

    assert_eq!(
        normalize_root(&out_a, temp_a.path()),
        normalize_root(&out_b, temp_b.path()),
        "normalized JSON outputs must match across different root paths"
    );

    assert_eq!(
        fs::read(&exp_a).expect("read exp_a"),
        fs::read(&exp_b).expect("read exp_b"),
        "exported fingerprint files must be byte-identical across roots"
    );
}

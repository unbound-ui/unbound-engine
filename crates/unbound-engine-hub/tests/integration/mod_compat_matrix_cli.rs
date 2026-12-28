use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, ModCapability, ModDependency, ModGameCompat, ModId,
    ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest, ModSemVer,
};
use unbound_engine_core::PieParticipant;
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_COMPAT_CONFLICT, EXIT_MOD_COMPAT_IO_ERROR, EXIT_MOD_COMPAT_MALFORMED,
    MAX_MOD_COMPAT_NESTING_DEPTH, ModCompatIssueKind, ModCompatMatrixOptions,
    ModCompatMatrixRunner, ModCompatOutputFormat, ModPairCompatStatus,
    analyze_mod_compat_matrix_path, run_hub_args,
};

use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("unbound_hub_{prefix}_{pid}_{seq}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn make_manifest(
    id: &str,
    version: &str,
    deps: Vec<(&str, &str)>,
    conflicts: Vec<&str>,
    caps: Vec<ModCapability>,
    game_id: Option<&str>,
) -> ModManifest {
    let mut dependencies = BTreeMap::new();
    for (dep_id, req) in deps {
        dependencies.insert(
            ModId::parse(dep_id).expect("valid dep id"),
            ModDependency {
                version_req: req.to_owned(),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );
    }
    let conflict_set: BTreeSet<ModId> = conflicts
        .into_iter()
        .map(|cid| ModId::parse(cid).expect("valid conflict id"))
        .collect();
    let cap_set: BTreeSet<ModCapability> = caps.into_iter().collect();

    ModManifest {
        schema_version: 1,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Mod {id}"),
        version: ModSemVer::parse(version).expect("valid semver"),
        engine_compat: String::from(">=0.1.0"),
        game_compat: game_id.map(|gid| ModGameCompat {
            game_id: gid.to_owned(),
            version_req: String::from(">=0.1.0"),
        }),
        dependencies,
        conflicts: conflict_set,
        capabilities: cap_set,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn write_ron_mod(root: &Path, folder: &str, manifest: &ModManifest, vfs_files: &[(&str, &str)]) {
    let mod_dir = root.join(folder);
    fs::create_dir_all(&mod_dir).expect("create mod dir");
    let ron_text = manifest.to_ron_pretty().expect("serialize mod manifest");
    fs::write(mod_dir.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
    for (rel_path, content) in vfs_files {
        let full = mod_dir.join(rel_path);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create vfs parent");
        }
        fs::write(full, content).expect("write vfs file");
    }
}

fn snapshot_dir_entries(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut children: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        children.sort();
        for path in children {
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip_prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    out
}

#[test]
fn clean_mods_double_run_byte_identical_across_all_formats_and_read_only() {
    let mods_dir = unique_temp_dir("mod_compat_clean");

    let mod_a = make_manifest(
        "alpha_core",
        "1.2.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        Some("survivor"),
    );
    let mod_b = make_manifest(
        "beta_expansion",
        "1.0.0",
        vec![("alpha_core", ">=1.0.0")],
        vec![],
        vec![ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
        Some("survivor"),
    );
    write_ron_mod(
        &mods_dir,
        "alpha",
        &mod_a,
        &[("textures/alpha.png", "alpha-bytes")],
    );
    write_ron_mod(
        &mods_dir,
        "beta",
        &mod_b,
        &[("textures/beta.png", "beta-bytes")],
    );

    // Also include a valid JSON manifest mod.
    let gamma_dir = mods_dir.join("gamma");
    fs::create_dir_all(&gamma_dir).expect("create gamma dir");
    fs::write(
        gamma_dir.join("mod.json"),
        r#"{
  "schema_version": 1,
  "id": "gamma_ui",
  "name": "Gamma UI",
  "version": "2.1.0",
  "engine_compat": ">=0.1.0",
  "game_compat": { "game_id": "survivor", "version_req": ">=0.1.0" },
  "dependencies": {
    "alpha_core": { "version_req": "^1.0.0", "optional": false, "order": "LoadAfter" }
  },
  "conflicts": [],
  "capabilities": ["AssetsOverlay"]
}"#,
    )
    .expect("write mod.json");
    fs::create_dir_all(gamma_dir.join("ui")).expect("create ui dir");
    fs::write(gamma_dir.join("ui/hud.ron"), "(hud: true)").expect("write hud.ron");

    let before_snapshot = snapshot_dir_entries(&mods_dir);
    let dir_str = mods_dir.to_string_lossy().into_owned();

    for fmt in ["text", "markdown", "json"] {
        let run1 = run_hub_args(["mod-compat-matrix", &dir_str, "--format", fmt])
            .expect("clean mods must pass");
        let run2 = run_hub_args(["mod-compat-matrix", &dir_str, "--format", fmt])
            .expect("second run must pass");
        assert_eq!(
            run1, run2,
            "consecutive runs in `{fmt}` format must be byte-for-byte identical"
        );
    }

    let json_out = run_hub_args(["mod-compat-matrix", &dir_str, "--json"]).expect("json ok");
    let parsed = ParsedJson::parse(&json_out).expect("valid json");
    let obj = parsed.as_object().expect("json object");
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(obj.get("mod_count").and_then(|v| v.as_u64().ok()), Some(3));
    assert_eq!(obj.get("pair_count").and_then(|v| v.as_u64().ok()), Some(3));
    assert_eq!(
        obj.get("compatible_pair_count")
            .and_then(|v| v.as_u64().ok()),
        Some(3)
    );
    assert_eq!(
        obj.get("hard_conflict_pair_count")
            .and_then(|v| v.as_u64().ok()),
        Some(0)
    );
    let inv_digest = obj
        .get("inventory_digest_blake3")
        .and_then(|v| v.as_str().ok())
        .expect("inventory digest");
    let rep_digest = obj
        .get("report_digest_blake3")
        .and_then(|v| v.as_str().ok())
        .expect("report digest");
    assert_eq!(inv_digest.len(), 64);
    assert_eq!(rep_digest.len(), 64);
    assert_ne!(inv_digest, rep_digest);

    // Strictly read-only: directory contents must be untouched.
    let after_snapshot = snapshot_dir_entries(&mods_dir);
    assert_eq!(before_snapshot, after_snapshot);

    let _ = fs::remove_dir_all(&mods_dir);
}

#[test]
fn detects_all_four_issue_kinds_and_computes_deterministic_disable_set() {
    let mods_dir = unique_temp_dir("mod_compat_all_four");

    // core_lib v1.0.0
    let core_lib = make_manifest(
        "core_lib",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    // old_addon requires core_lib >=2.0.0 -> VersionRangeIncompatible
    // also explicitly conflicts with rival_pack -> ExplicitConflictDeclared
    // also shares textures/shared.png with core_lib -> VfsPathOverlapConflict
    let old_addon = make_manifest(
        "old_addon",
        "0.9.0",
        vec![("core_lib", ">=2.0.0")],
        vec!["rival_pack"],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    // rival_pack declares NativePlugin and is depended on by script_bridge (or co-resident with native_two)
    let rival_pack = make_manifest(
        "rival_pack",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::NativePlugin],
        None,
    );
    // native_two also declares NativePlugin -> CapabilityEscalationRisk with rival_pack
    let native_two = make_manifest(
        "native_two",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::NativePlugin],
        None,
    );

    write_ron_mod(
        &mods_dir,
        "01_core",
        &core_lib,
        &[("textures/shared.png", "core-tex")],
    );
    write_ron_mod(
        &mods_dir,
        "02_old",
        &old_addon,
        &[("textures/shared.png", "old-tex")],
    );
    write_ron_mod(&mods_dir, "03_rival", &rival_pack, &[]);
    write_ron_mod(&mods_dir, "04_native_two", &native_two, &[]);

    let report = analyze_mod_compat_matrix_path(
        &mods_dir,
        ModCompatMatrixOptions {
            fail_on_overlap: false,
            format: ModCompatOutputFormat::Json,
        },
    )
    .expect("analysis report");

    assert!(!report.passed);
    assert_eq!(report.exit_code, EXIT_MOD_COMPAT_CONFLICT);
    assert_eq!(report.mod_count, 4);
    assert_eq!(report.pair_count, 6);

    let kinds: BTreeSet<ModCompatIssueKind> = report.findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&ModCompatIssueKind::VersionRangeIncompatible));
    assert!(kinds.contains(&ModCompatIssueKind::ExplicitConflictDeclared));
    assert!(kinds.contains(&ModCompatIssueKind::VfsPathOverlapConflict));
    assert!(kinds.contains(&ModCompatIssueKind::CapabilityEscalationRisk));

    assert_eq!(report.vfs_overlap_hotspots.len(), 1);
    assert_eq!(
        report.vfs_overlap_hotspots[0].vfs_path,
        "textures/shared.png"
    );
    assert_eq!(
        report.vfs_overlap_hotspots[0].mod_ids,
        vec!["core_lib", "old_addon"]
    );

    // Hard conflict edges:
    // (core_lib, old_addon) [VersionRangeIncompatible]
    // (old_addon, rival_pack) [ExplicitConflictDeclared]
    // (native_two, rival_pack) [CapabilityEscalationRisk]
    // Degrees: old_addon=2, rival_pack=2, core_lib=1, native_two=1.
    // Tie between old_addon and rival_pack -> lexicographically "old_addon" is picked first!
    // Remaining edge: (native_two, rival_pack), both degree 1 -> "native_two" wins lexicographically!
    assert_eq!(
        report.recommended_disable_set,
        vec!["old_addon", "native_two"]
    );

    // Verify every HardConflict pair is eliminated by disabling recommended_disable_set.
    let disabled: BTreeSet<&str> = report
        .recommended_disable_set
        .iter()
        .map(String::as_str)
        .collect();
    for entry in &report.matrix {
        if entry.status == ModPairCompatStatus::HardConflict {
            assert!(
                disabled.contains(entry.mod_a.as_str()) || disabled.contains(entry.mod_b.as_str()),
                "hard conflict ({}, {}) must be covered",
                entry.mod_a,
                entry.mod_b
            );
        }
    }

    // Verify CLI returns EXIT_MOD_COMPAT_CONFLICT with valid JSON report.
    let dir_str = mods_dir.to_string_lossy().into_owned();
    let err = run_hub_args(["mod-compat-matrix", &dir_str, "--json"])
        .expect_err("hard conflicts must fail CLI");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_CONFLICT);
    let err_json = ParsedJson::parse(&err.to_string()).expect("error report must be valid json");
    assert_eq!(
        err_json
            .as_object()
            .ok()
            .and_then(|o| o.get("exit_code"))
            .and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_MOD_COMPAT_CONFLICT))
    );

    let _ = fs::remove_dir_all(&mods_dir);
}

#[test]
fn fail_on_overlap_flag_controls_overlap_warning_gate() {
    let mods_dir = unique_temp_dir("mod_compat_overlap_gate");
    let mod_a = make_manifest(
        "pack_a",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    let mod_b = make_manifest(
        "pack_b",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    write_ron_mod(&mods_dir, "a", &mod_a, &[("data/loot.ron", "(gold: 10)")]);
    write_ron_mod(&mods_dir, "b", &mod_b, &[("data/loot.ron", "(gold: 20)")]);

    let dir_str = mods_dir.to_string_lossy().into_owned();
    let ok_out = run_hub_args(["mod-compat-matrix", &dir_str, "--json"])
        .expect("overlap warning passes by default");
    let ok_json = ParsedJson::parse(&ok_out).expect("valid json");
    let ok_obj = ok_json.as_object().expect("obj");
    assert_eq!(
        ok_obj
            .get("overlap_warning_pair_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        ok_obj
            .get("hard_conflict_pair_count")
            .and_then(|v| v.as_u64().ok()),
        Some(0)
    );

    let fail_err = run_hub_args(["mod-compat-matrix", &dir_str, "--fail-on-overlap", "--json"])
        .expect_err("--fail-on-overlap must block on overlap warnings");
    assert_eq!(fail_err.exit_code(), EXIT_MOD_COMPAT_CONFLICT);

    let _ = fs::remove_dir_all(&mods_dir);
}

#[test]
fn defensive_errors_for_missing_dir_malformed_ron_json_invalid_utf8_deep_nesting_and_duplicate_id()
{
    let base = unique_temp_dir("mod_compat_defensive");

    // 1. Missing directory -> EXIT_MOD_COMPAT_IO_ERROR (181)
    let missing = base.join("does_not_exist");
    let err = run_hub_args([
        "mod-compat-matrix",
        &missing.to_string_lossy(),
        "--format",
        "json",
    ])
    .expect_err("missing dir must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_IO_ERROR);
    assert!(ParsedJson::parse(&err.to_string()).is_ok());

    // 2. Malformed RON -> EXIT_MOD_COMPAT_MALFORMED (182)
    let bad_ron_dir = base.join("bad_ron");
    fs::create_dir_all(bad_ron_dir.join("m1")).expect("mkdir");
    fs::write(bad_ron_dir.join("m1/mod.ron"), "(((not valid ron").expect("write");
    let err = run_hub_args([
        "mod-compat-matrix",
        &bad_ron_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("malformed ron must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_MALFORMED);

    // 3. Malformed JSON -> EXIT_MOD_COMPAT_MALFORMED (182)
    let bad_json_dir = base.join("bad_json");
    fs::create_dir_all(bad_json_dir.join("m1")).expect("mkdir");
    fs::write(bad_json_dir.join("m1/mod.json"), "{ invalid json").expect("write");
    let err = run_hub_args([
        "mod-compat-matrix",
        &bad_json_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("malformed json must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_MALFORMED);

    // 4. Invalid UTF-8 -> EXIT_MOD_COMPAT_MALFORMED (182)
    let bad_utf8_dir = base.join("bad_utf8");
    fs::create_dir_all(bad_utf8_dir.join("m1")).expect("mkdir");
    fs::write(bad_utf8_dir.join("m1/mod.ron"), [0xff_u8, 0xfe, 0x80, 0x81]).expect("write");
    let err = run_hub_args([
        "mod-compat-matrix",
        &bad_utf8_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("invalid utf-8 must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_MALFORMED);

    // 5. Excessively deep nesting -> EXIT_MOD_COMPAT_MALFORMED (182), zero panic
    let deep_dir = base.join("deep_nested");
    fs::create_dir_all(deep_dir.join("m1")).expect("mkdir");
    let deep_payload = format!(
        "{}{}",
        "(".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 16),
        ")".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 16)
    );
    fs::write(deep_dir.join("m1/mod.ron"), deep_payload).expect("write");
    let err = run_hub_args(["mod-compat-matrix", &deep_dir.to_string_lossy(), "--json"])
        .expect_err("deep nesting must fail cleanly");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_MALFORMED);

    // 6. Duplicate ModId -> EXIT_MOD_COMPAT_MALFORMED (182)
    let dup_dir = base.join("dup_id");
    let m = make_manifest(
        "same_mod",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    write_ron_mod(&dup_dir, "copy_1", &m, &[]);
    write_ron_mod(&dup_dir, "copy_2", &m, &[]);
    let err = run_hub_args(["mod-compat-matrix", &dup_dir.to_string_lossy(), "--json"])
        .expect_err("duplicate mod id must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_COMPAT_MALFORMED);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn binary_subprocess_exit_codes_and_stateless_runner_isolation() {
    let base = unique_temp_dir("mod_compat_bin");
    let clean_dir = base.join("clean");
    let conflict_dir = base.join("conflict");

    let m_ok = make_manifest(
        "solo_mod",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    write_ron_mod(&clean_dir, "solo", &m_ok, &[]);

    let m1 = make_manifest(
        "mod_one",
        "1.0.0",
        vec![],
        vec!["mod_two"],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    let m2 = make_manifest(
        "mod_two",
        "1.0.0",
        vec![],
        vec![],
        vec![ModCapability::AssetsOverlay],
        None,
    );
    write_ron_mod(&conflict_dir, "one", &m1, &[]);
    write_ron_mod(&conflict_dir, "two", &m2, &[]);

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    let ok_proc = Command::new(bin)
        .args(["mod-compat-matrix", &clean_dir.to_string_lossy(), "--json"])
        .output()
        .expect("spawn clean");
    assert_eq!(ok_proc.status.code(), Some(0));

    let conflict_proc = Command::new(bin)
        .args([
            "mod-compat-matrix",
            &conflict_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn conflict");
    assert_eq!(
        conflict_proc.status.code(),
        Some(i32::from(EXIT_MOD_COMPAT_CONFLICT))
    );
    let conflict_stdout = String::from_utf8(conflict_proc.stdout).expect("utf8 stdout");
    assert!(ParsedJson::parse(conflict_stdout.trim()).is_ok());

    let missing_proc = Command::new(bin)
        .args([
            "mod-compat-matrix",
            &base.join("missing").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn missing");
    assert_eq!(
        missing_proc.status.code(),
        Some(i32::from(EXIT_MOD_COMPAT_IO_ERROR))
    );

    // Repeated calls via ModCompatMatrixRunner with PieParticipant isolation.
    let mut runner = ModCompatMatrixRunner::new();
    let baseline_hash = runner.state_hash();
    runner.capture_pie_snapshot();

    let r1 = runner
        .run(&clean_dir, ModCompatMatrixOptions::default())
        .expect("run 1");
    let r2 = runner
        .run(&conflict_dir, ModCompatMatrixOptions::default())
        .expect("run 2");
    let r3 = runner
        .run(&clean_dir, ModCompatMatrixOptions::default())
        .expect("run 3");
    assert_eq!(r1, r3, "repeated calls must have zero cross-contamination");
    assert_ne!(r1.report_digest_blake3, r2.report_digest_blake3);
    assert_eq!(runner.run_count(), 3);

    runner.restore_pie_snapshot();
    assert_eq!(runner.state_hash(), baseline_hash);
    assert_eq!(runner.run_count(), 0);
    assert_eq!(runner.last_report_digest(), None);

    let _ = fs::remove_dir_all(&base);
}

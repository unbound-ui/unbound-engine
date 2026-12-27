use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModDependency, ModId,
    ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest, ModSemVer,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_RESOLVE_ERROR, EXIT_MOD_RESOLVE_WARNING, EXIT_OK, HubError, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_mod_dir(
    root: &Path,
    dir_name: &str,
    id: &str,
    version: (u32, u32, u32),
    engine_compat: &str,
    deps: &[(&str, &str, bool, ModLoadOrder)],
    conflicts: &[&str],
) -> PathBuf {
    let mut dependencies = BTreeMap::new();
    for &(dep_id, req, optional, order) in deps {
        dependencies.insert(
            ModId::parse(dep_id).expect("valid dep id"),
            ModDependency {
                version_req: req.to_owned(),
                optional,
                order,
            },
        );
    }
    let conflict_set: BTreeSet<ModId> = conflicts
        .iter()
        .map(|c| ModId::parse(*c).expect("valid conflict id"))
        .collect();
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Mod {id}"),
        version: ModSemVer::new(version.0, version.1, version.2),
        engine_compat: engine_compat.to_owned(),
        game_compat: None,
        dependencies,
        conflicts: conflict_set,
        capabilities: BTreeSet::new(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    };
    let mod_dir = root.join(dir_name);
    fs::create_dir_all(&mod_dir).expect("create mod dir");
    let ron = manifest.to_ron_pretty().expect("serialize mod manifest");
    fs::write(mod_dir.join(MOD_MANIFEST_FILE_NAME), ron).expect("write mod.ron");
    mod_dir
}

#[test]
fn healthy_dependency_topology_passes_all_gates_and_exports_lf() {
    let temp = TempDir::new("mod_resolve_healthy");
    let core_dir = write_mod_dir(
        temp.path(),
        "core",
        "core.base",
        (1, 0, 0),
        "^0.1.0",
        &[],
        &[],
    );
    let content_dir = write_mod_dir(
        temp.path(),
        "content",
        "game.content",
        (1, 3, 0),
        "^0.1.0",
        &[("core.base", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let ui_dir = write_mod_dir(
        temp.path(),
        "ui",
        "ui.hud",
        (2, 0, 0),
        "^0.1.0",
        &[
            ("core.base", ">=1.0.0", false, ModLoadOrder::LoadAfter),
            ("game.content", "^1.2.0", false, ModLoadOrder::LoadAfter),
        ],
        &[],
    );
    let ui_manifest = ui_dir.join(MOD_MANIFEST_FILE_NAME);
    let out_json = temp.path().join("out/plan.json");

    let core_s = core_dir.to_string_lossy().into_owned();
    let content_s = content_dir.to_string_lossy().into_owned();
    let ui_manifest_s = ui_manifest.to_string_lossy().into_owned();
    let out_s = out_json.to_string_lossy().into_owned();

    let rendered = run_hub_args([
        "mod-resolve",
        "--mod",
        core_s.as_str(),
        "--mod",
        content_s.as_str(),
        "--manifest",
        ui_manifest_s.as_str(),
        "--engine-version",
        "0.1.0",
        "--format",
        "json",
        "--out",
        out_s.as_str(),
        "--fail-on-error",
        "--fail-on-warning",
    ])
    .expect("healthy dependency graph should pass all gates");

    let parsed = parse_json(&rendered);
    let obj = parsed.as_object().expect("JSON root object");
    assert_eq!(obj["command"].as_str().unwrap(), "mod-resolve");
    assert_eq!(obj["status"].as_str().unwrap(), "ok");
    assert!(obj["resolvable"].as_bool().unwrap());
    assert_eq!(obj["exit_code"].as_u64().unwrap(), u64::from(EXIT_OK));
    assert_eq!(obj["input_count"].as_u64().unwrap(), 3);
    assert_eq!(obj["error_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["warning_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["cycle_count"].as_u64().unwrap(), 0);
    let order: Vec<&str> = obj["load_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(order, vec!["core.base", "game.content", "ui.hud"]);
    assert_eq!(obj["plan_digest_blake3"].as_str().unwrap().len(), 64);

    let exported = fs::read(&out_json).expect("read exported JSON plan");
    assert!(exported.ends_with(b"\n"));
    assert!(!exported.contains(&b'\r'));
    let exported_str = String::from_utf8(exported).expect("UTF-8 exported file");
    assert_eq!(exported_str.trim_end_matches('\n'), rendered);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-resolve",
            "--mod",
            core_s.as_str(),
            "--mod",
            content_s.as_str(),
            "--mod",
            ui_manifest_s.as_str(),
            "--format=text",
            "--fail-on-error",
            "--fail-on-warning",
        ])
        .output()
        .expect("run unbound-engine-hub binary");
    assert_eq!(bin_out.status.code(), Some(i32::from(EXIT_OK)));
    let stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    assert!(stdout.contains("mod-resolve: status=ok resolvable=true exit_code=0"));
    assert!(stdout.contains("load_order: core.base -> game.content -> ui.hud"));
}

#[test]
fn dependency_cycle_triggers_nonzero_exit_and_writes_out_file() {
    let temp = TempDir::new("mod_resolve_cycle");
    let a_dir = write_mod_dir(
        temp.path(),
        "a",
        "mod.alpha",
        (1, 0, 0),
        "^0.1.0",
        &[("mod.beta", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let b_dir = write_mod_dir(
        temp.path(),
        "b",
        "mod.beta",
        (1, 0, 0),
        "^0.1.0",
        &[("mod.alpha", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let out_file = temp.path().join("cycle_report.json");

    let a_s = a_dir.to_string_lossy().into_owned();
    let b_s = b_dir.to_string_lossy().into_owned();
    let out_s = out_file.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-resolve",
        "--mod",
        a_s.as_str(),
        "--mod",
        b_s.as_str(),
        "--format=json",
        "--out",
        out_s.as_str(),
        "--fail-on-error",
    ])
    .expect_err("dependency cycle must be intercepted with --fail-on-error");

    assert_eq!(err.exit_code(), EXIT_MOD_RESOLVE_ERROR);
    let report_json = match err {
        HubError::ModResolveError { report, .. } => report,
        other => panic!("expected ModResolveError, got {other:?}"),
    };
    let parsed = parse_json(&report_json);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["status"].as_str().unwrap(), "failed");
    assert!(!obj["resolvable"].as_bool().unwrap());
    assert_eq!(
        obj["exit_code"].as_u64().unwrap(),
        u64::from(EXIT_MOD_RESOLVE_ERROR)
    );
    assert_eq!(obj["cycle_count"].as_u64().unwrap(), 1);
    assert!(matches!(obj["plan"], ParsedJson::Null));

    let codes: Vec<&str> = obj["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_object().unwrap()["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"MOD_RESOLVE_DEPENDENCY_CYCLE"));

    let exported = fs::read_to_string(&out_file).expect("read exported failure report");
    assert!(!exported.contains('\r'));
    assert_eq!(exported.trim_end_matches('\n'), report_json);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-resolve",
            "--mod",
            a_s.as_str(),
            "--mod",
            b_s.as_str(),
            "--json",
            "--fail-on-error",
        ])
        .output()
        .expect("run binary on cycle");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_MOD_RESOLVE_ERROR))
    );
    let bin_stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    let _ = parse_json(&bin_stdout);

    // Without --fail-on-error, command exits Ok while reporting resolvable=false.
    let ok_out = run_hub_args([
        "mod-resolve",
        "--mod",
        a_s.as_str(),
        "--mod",
        b_s.as_str(),
        "--json",
    ])
    .expect("without gate flag, report returns Ok");
    let ok_obj = parse_json(&ok_out).as_object().unwrap().clone();
    assert_eq!(ok_obj["status"].as_str().unwrap(), "ok");
    assert!(!ok_obj["resolvable"].as_bool().unwrap());
    assert_eq!(ok_obj["exit_code"].as_u64().unwrap(), u64::from(EXIT_OK));
}

#[test]
fn missing_dependency_version_mismatch_and_conflict_intercepted() {
    let temp = TempDir::new("mod_resolve_errors");
    let lib_dir = write_mod_dir(
        temp.path(),
        "lib",
        "core.lib",
        (1, 0, 0),
        "^0.1.0",
        &[],
        &[],
    );
    let app_dir = write_mod_dir(
        temp.path(),
        "app",
        "game.app",
        (1, 0, 0),
        "^0.1.0",
        &[
            ("core.lib", "^2.0.0", false, ModLoadOrder::LoadAfter),
            ("missing.dep", "^1.0.0", false, ModLoadOrder::LoadAfter),
        ],
        &["rival.mod"],
    );
    let rival_dir = write_mod_dir(
        temp.path(),
        "rival",
        "rival.mod",
        (1, 0, 0),
        "^0.1.0",
        &[],
        &[],
    );

    let lib_s = lib_dir.to_string_lossy().into_owned();
    let app_s = app_dir.to_string_lossy().into_owned();
    let rival_s = rival_dir.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-resolve",
        "--mod",
        lib_s.as_str(),
        "--mod",
        app_s.as_str(),
        "--mod",
        rival_s.as_str(),
        "--engine-version=0.2.0",
        "--json",
        "--fail-on-error",
    ])
    .expect_err("missing dep, version mismatch, and conflict must fail");

    assert_eq!(err.exit_code(), EXIT_MOD_RESOLVE_ERROR);
    let report = match err {
        HubError::ModResolveError { report, .. } => report,
        other => panic!("expected ModResolveError, got {other:?}"),
    };
    let parsed = parse_json(&report);
    let obj = parsed.as_object().expect("JSON root");
    let codes: Vec<&str> = obj["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_object().unwrap()["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"MOD_RESOLVE_MISSING_DEPENDENCY"));
    assert!(codes.contains(&"MOD_RESOLVE_DEPENDENCY_VERSION_MISMATCH"));
    assert!(codes.contains(&"MOD_RESOLVE_MUTUAL_CONFLICT"));
    assert!(codes.contains(&"MOD_RESOLVE_ENGINE_VERSION_INCOMPATIBLE"));
}

#[test]
fn soft_order_warning_intercepted_only_when_fail_on_warning_enabled() {
    let temp = TempDir::new("mod_resolve_warning");
    let a_dir = write_mod_dir(temp.path(), "a", "mod.a", (1, 0, 0), "^0.1.0", &[], &[]);
    let b_dir = write_mod_dir(
        temp.path(),
        "b",
        "mod.b",
        (1, 0, 0),
        "^0.1.0",
        &[("mod.a", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );

    let a_s = a_dir.to_string_lossy().into_owned();
    let b_s = b_dir.to_string_lossy().into_owned();

    let ok_out = run_hub_args([
        "mod-resolve",
        "--mod",
        a_s.as_str(),
        "--mod",
        b_s.as_str(),
        "--soft-before",
        "mod.b:mod.a",
        "--json",
        "--fail-on-error",
    ])
    .expect("warning alone should pass when only --fail-on-error is set");
    let ok_parsed = parse_json(&ok_out);
    let ok_obj = ok_parsed.as_object().expect("JSON root");
    assert!(ok_obj["resolvable"].as_bool().unwrap());
    assert_eq!(ok_obj["warning_count"].as_u64().unwrap(), 1);
    assert_eq!(ok_obj["error_count"].as_u64().unwrap(), 0);

    let warn_err = run_hub_args([
        "mod-resolve",
        "--mod",
        a_s.as_str(),
        "--mod",
        b_s.as_str(),
        "--soft-before=mod.b:mod.a",
        "--json",
        "--fail-on-error",
        "--fail-on-warning",
    ])
    .expect_err("soft constraint warning must fail with --fail-on-warning");
    assert_eq!(warn_err.exit_code(), EXIT_MOD_RESOLVE_WARNING);
    assert!(matches!(warn_err, HubError::ModResolveWarning { .. }));

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-resolve",
            "--mod",
            a_s.as_str(),
            "--mod",
            b_s.as_str(),
            "--soft-before=mod.b:mod.a",
            "--json",
            "--fail-on-warning",
        ])
        .output()
        .expect("run binary on warning gate");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_MOD_RESOLVE_WARNING))
    );
}

#[test]
fn byte_identical_stdout_and_exported_files_across_mod_arg_permutations() {
    let temp = TempDir::new("mod_resolve_determinism");
    let d1 = write_mod_dir(
        temp.path(),
        "m1",
        "core.math",
        (1, 0, 0),
        "^0.1.0",
        &[],
        &[],
    );
    let d2 = write_mod_dir(
        temp.path(),
        "m2",
        "core.ai",
        (1, 0, 0),
        "^0.1.0",
        &[("core.math", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let d3 = write_mod_dir(
        temp.path(),
        "m3",
        "core.audio",
        (1, 0, 0),
        "^0.1.0",
        &[("core.math", "^1.0.0", false, ModLoadOrder::LoadAfter)],
        &[],
    );
    let d4 = write_mod_dir(
        temp.path(),
        "m4",
        "pack.campaign",
        (2, 1, 0),
        "^0.1.0",
        &[
            ("core.ai", "^1.0.0", false, ModLoadOrder::LoadAfter),
            ("core.audio", "^1.0.0", false, ModLoadOrder::LoadAfter),
        ],
        &[],
    );

    let s1 = d1.to_string_lossy().into_owned();
    let s2 = d2.to_string_lossy().into_owned();
    let s3 = d3.to_string_lossy().into_owned();
    let s4 = d4.to_string_lossy().into_owned();

    let out_json_a = temp.path().join("out_a.json");
    let out_json_b = temp.path().join("out_b.json");
    let out_text_a = temp.path().join("out_a.txt");
    let out_text_b = temp.path().join("out_b.txt");

    let json_a = run_hub_args([
        "mod-resolve",
        "--mod",
        s1.as_str(),
        "--mod",
        s2.as_str(),
        "--mod",
        s3.as_str(),
        "--mod",
        s4.as_str(),
        "--format=json",
        "--out",
        out_json_a.to_string_lossy().as_ref(),
        "--fail-on-error",
    ])
    .expect("json order A");
    let json_b = run_hub_args([
        "mod-resolve",
        "--mod",
        s4.as_str(),
        "--mod",
        s3.as_str(),
        "--mod",
        s1.as_str(),
        "--mod",
        s2.as_str(),
        "--format=json",
        "--out",
        out_json_b.to_string_lossy().as_ref(),
        "--fail-on-error",
    ])
    .expect("json order B");

    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    let file_json_a = fs::read(&out_json_a).expect("read out_a.json");
    let file_json_b = fs::read(&out_json_b).expect("read out_b.json");
    assert_eq!(file_json_a, file_json_b);
    assert!(!file_json_a.contains(&b'\r'));

    let text_a = run_hub_args([
        "mod-resolve",
        "--mod",
        s1.as_str(),
        "--mod",
        s2.as_str(),
        "--mod",
        s3.as_str(),
        "--mod",
        s4.as_str(),
        "--format=text",
        "--out",
        out_text_a.to_string_lossy().as_ref(),
        "--fail-on-error",
    ])
    .expect("text order A");
    let text_b = run_hub_args([
        "mod-resolve",
        "--mod",
        s3.as_str(),
        "--mod",
        s4.as_str(),
        "--mod",
        s2.as_str(),
        "--mod",
        s1.as_str(),
        "--format=text",
        "--out",
        out_text_b.to_string_lossy().as_ref(),
        "--fail-on-error",
    ])
    .expect("text order B");

    assert_eq!(text_a.as_bytes(), text_b.as_bytes());
    let file_text_a = fs::read(&out_text_a).expect("read out_a.txt");
    let file_text_b = fs::read(&out_text_b).expect("read out_b.txt");
    assert_eq!(file_text_a, file_text_b);
    assert!(!file_text_a.contains(&b'\r'));
}

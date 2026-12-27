use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModId,
    ModIntegrityAlgorithm, ModIntegrityManifest, ModManifest, ModSemVer,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_I18N_CONFLICT, EXIT_MOD_I18N_MISSING, EXIT_MOD_I18N_PLACEHOLDER_MISMATCH, EXIT_OK,
    HubError, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn write_mod_dir_with_csv(
    root: &Path,
    dir_name: &str,
    mod_id: &str,
    locale: &str,
    csv_body: &str,
) -> PathBuf {
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(mod_id).expect("valid mod id"),
        name: format!("Mod {mod_id}"),
        version: ModSemVer::new(1, 0, 0),
        engine_compat: String::from("^0.1.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    };
    let mod_dir = root.join(dir_name);
    fs::create_dir_all(mod_dir.join("i18n")).expect("create mod i18n dir");
    let ron = manifest.to_ron_pretty().expect("serialize mod manifest");
    fs::write(mod_dir.join(MOD_MANIFEST_FILE_NAME), ron).expect("write mod.ron");
    fs::write(mod_dir.join("i18n").join(format!("{locale}.csv")), csv_body)
        .expect("write locale csv");
    mod_dir
}

#[test]
fn zero_conflict_merge_passes_all_gates_and_exports_lf() {
    let temp = TempDir::new("mod_i18n_clean");
    let base_path = temp.path().join("base.json");
    let mod_json_path = temp.path().join("mod_alpha.json");
    let out_json = temp.path().join("out/snapshot.json");

    write_file(
        &base_path,
        r#"{
  "default_locale": "en",
  "required_keys": ["ui.play", "ui.greet"],
  "locales": {
    "en": {
      "ui.play": "Play",
      "ui.greet": "Hello {player}"
    }
  }
}"#,
    );
    write_file(
        &mod_json_path,
        r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.greet": "Welcome, {player}!"
    }
  }
}"#,
    );
    let mod_csv_dir = write_mod_dir_with_csv(
        temp.path(),
        "mod_beta",
        "mod.beta",
        "zh-CN",
        "key,text\nui.play,开始游戏\nui.greet,欢迎，{player}！\n",
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let alpha_s = mod_json_path.to_string_lossy().into_owned();
    let beta_s = mod_csv_dir.to_string_lossy().into_owned();
    let out_s = out_json.to_string_lossy().into_owned();

    let rendered = run_hub_args([
        "mod-i18n-audit",
        "--base",
        base_s.as_str(),
        "--mod",
        alpha_s.as_str(),
        "--mod",
        beta_s.as_str(),
        "--priority",
        "mod.beta=20",
        "--format",
        "json",
        "--out",
        out_s.as_str(),
        "--fail-on-conflict",
        "--fail-on-placeholder-mismatch",
        "--fail-on-missing",
        "--fail-on-error",
    ])
    .expect("zero-conflict merge should pass all gates");

    let parsed = parse_json(&rendered);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["command"].as_str().unwrap(), "mod-i18n-audit");
    assert_eq!(obj["status"].as_str().unwrap(), "ok");
    assert_eq!(obj["exit_code"].as_u64().unwrap(), u64::from(EXIT_OK));
    assert_eq!(obj["mod_count"].as_u64().unwrap(), 2);
    assert_eq!(obj["locale_count"].as_u64().unwrap(), 2);
    assert_eq!(obj["conflict_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["error_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["warning_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["snapshot_digest_blake3"].as_str().unwrap().len(), 64);

    let exported = fs::read(&out_json).expect("read exported JSON");
    assert!(exported.ends_with(b"\n"));
    assert!(!exported.contains(&b'\r'));
    let exported_str = String::from_utf8(exported).expect("UTF-8 exported JSON");
    assert_eq!(exported_str.trim_end_matches('\n'), rendered);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-i18n-audit",
            "--base",
            base_s.as_str(),
            "--mod",
            alpha_s.as_str(),
            "--mod",
            beta_s.as_str(),
            "--priority=mod.beta=20",
            "--format=text",
            "--fail-on-conflict",
            "--fail-on-placeholder-mismatch",
            "--fail-on-missing",
        ])
        .output()
        .expect("run unbound-engine-hub binary");
    assert_eq!(bin_out.status.code(), Some(i32::from(EXIT_OK)));
    let stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    assert!(stdout.contains("mod-i18n-audit: status=ok exit_code=0"));
    assert!(stdout.contains("layers: base, mod:mod.alpha(10), mod:mod.beta(20)"));
}

#[test]
fn placeholder_mismatch_intercepted_with_nonzero_exit_and_writes_out_file() {
    let temp = TempDir::new("mod_i18n_placeholder");
    let base_path = temp.path().join("base.json");
    let mod_bad = temp.path().join("mod_bad.json");
    let out_file = temp.path().join("mismatch_report.json");

    write_file(
        &base_path,
        r#"{
  "default_locale": "en",
  "locales": {
    "en": {
      "ui.damage": "{attacker} dealt {amount} damage"
    }
  }
}"#,
    );
    write_file(
        &mod_bad,
        r#"{
  "mod_id": "mod.bad_placeholders",
  "priority": 15,
  "locales": {
    "en": {
      "ui.damage": "{attacker} hit for {dmg}"
    }
  }
}"#,
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let bad_s = mod_bad.to_string_lossy().into_owned();
    let out_s = out_file.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-i18n-audit",
        "--base",
        base_s.as_str(),
        "--mod",
        bad_s.as_str(),
        "--format=json",
        "--out",
        out_s.as_str(),
        "--fail-on-placeholder-mismatch",
    ])
    .expect_err("placeholder mismatch must fail gate");

    assert_eq!(err.exit_code(), EXIT_MOD_I18N_PLACEHOLDER_MISMATCH);
    let report_json = match err {
        HubError::ModI18nPlaceholderMismatch { report, .. } => report,
        other => panic!("expected ModI18nPlaceholderMismatch, got {other:?}"),
    };

    let parsed = parse_json(&report_json);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["status"].as_str().unwrap(), "failed");
    assert_eq!(
        obj["exit_code"].as_u64().unwrap(),
        u64::from(EXIT_MOD_I18N_PLACEHOLDER_MISMATCH)
    );
    assert_eq!(obj["placeholder_mismatch_count"].as_u64().unwrap(), 1);
    assert_eq!(obj["blocked_override_count"].as_u64().unwrap(), 1);

    let exported = fs::read_to_string(&out_file).expect("read exported mismatch report");
    assert!(!exported.contains('\r'));
    assert_eq!(exported.trim_end_matches('\n'), report_json);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-i18n-audit",
            "--base",
            base_s.as_str(),
            "--mod",
            bad_s.as_str(),
            "--json",
            "--fail-on-placeholder-mismatch",
        ])
        .output()
        .expect("run unbound-engine-hub binary");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_MOD_I18N_PLACEHOLDER_MISMATCH))
    );
    let stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    assert_eq!(stdout.trim_end_matches('\n'), report_json);
}

#[test]
fn override_conflict_and_missing_keys_return_expected_exit_codes() {
    let temp = TempDir::new("mod_i18n_conflict_missing");
    let base_path = temp.path().join("base.json");
    let mod_a = temp.path().join("mod_a.json");
    let mod_b = temp.path().join("mod_b.json");

    write_file(
        &base_path,
        r#"{
  "default_locale": "en",
  "locales": {
    "en": {
      "ui.title": "Base Title",
      "ui.subtitle": "Base Subtitle"
    }
  }
}"#,
    );
    write_file(
        &mod_a,
        r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.title": "Alpha Title"
    }
  }
}"#,
    );
    write_file(
        &mod_b,
        r#"{
  "mod_id": "mod.beta",
  "priority": 10,
  "locales": {
    "en": {
      "ui.title": "Beta Title",
      "ui.subtitle": "   "
    }
  }
}"#,
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let a_s = mod_a.to_string_lossy().into_owned();
    let b_s = mod_b.to_string_lossy().into_owned();

    let conflict_err = run_hub_args([
        "mod-i18n-audit",
        "--base",
        base_s.as_str(),
        "--mod",
        a_s.as_str(),
        "--mod",
        b_s.as_str(),
        "--format=json",
        "--fail-on-conflict",
    ])
    .expect_err("override conflict must fail gate");
    assert_eq!(conflict_err.exit_code(), EXIT_MOD_I18N_CONFLICT);
    let conflict_report = match conflict_err {
        HubError::ModI18nConflict { report, .. } => report,
        other => panic!("expected ModI18nConflict, got {other:?}"),
    };
    let parsed_conflict = parse_json(&conflict_report);
    let conflict_obj = parsed_conflict.as_object().expect("JSON root");
    assert_eq!(conflict_obj["conflict_count"].as_u64().unwrap(), 1);
    assert_eq!(
        conflict_obj["same_priority_conflict_count"]
            .as_u64()
            .unwrap(),
        1
    );

    let missing_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-i18n-audit",
            "--base",
            base_s.as_str(),
            "--mod",
            a_s.as_str(),
            "--mod",
            b_s.as_str(),
            "--require-key",
            "ui.required_absent",
            "--json",
            "--fail-on-missing",
        ])
        .output()
        .expect("run unbound-engine-hub binary");
    assert_eq!(
        missing_bin.status.code(),
        Some(i32::from(EXIT_MOD_I18N_MISSING))
    );
    let missing_stdout = String::from_utf8(missing_bin.stdout).expect("UTF-8 stdout");
    let parsed_missing = parse_json(missing_stdout.trim_end_matches('\n'));
    let missing_obj = parsed_missing.as_object().expect("JSON root");
    assert_eq!(
        missing_obj["missing_required_key_count"].as_u64().unwrap(),
        1
    );
    assert_eq!(missing_obj["empty_translation_count"].as_u64().unwrap(), 1);
}

#[test]
fn mod_argument_order_invariance_matches_byte_for_byte_across_stdout_and_out_files() {
    let temp = TempDir::new("mod_i18n_order_invariance");
    let base_path = temp.path().join("base.json");
    let mod_a = temp.path().join("mod_a.json");
    let mod_b = temp.path().join("mod_b.json");
    let mod_c = temp.path().join("mod_c.json");

    write_file(
        &base_path,
        r#"{
  "default_locale": "en",
  "required_keys": ["ui.play", "ui.greet"],
  "locales": {
    "en": {
      "ui.play": "Play",
      "ui.greet": "Hello {name}"
    },
    "zh-CN": {
      "ui.play": "开始"
    }
  }
}"#,
    );
    write_file(
        &mod_a,
        r#"{
  "mod_id": "mod.alpha",
  "priority": 10,
  "locales": {
    "en": {
      "ui.play": "Play Alpha",
      "ui.greet": "Hi {name}"
    }
  }
}"#,
    );
    write_file(
        &mod_b,
        r#"{
  "mod_id": "mod.beta",
  "priority": 20,
  "locales": {
    "en": {
      "ui.play": "Play Beta"
    },
    "zh-CN": {
      "ui.greet": "你好 {name}"
    }
  }
}"#,
    );
    write_file(
        &mod_c,
        r#"{
  "mod_id": "mod.gamma",
  "priority": 20,
  "locales": {
    "en": {
      "ui.play": "Play Gamma"
    }
  }
}"#,
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let a_s = mod_a.to_string_lossy().into_owned();
    let b_s = mod_b.to_string_lossy().into_owned();
    let c_s = mod_c.to_string_lossy().into_owned();

    let permutations = [
        ("abc", [a_s.as_str(), b_s.as_str(), c_s.as_str()]),
        ("cab", [c_s.as_str(), a_s.as_str(), b_s.as_str()]),
        ("bca", [b_s.as_str(), c_s.as_str(), a_s.as_str()]),
    ];

    for fmt in ["json", "text"] {
        let mut baseline_stdout: Option<Vec<u8>> = None;
        let mut baseline_file: Option<Vec<u8>> = None;

        for (tag, [m1, m2, m3]) in permutations {
            let out_path = temp.path().join(format!("out_{fmt}_{tag}.txt"));
            let out_s = out_path.to_string_lossy().into_owned();

            let output = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
                .args([
                    "mod-i18n-audit",
                    "--base",
                    base_s.as_str(),
                    "--mod",
                    m1,
                    "--mod",
                    m2,
                    "--mod",
                    m3,
                    "--format",
                    fmt,
                    "--out",
                    out_s.as_str(),
                ])
                .output()
                .expect("run unbound-engine-hub binary");

            assert_eq!(output.status.code(), Some(i32::from(EXIT_OK)));
            let exported = fs::read(&out_path).expect("read exported out file");
            assert!(exported.ends_with(b"\n"));
            assert!(!exported.contains(&b'\r'));

            if let Some(expected_stdout) = &baseline_stdout {
                assert_eq!(
                    &output.stdout, expected_stdout,
                    "stdout diverged for format={fmt} permutation={tag}"
                );
            } else {
                baseline_stdout = Some(output.stdout.clone());
            }

            if let Some(expected_file) = &baseline_file {
                assert_eq!(
                    &exported, expected_file,
                    "exported file diverged for format={fmt} permutation={tag}"
                );
            } else {
                baseline_file = Some(exported);
            }
        }
    }
}

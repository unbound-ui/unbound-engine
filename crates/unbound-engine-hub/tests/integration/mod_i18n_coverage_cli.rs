use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_I18N_GATE_INVALID_INPUT, EXIT_MOD_I18N_GATE_PASSED, EXIT_MOD_I18N_GATE_VIOLATION,
    HubError, MOD_I18N_GATE_REPORT_HASH_DOMAIN, MOD_I18N_GATE_SCHEMA_VERSION, ModI18nGateExitCode,
    ModI18nGateOutputFormat, ModI18nGateViolationKind, evaluate_mod_i18n_gate,
    parse_mod_i18n_gate_input_json, parse_mod_i18n_gate_input_ron, run_hub_args,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("unbound_mod_i18n_gate_{prefix}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    dir
}

fn hub_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_unbound-engine-hub"))
}

fn clean_manifest_json() -> String {
    format!(
        r#"{{
  "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}",
  "base_locale": "en-US",
  "min_coverage_permille": 1000,
  "reserved_key_prefixes": ["engine.", "sys."],
  "baseline_locales": {{
    "en-US": {{
      "ui.play": "Play Game",
      "ui.welcome": "Welcome, {{player}}! Score: {{score}}",
      "engine.boot": "Booting Engine"
    }},
    "zh-CN": {{
      "ui.play": "开始游戏",
      "engine.boot": "正在启动引擎"
    }}
  }},
  "mod_packs": [
    {{
      "mod_id": "mod.zh_fix",
      "locales": {{
        "zh-CN": {{
          "ui.welcome": "欢迎，{{player}}！得分：{{score}}"
        }}
      }}
    }}
  ]
}}"#
    )
}

fn clean_manifest_ron() -> String {
    format!(
        r#"ModI18nGateInput(
  schema_version: "{MOD_I18N_GATE_SCHEMA_VERSION}",
  base_locale: "en-US",
  min_coverage_permille: 1000,
  reserved_key_prefixes: ["engine.", "sys."],
  baseline_locales: {{
    "en-US": {{
      "ui.play": "Play Game",
      "ui.welcome": "Welcome, {{player}}! Score: {{score}}",
      "engine.boot": "Booting Engine",
    }},
    "zh-CN": {{
      "ui.play": "开始游戏",
      "engine.boot": "正在启动引擎",
    }},
  }},
  mod_packs: [
    (
      mod_id: "mod.zh_fix",
      locales: {{
        "zh-CN": {{
          "ui.welcome": "欢迎，{{player}}！得分：{{score}}",
        }},
      }},
    ),
  ],
)"#
    )
}

#[test]
fn exit_code_and_schema_constants_match_contract() {
    assert_eq!(
        MOD_I18N_GATE_SCHEMA_VERSION,
        "unbound.hub.mod_i18n_coverage_cli.v1"
    );
    assert_eq!(
        MOD_I18N_GATE_REPORT_HASH_DOMAIN,
        "unbound.hub.mod_i18n_coverage_cli.v1"
    );
    assert_eq!(EXIT_MOD_I18N_GATE_PASSED, 189);
    assert_eq!(EXIT_MOD_I18N_GATE_VIOLATION, 190);
    assert_eq!(EXIT_MOD_I18N_GATE_INVALID_INPUT, 191);
    assert_eq!(ModI18nGateExitCode::Passed.code(), 189);
    assert_eq!(ModI18nGateExitCode::Violation.code(), 190);
    assert_eq!(ModI18nGateExitCode::InvalidInput.code(), 191);
}

#[test]
fn clean_json_and_ron_manifests_pass_with_exit_code_189_and_identical_hash() {
    let dir = temp_dir("pass");
    let json_path = dir.join("clean.json");
    let ron_path = dir.join("clean.ron");
    assert!(fs::write(&json_path, clean_manifest_json()).is_ok());
    assert!(fs::write(&ron_path, clean_manifest_ron()).is_ok());

    let json_path_str = json_path.to_string_lossy().into_owned();
    let ron_path_str = ron_path.to_string_lossy().into_owned();

    let first = Command::new(hub_bin())
        .args(["mod-i18n-gate", &json_path_str, "--json"])
        .output();
    assert!(first.is_ok());
    let Ok(first) = first else {
        return;
    };
    assert_eq!(first.status.code(), Some(189));
    assert!(first.stderr.is_empty());

    let second = Command::new(hub_bin())
        .args(["mod-i18n-gate", &json_path_str, "--json"])
        .output();
    assert!(second.is_ok());
    let Ok(second) = second else {
        return;
    };
    assert_eq!(second.status.code(), Some(189));
    assert_eq!(first.stdout, second.stdout);

    let ron_out = Command::new(hub_bin())
        .args(["mod-i18n-gate", &ron_path_str, "--json"])
        .output();
    assert!(ron_out.is_ok());
    let Ok(ron_out) = ron_out else {
        return;
    };
    assert_eq!(ron_out.status.code(), Some(189));
    assert_eq!(first.stdout, ron_out.stdout);

    let stdout_str = String::from_utf8_lossy(&first.stdout);
    assert!(!stdout_str.contains(&dir.to_string_lossy().into_owned()));

    let parsed = ParsedJson::parse(&stdout_str);
    assert!(parsed.is_ok());
    if let Ok(doc) = parsed
        && let Ok(obj) = doc.as_object()
    {
        assert_eq!(
            obj.get("status").and_then(|v| v.as_str().ok()),
            Some("passed")
        );
        assert_eq!(
            obj.get("exit_code").and_then(|v| v.as_u64().ok()),
            Some(189)
        );
        assert_eq!(
            obj.get("baseline_key_count").and_then(|v| v.as_u64().ok()),
            Some(3)
        );
        assert_eq!(
            obj.get("total_findings").and_then(|v| v.as_u64().ok()),
            Some(0)
        );
        let hash = obj.get("report_hash").and_then(|v| v.as_str().ok());
        assert!(hash.is_some_and(|h| h.len() == 64));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_missing_key_placeholder_mismatch_reserved_collision_and_raw_key_leak_with_exit_190() {
    let manifest = format!(
        r#"{{
  "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}",
  "base_locale": "en-US",
  "min_coverage_permille": 900,
  "reserved_key_prefixes": ["engine.", "sys."],
  "baseline_locales": {{
    "en-US": {{
      "ui.play": "Play",
      "ui.welcome": "Hello {{player}} ({{count}})",
      "ui.exit": "Exit",
      "engine.boot": "Booting"
    }},
    "ja-JP": {{
      "ui.play": "プレイ",
      "engine.boot": "起動中"
    }}
  }},
  "mod_packs": [
    {{
      "mod_id": "mod.bad_pack",
      "locales": {{
        "ja-JP": {{
          "ui.welcome": "こんにちは {{user}}",
          "ui.exit": "ui.exit",
          "engine.boot": "ハック起動"
        }}
      }}
    }}
  ]
}}"#
    );

    let dir = temp_dir("violation");
    let manifest_path = dir.join("violation.json");
    assert!(fs::write(&manifest_path, &manifest).is_ok());

    let path_str = manifest_path.to_string_lossy().into_owned();
    let run_a = Command::new(hub_bin())
        .args(["mod-i18n-gate", &path_str, "--json"])
        .output();
    assert!(run_a.is_ok());
    let Ok(run_a) = run_a else {
        return;
    };
    assert_eq!(run_a.status.code(), Some(190));

    let run_b = Command::new(hub_bin())
        .args(["mod-i18n-gate", &path_str, "--json"])
        .output();
    assert!(run_b.is_ok());
    let Ok(run_b) = run_b else {
        return;
    };
    assert_eq!(run_b.status.code(), Some(190));
    assert_eq!(run_a.stdout, run_b.stdout);

    let parsed_input = parse_mod_i18n_gate_input_json(&manifest);
    assert!(parsed_input.is_ok());
    if let Ok(input) = parsed_input {
        let report = evaluate_mod_i18n_gate(&input);
        assert_eq!(report.exit_code, ModI18nGateExitCode::Violation);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ModI18nGateViolationKind::PlaceholderMismatch
                    && f.key == "ui.welcome")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ModI18nGateViolationKind::ReservedKeyCollision
                    && f.key == "engine.boot")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ModI18nGateViolationKind::RawKeyLeak && f.key == "ui.exit")
        );
        let ja_cov = report.locale_coverages.get("ja-JP");
        assert!(ja_cov.is_some_and(|c| c.coverage_permille == 750 && !c.meets_threshold));

        // Verify text & markdown render deterministically
        let text = report.render(ModI18nGateOutputFormat::Text);
        assert!(text.contains("exit_code=190"));
        let md = report.render(ModI18nGateOutputFormat::Markdown);
        assert!(md.contains("# Mod I18n Coverage & Fallback Gate Report"));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unclosed_placeholder_produces_structured_finding_without_panic() {
    let manifest = format!(
        r#"{{
  "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}",
  "base_locale": "en-US",
  "min_coverage_permille": 1000,
  "baseline_locales": {{
    "en-US": {{
      "ui.hp": "HP: {{value}}"
    }}
  }},
  "mod_packs": [
    {{
      "mod_id": "mod.unclosed",
      "locales": {{
        "en-US": {{
          "ui.hp": "HP: {{value"
        }}
      }}
    }}
  ]
}}"#
    );

    let parsed = parse_mod_i18n_gate_input_json(&manifest);
    assert!(parsed.is_ok());
    if let Ok(input) = parsed {
        let report = evaluate_mod_i18n_gate(&input);
        assert_eq!(report.exit_code, ModI18nGateExitCode::Violation);
        assert!(report.findings.iter().any(|f| {
            f.kind == ModI18nGateViolationKind::PlaceholderMismatch && f.detail.contains("unclosed")
        }));
    }
}

#[test]
fn invalid_inputs_and_edge_cases_return_exit_code_191_without_panic() {
    let dir = temp_dir("invalid");

    // 1. Empty input
    let empty_path = dir.join("empty.json");
    assert!(fs::write(&empty_path, "").is_ok());

    // 2. Invalid UTF-8
    let bad_utf8_path = dir.join("bad_utf8.json");
    assert!(fs::write(&bad_utf8_path, [0xff_u8, 0xfe_u8, 0x00_u8]).is_ok());

    // 3. Empty baseline key set
    let empty_baseline_path = dir.join("empty_baseline.json");
    assert!(
        fs::write(
            &empty_baseline_path,
            format!(
                r#"{{ "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}", "baseline_locales": {{ "en-US": {{}} }} }}"#
            )
        )
        .is_ok()
    );

    // 4. Duplicate mod_id
    let dup_mod_path = dir.join("dup_mod.json");
    assert!(
        fs::write(
            &dup_mod_path,
            format!(
                r#"{{
  "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}",
  "baseline_locales": {{ "en-US": {{ "k": "v" }} }},
  "mod_packs": [
    {{ "mod_id": "dup", "locales": {{}} }},
    {{ "mod_id": "dup", "locales": {{}} }}
  ]
}}"#
            )
        )
        .is_ok()
    );

    // 5. Out-of-range threshold (> 1000)
    let bad_threshold_path = dir.join("bad_threshold.json");
    assert!(
        fs::write(
            &bad_threshold_path,
            format!(
                r#"{{
  "schema_version": "{MOD_I18N_GATE_SCHEMA_VERSION}",
  "min_coverage_permille": 1001,
  "baseline_locales": {{ "en-US": {{ "k": "v" }} }}
}}"#
            )
        )
        .is_ok()
    );

    // 6. Malformed RON
    let bad_ron_path = dir.join("bad.ron");
    assert!(
        fs::write(
            &bad_ron_path,
            "ModI18nGateInput( schema_version: \"unterminated"
        )
        .is_ok()
    );

    // 7. Non-existent file (IO error)
    let missing_path = dir.join("does_not_exist.json");

    for path in [
        &empty_path,
        &bad_utf8_path,
        &empty_baseline_path,
        &dup_mod_path,
        &bad_threshold_path,
        &bad_ron_path,
        &missing_path,
    ] {
        let path_str = path.to_string_lossy().into_owned();
        let output = Command::new(hub_bin())
            .args(["mod-i18n-gate", &path_str, "--json"])
            .output();
        assert!(output.is_ok());
        if let Ok(out) = output {
            assert_eq!(out.status.code(), Some(191), "path={path_str}");
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            assert!(!stdout_str.contains(&dir.to_string_lossy().into_owned()));
            let parsed = ParsedJson::parse(&stdout_str);
            assert!(
                parsed.is_ok(),
                "invalid JSON error output for {path_str}: {stdout_str}"
            );
            if let Ok(doc) = parsed
                && let Ok(obj) = doc.as_object()
            {
                assert_eq!(
                    obj.get("exit_code").and_then(|v| v.as_u64().ok()),
                    Some(191)
                );
                assert_eq!(
                    obj.get("status").and_then(|v| v.as_str().ok()),
                    Some("error")
                );
            }
        }
    }

    // 8. In-process library API check for RON invalid input and missing CLI args
    assert!(parse_mod_i18n_gate_input_ron("").is_err());
    let missing_arg_err = run_hub_args(["mod-i18n-gate"]);
    assert!(matches!(
        missing_arg_err,
        Err(HubError::ModI18nGateInvalidInput { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

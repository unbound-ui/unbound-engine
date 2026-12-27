use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    ModDeltaFileDigest, ModDeltaManifest, ModId, ModSandboxAuditReport, ModSandboxAuditVerdict,
    ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSemVer, plan_mod_delta,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_SANDBOX_AUDIT_BLOCKED, EXIT_MOD_SANDBOX_AUDIT_FAILED, EXIT_MOD_SANDBOX_AUDIT_WARN,
    EXIT_OK, HubError, ModSandboxAuditCliOptions, ModSandboxAuditOutputFormat,
    ModSandboxPolicyCliOptions, audit_mod_sandbox_cli, parse_mod_sandbox_package_input_str,
    parse_mod_sandbox_policy_str, run_hub_args, show_mod_sandbox_policy_cli,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn sample_digest(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn build_clean_full_manifest() -> ModDeltaManifest {
    let mod_id = ModId::parse("mod.clean_pack").expect("mod id");
    ModDeltaManifest::build(
        mod_id,
        ModSemVer::new(1, 0, 0),
        vec![
            ModDeltaFileDigest::from_bytes("textures/hero.png", b"png-hero-bytes"),
            ModDeltaFileDigest::from_bytes("audio/theme.ogg", b"ogg-theme-bytes"),
            ModDeltaFileDigest::from_bytes("config/balance.ron", b"(hp: 100)"),
        ],
    )
    .expect("build clean manifest")
}

fn build_clean_delta_plan() -> unbound_engine_assets::ModDeltaPlan {
    let mod_id = ModId::parse("mod.clean_pack").expect("mod id");
    let base = build_clean_full_manifest();
    let target = ModDeltaManifest::build(
        mod_id,
        ModSemVer::new(1, 1, 0),
        vec![
            ModDeltaFileDigest::from_bytes("textures/hero.png", b"png-hero-bytes-v2"),
            ModDeltaFileDigest::from_bytes("audio/theme.ogg", b"ogg-theme-bytes"),
            ModDeltaFileDigest::from_bytes("scenes/arena.ron", b"(name: \"arena\")"),
            ModDeltaFileDigest::from_bytes("data/weapons.json", b"{}"),
            ModDeltaFileDigest::from_bytes("ui/hud.png", b"hud-png"),
        ],
    )
    .expect("build target manifest");
    plan_mod_delta(&base, &target).expect("plan mod delta")
}

#[test]
fn full_bundle_and_delta_patch_pass_with_atomic_out_and_show_policy_roundtrip() {
    let dir = TempDir::new("mod_sandbox_green");
    let full_manifest = build_clean_full_manifest();
    let delta_plan = build_clean_delta_plan();

    let full_ron_path = dir.path().join("full.manifest.ron");
    let delta_json_path = dir.path().join("delta.plan.json");
    let audit_out_json = dir.path().join("reports/full_audit.json");
    let audit_out_ron = dir.path().join("reports/delta_audit.ron");
    let policy_out_json = dir.path().join("policies/strict.json");
    let policy_out_ron = dir.path().join("policies/strict.ron");

    write_file(
        &full_ron_path,
        full_manifest
            .to_canonical_ron()
            .expect("full ron")
            .as_bytes(),
    );
    write_file(
        &delta_json_path,
        delta_plan.to_deterministic_json(true).as_bytes(),
    );

    let full_s = full_ron_path.to_string_lossy().into_owned();
    let delta_s = delta_json_path.to_string_lossy().into_owned();
    let audit_json_s = audit_out_json.to_string_lossy().into_owned();
    let audit_ron_s = audit_out_ron.to_string_lossy().into_owned();
    let policy_json_s = policy_out_json.to_string_lossy().into_owned();
    let policy_ron_s = policy_out_ron.to_string_lossy().into_owned();

    let policy_json_stdout = run_hub_args([
        "mod-sandbox-audit",
        "show-policy",
        "--preset",
        "strict",
        "--format",
        "json",
        "--out",
        &policy_json_s,
    ])
    .expect("show-policy strict json must pass");
    let exported_policy_json = fs::read_to_string(&policy_out_json).expect("read policy json");
    assert!(!exported_policy_json.contains('\r'));
    assert!(exported_policy_json.ends_with('\n'));
    assert_eq!(exported_policy_json, policy_json_stdout);
    let parsed_policy_json =
        ModSandboxQuotaPolicy::from_json_str(&exported_policy_json).expect("parse policy json");
    assert_eq!(parsed_policy_json, ModSandboxQuotaPolicy::strict());

    let policy_ron_stdout = run_hub_args([
        "mod-sandbox-audit",
        "presets",
        "--preset",
        "strict",
        "--format",
        "ron",
        "--out",
        &policy_ron_s,
    ])
    .expect("presets strict ron must pass");
    let exported_policy_ron = fs::read_to_string(&policy_out_ron).expect("read policy ron");
    assert!(!exported_policy_ron.contains('\r'));
    assert!(exported_policy_ron.ends_with('\n'));
    assert_eq!(exported_policy_ron, policy_ron_stdout);
    let parsed_policy_ron =
        ModSandboxQuotaPolicy::from_ron_str(&exported_policy_ron).expect("parse policy ron");
    assert_eq!(parsed_policy_ron, ModSandboxQuotaPolicy::strict());

    let full_stdout = run_hub_args([
        "mod-sandbox-audit",
        "audit",
        "--manifest",
        &full_s,
        "--policy",
        &policy_json_s,
        "--format",
        "json",
        "--out",
        &audit_json_s,
    ])
    .expect("full bundle audit with strict policy must pass");
    let exported_audit_json = fs::read_to_string(&audit_out_json).expect("read audit json");
    assert!(!exported_audit_json.contains('\r'));
    assert!(exported_audit_json.ends_with('\n'));
    assert_eq!(exported_audit_json, full_stdout);

    let parsed = parse_json(&full_stdout);
    let obj = parsed.as_object().expect("audit json obj");
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(
        obj.get("verdict").and_then(|v| v.as_str().ok()),
        Some("Pass")
    );
    assert_eq!(
        obj.get("package_kind").and_then(|v| v.as_str().ok()),
        Some("FullBundle")
    );
    assert_eq!(
        obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_OK))
    );

    let delta_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &delta_s,
            "--preset",
            "standard",
            "--format",
            "ron",
            "--out",
            &audit_ron_s,
        ])
        .output()
        .expect("spawn hub binary for delta patch audit");
    assert!(
        delta_bin.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&delta_bin.stderr)
    );
    let ron_text = fs::read_to_string(&audit_out_ron).expect("read delta audit ron");
    assert!(!ron_text.contains('\r'));
    assert!(ron_text.ends_with('\n'));
    let roundtrip =
        ModSandboxAuditReport::from_ron_str(&ron_text).expect("roundtrip delta audit RON");
    assert!(roundtrip.verify_self_digest());
    assert_eq!(roundtrip.verdict, ModSandboxAuditVerdict::Pass);
    assert_eq!(
        roundtrip.package_kind,
        unbound_engine_assets::ModPackageKind::DeltaPatch
    );
}

#[test]
fn exit_codes_75_76_77_map_precisely_for_block_warn_and_failures() {
    let dir = TempDir::new("mod_sandbox_exit_codes");
    let digest = sample_digest(0x42);

    let blocked_manifest = format!(
        "{{\n  \"mod_id\": \"mod.blocked\",\n  \"package_kind\": \"FullBundle\",\n  \"entries\": [\n    {{\n      \"raw_path\": \"engine/internal/override.dll\",\n      \"byte_len\": 512,\n      \"mount_domain\": \"engine_internal\",\n      \"overrides_baseline\": false,\n      \"content_blake3_hex\": \"{digest}\",\n      \"delta_action\": null\n    }}\n  ]\n}}\n"
    );
    let blocked_path = dir.path().join("blocked.json");
    write_file(&blocked_path, blocked_manifest.as_bytes());
    let blocked_s = blocked_path.to_string_lossy().into_owned();

    let blocked_err = run_hub_args([
        "mod-sandbox-audit",
        "audit",
        "--manifest",
        &blocked_s,
        "--preset",
        "strict",
        "--json",
    ])
    .expect_err("blocked manifest must fail with 75");
    assert_eq!(blocked_err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_BLOCKED);
    assert_eq!(EXIT_MOD_SANDBOX_AUDIT_BLOCKED, 75);
    assert!(matches!(
        blocked_err,
        HubError::ModSandboxAuditBlocked { .. }
    ));

    let blocked_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &blocked_s,
            "--preset",
            "strict",
            "--json",
        ])
        .output()
        .expect("spawn hub binary exit 75");
    assert_eq!(blocked_bin.status.code(), Some(75));
    let blocked_json = parse_json(&String::from_utf8(blocked_bin.stdout).expect("utf8 stdout"));
    let blocked_obj = blocked_json.as_object().expect("blocked json");
    assert_eq!(
        blocked_obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(75)
    );
    assert_eq!(
        blocked_obj.get("verdict").and_then(|v| v.as_str().ok()),
        Some("Block")
    );

    let mut warn_policy = ModSandboxQuotaPolicy::standard();
    warn_policy.preset = ModSandboxQuotaPreset::Custom;
    warn_policy.max_file_count = 10;
    warn_policy.max_total_bytes = 1000;
    warn_policy.max_single_file_bytes = 1000;
    warn_policy.warning_threshold_bps = 8_000;
    let warn_policy_path = dir.path().join("warn_policy.ron");
    write_file(
        &warn_policy_path,
        warn_policy
            .to_canonical_ron()
            .expect("warn policy ron")
            .as_bytes(),
    );
    let warn_policy_s = warn_policy_path.to_string_lossy().into_owned();

    let warn_manifest = format!(
        "{{\n  \"mod_id\": \"mod.near_quota\",\n  \"package_kind\": \"FullBundle\",\n  \"entries\": [\n    {{\n      \"raw_path\": \"textures/large.png\",\n      \"byte_len\": 850,\n      \"mount_domain\": \"mod\",\n      \"overrides_baseline\": false,\n      \"content_blake3_hex\": \"{digest}\",\n      \"delta_action\": null\n    }}\n  ]\n}}\n"
    );
    let warn_path = dir.path().join("warn.json");
    write_file(&warn_path, warn_manifest.as_bytes());
    let warn_s = warn_path.to_string_lossy().into_owned();

    let warn_ok = run_hub_args([
        "mod-sandbox-audit",
        "audit",
        "--manifest",
        &warn_s,
        "--policy",
        &warn_policy_s,
        "--json",
    ])
    .expect("warning without --fail-on-warn must exit 0");
    let warn_ok_parsed = parse_json(&warn_ok);
    assert_eq!(
        warn_ok_parsed
            .as_object()
            .expect("obj")
            .get("verdict")
            .and_then(|v| v.as_str().ok()),
        Some("Warn")
    );

    let warn_err = run_hub_args([
        "mod-sandbox-audit",
        "audit",
        "--manifest",
        &warn_s,
        "--policy",
        &warn_policy_s,
        "--fail-on-warn",
        "--json",
    ])
    .expect_err("warning with --fail-on-warn must fail with 76");
    assert_eq!(warn_err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_WARN);
    assert_eq!(EXIT_MOD_SANDBOX_AUDIT_WARN, 76);
    assert!(matches!(warn_err, HubError::ModSandboxAuditWarn { .. }));

    let warn_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &warn_s,
            "--policy",
            &warn_policy_s,
            "--fail-on-warn",
            "--json",
        ])
        .output()
        .expect("spawn hub binary exit 76");
    assert_eq!(warn_bin.status.code(), Some(76));

    let missing_s = dir
        .path()
        .join("missing.ron")
        .to_string_lossy()
        .into_owned();
    let io_err = run_hub_args(["mod-sandbox-audit", "audit", "--manifest", &missing_s])
        .expect_err("missing file must fail with 77");
    assert_eq!(io_err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_FAILED);
    assert_eq!(EXIT_MOD_SANDBOX_AUDIT_FAILED, 77);
    assert!(matches!(io_err, HubError::ModSandboxAuditFailed { .. }));

    let bad_utf8_path = dir.path().join("bad_utf8.json");
    write_file(&bad_utf8_path, &[0xff, 0xfe, 0xfd]);
    let bad_utf8_s = bad_utf8_path.to_string_lossy().into_owned();
    let utf8_err = run_hub_args(["mod-sandbox-audit", "audit", "--manifest", &bad_utf8_s])
        .expect_err("invalid UTF-8 must fail with 77");
    assert_eq!(utf8_err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_FAILED);

    let broken_path = dir.path().join("broken.json");
    write_file(&broken_path, b"{not valid json");
    let broken_s = broken_path.to_string_lossy().into_owned();
    let parse_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &broken_s,
            "--json",
        ])
        .output()
        .expect("spawn hub binary exit 77");
    assert_eq!(parse_bin.status.code(), Some(77));

    let arg_err = run_hub_args(["mod-sandbox-audit", "audit", "--preset", "unknown"])
        .expect_err("invalid arg must fail with 77");
    assert_eq!(arg_err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_FAILED);
}

#[test]
fn cross_order_crlf_ron_json_and_into_zero_extra_alloc_determinism() {
    let dir = TempDir::new("mod_sandbox_det");
    let digest_a = sample_digest(0x11);
    let digest_b = sample_digest(0x22);

    let ron_order_a = format!(
        "ModAuditPackageInput(\n  mod_id: \"mod.det_test\",\n  package_kind: FullBundle,\n  entries: [\n    ModAuditAssetEntry(\n      raw_path: \"textures/a.png\",\n      byte_len: 1024,\n      mount_domain: \"mod\",\n      overrides_baseline: false,\n      content_blake3_hex: Some(\"{digest_a}\"),\n      delta_action: None,\n    ),\n    ModAuditAssetEntry(\n      raw_path: \"audio/b.ogg\",\n      byte_len: 2048,\n      mount_domain: \"mod\",\n      overrides_baseline: false,\n      content_blake3_hex: Some(\"{digest_b}\"),\n      delta_action: None,\n    ),\n  ],\n)\n"
    );

    let json_order_b_crlf = format!(
        "{{\r\n  \"mod_id\": \"mod.det_test\",\r\n  \"package_kind\": \"FullBundle\",\r\n  \"entries\": [\r\n    {{\r\n      \"raw_path\": \"audio/b.ogg\",\r\n      \"byte_len\": 2048,\r\n      \"mount_domain\": \"mod\",\r\n      \"overrides_baseline\": false,\r\n      \"content_blake3_hex\": \"{digest_b}\",\r\n      \"delta_action\": null\r\n    }},\r\n    {{\r\n      \"raw_path\": \"textures/a.png\",\r\n      \"byte_len\": 1024,\r\n      \"mount_domain\": \"mod\",\r\n      \"overrides_baseline\": false,\r\n      \"content_blake3_hex\": \"{digest_a}\",\r\n      \"delta_action\": null\r\n    }}\r\n  ]\r\n}}\r\n"
    );

    assert_eq!(
        parse_mod_sandbox_package_input_str(&ron_order_a)
            .expect("ron parse")
            .entries
            .len(),
        2
    );
    assert_eq!(
        parse_mod_sandbox_package_input_str(&json_order_b_crlf)
            .expect("json parse")
            .entries
            .len(),
        2
    );

    let policy = ModSandboxQuotaPolicy::strict();
    let policy_ron_lf = dir.path().join("policy_lf.ron");
    let policy_json_crlf = dir.path().join("policy_crlf.json");
    write_file(
        &policy_ron_lf,
        policy.to_canonical_ron().expect("policy ron").as_bytes(),
    );
    write_file(
        &policy_json_crlf,
        policy
            .to_deterministic_json(true)
            .replace('\n', "\r\n")
            .as_bytes(),
    );
    assert_eq!(
        parse_mod_sandbox_policy_str(&fs::read_to_string(&policy_ron_lf).expect("read policy ron"))
            .expect("parse policy ron"),
        parse_mod_sandbox_policy_str(
            &fs::read_to_string(&policy_json_crlf).expect("read policy json")
        )
        .expect("parse policy json")
    );

    let manifest_a_path = dir.path().join("a_lf.ron");
    let manifest_b_path = dir.path().join("b_crlf.json");
    write_file(&manifest_a_path, ron_order_a.as_bytes());
    write_file(&manifest_b_path, json_order_b_crlf.as_bytes());

    let manifest_a_s = manifest_a_path.to_string_lossy().into_owned();
    let manifest_b_s = manifest_b_path.to_string_lossy().into_owned();
    let policy_ron_s = policy_ron_lf.to_string_lossy().into_owned();
    let policy_json_s = policy_json_crlf.to_string_lossy().into_owned();

    for fmt in ["text", "json", "ron"] {
        let out_a = run_hub_args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &manifest_a_s,
            "--policy",
            &policy_ron_s,
            "--format",
            fmt,
        ])
        .expect("audit A");
        let out_b = run_hub_args([
            "mod-sandbox-audit",
            "audit",
            "--manifest",
            &manifest_b_s,
            "--policy",
            &policy_json_s,
            "--format",
            fmt,
        ])
        .expect("audit B");
        assert_eq!(
            out_a.as_bytes(),
            out_b.as_bytes(),
            "byte-for-byte mismatch for format `{fmt}`"
        );
        assert!(out_a.ends_with('\n'));
        assert!(!out_a.contains('\r'));
    }

    let audit_report = audit_mod_sandbox_cli(&ModSandboxAuditCliOptions {
        manifest_path: manifest_a_path,
        preset: ModSandboxQuotaPreset::Strict,
        policy_path: None,
        fail_on_warn: false,
        format: ModSandboxAuditOutputFormat::Json,
        out_path: None,
    })
    .expect("audit report");

    let policy_report = show_mod_sandbox_policy_cli(&ModSandboxPolicyCliOptions {
        preset: ModSandboxQuotaPreset::Strict,
        policy_path: None,
        format: ModSandboxAuditOutputFormat::Json,
        out_path: None,
    })
    .expect("policy report");

    let mut reusable = String::with_capacity(16 * 1024);
    let initial_cap = reusable.capacity();
    let initial_ptr = reusable.as_ptr();

    audit_report.to_plain_text_into(&mut reusable);
    assert_eq!(reusable.as_bytes(), audit_report.to_plain_text().as_bytes());
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    audit_report.to_deterministic_json_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        audit_report.to_deterministic_json().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    audit_report
        .to_canonical_ron_into(&mut reusable)
        .expect("audit ron into");
    assert_eq!(
        reusable.as_bytes(),
        audit_report
            .to_canonical_ron()
            .expect("audit ron")
            .as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    policy_report.to_plain_text_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        policy_report.to_plain_text().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    policy_report.to_deterministic_json_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        policy_report.to_deterministic_json().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    policy_report
        .to_canonical_ron_into(&mut reusable)
        .expect("policy ron into");
    assert_eq!(
        reusable.as_bytes(),
        policy_report
            .to_canonical_ron()
            .expect("policy ron")
            .as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);
}

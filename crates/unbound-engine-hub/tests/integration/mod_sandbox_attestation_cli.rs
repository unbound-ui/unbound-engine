use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    ModAuditAssetEntry, ModAuditPackageInput, ModId, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationIssueOptions,
    ModSandboxAttestationVerificationReport, ModSandboxQuotaPolicy, ModSandboxQuotaPreset,
    issue_mod_sandbox_attestation,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_SANDBOX_ATTESTATION_DENIED, EXIT_MOD_SANDBOX_ATTESTATION_FAILED,
    EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND, EXIT_OK, HubError, run_hub_args,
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

fn build_clean_bundle(
    mod_name: &str,
    issuer: &str,
    issued_epoch: u64,
    valid_until_epoch: u64,
    file_bytes: u64,
    digest_byte: u8,
) -> ModSandboxAttestationBundle {
    let policy = ModSandboxQuotaPolicy::standard();
    let input = ModAuditPackageInput::full_bundle(
        ModId::parse(mod_name).expect("mod id"),
        vec![
            ModAuditAssetEntry::new("textures/hero.png", file_bytes)
                .with_mount_domain("mod")
                .with_content_blake3_hex(sample_digest(digest_byte)),
            ModAuditAssetEntry::new("audio/theme.ogg", 2048)
                .with_mount_domain("mod")
                .with_content_blake3_hex(sample_digest(digest_byte.wrapping_add(1))),
        ],
    );
    issue_mod_sandbox_attestation(
        &input,
        &policy,
        &ModSandboxAttestationIssueOptions::new(issuer, issued_epoch, valid_until_epoch)
            .with_tag("channel", "stable"),
    )
    .expect("issue clean attestation")
}

fn build_warning_bundle(mod_name: &str) -> (ModSandboxAttestationBundle, ModSandboxQuotaPolicy) {
    let mut policy = ModSandboxQuotaPolicy::standard();
    policy.preset = ModSandboxQuotaPreset::Custom;
    policy.max_file_count = 10;
    policy.max_total_bytes = 1000;
    policy.max_single_file_bytes = 1000;
    policy.warning_threshold_bps = 8_000;

    let input = ModAuditPackageInput::full_bundle(
        ModId::parse(mod_name).expect("mod id"),
        vec![
            ModAuditAssetEntry::new("textures/near_quota.png", 850)
                .with_mount_domain("mod")
                .with_content_blake3_hex(sample_digest(0x33)),
        ],
    );
    let bundle = issue_mod_sandbox_attestation(
        &input,
        &policy,
        &ModSandboxAttestationIssueOptions::new("issuer.warn", 100, 200),
    )
    .expect("issue warning attestation");
    (bundle, policy)
}

fn build_blocked_bundle(mod_name: &str) -> ModSandboxAttestationBundle {
    let policy = ModSandboxQuotaPolicy::strict();
    let input = ModAuditPackageInput::full_bundle(
        ModId::parse(mod_name).expect("mod id"),
        vec![
            ModAuditAssetEntry::new("engine/internal/override.dll", 512)
                .with_mount_domain("engine_internal")
                .with_content_blake3_hex(sample_digest(0x55)),
        ],
    );
    issue_mod_sandbox_attestation(
        &input,
        &policy,
        &ModSandboxAttestationIssueOptions::new("issuer.strict", 100, 200),
    )
    .expect("issue blocked attestation")
}

#[test]
fn verify_and_inspect_green_path_with_formats_crlf_determinism_and_atomic_out() {
    let dir = TempDir::new("mod_attest_green");
    let bundle = build_clean_bundle("mod.alpha", "issuer.release", 1000, 2000, 4096, 0x11);

    let json_path = dir.path().join("alpha.json");
    let ron_crlf_path = dir.path().join("alpha_crlf.ron");
    let verify_out_json = dir.path().join("out/verify.json");
    let verify_out_ron = dir.path().join("out/verify.ron");
    let inspect_out_json = dir.path().join("out/inspect.json");

    write_file(&json_path, bundle.to_deterministic_json(true).as_bytes());
    write_file(
        &ron_crlf_path,
        bundle
            .to_canonical_ron()
            .expect("bundle ron")
            .replace('\n', "\r\n")
            .as_bytes(),
    );

    let json_s = json_path.to_string_lossy().into_owned();
    let ron_s = ron_crlf_path.to_string_lossy().into_owned();
    let verify_json_s = verify_out_json.to_string_lossy().into_owned();
    let verify_ron_s = verify_out_ron.to_string_lossy().into_owned();
    let inspect_json_s = inspect_out_json.to_string_lossy().into_owned();

    for fmt in ["text", "json", "ron"] {
        let out_a = run_hub_args([
            "mod-sandbox-attestation",
            "verify",
            "--bundle",
            &json_s,
            "--epoch",
            "1500",
            "--preset",
            "standard",
            "--format",
            fmt,
        ])
        .expect("verify json bundle must pass");
        let out_b = run_hub_args([
            "mod-sandbox-attestation",
            "verify",
            "--bundle",
            &ron_s,
            "--epoch",
            "1500",
            "--preset",
            "standard",
            "--format",
            fmt,
        ])
        .expect("verify ron crlf bundle must pass");
        assert_eq!(
            out_a.as_bytes(),
            out_b.as_bytes(),
            "byte-for-byte determinism failed for verify format `{fmt}`"
        );
        assert!(out_a.ends_with('\n'));
        assert!(!out_a.contains('\r'));
    }

    let verify_stdout = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &json_s,
        "--epoch",
        "1500",
        "--format",
        "json",
        "--out",
        &verify_json_s,
    ])
    .expect("verify json --out");
    let disk_json = fs::read_to_string(&verify_out_json).expect("read verify json");
    assert_eq!(disk_json, verify_stdout);
    let parsed = parse_json(&verify_stdout);
    let obj = parsed.as_object().expect("json obj");
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(
        obj.get("decision").and_then(|v| v.as_str().ok()),
        Some("Allow")
    );
    assert_eq!(
        obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_OK))
    );

    let bin_ron = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "verify",
            "--bundle",
            &ron_s,
            "--epoch",
            "1500",
            "--format",
            "ron",
            "--out",
            &verify_ron_s,
        ])
        .output()
        .expect("spawn verify ron");
    assert_eq!(bin_ron.status.code(), Some(0));
    let ron_disk = fs::read_to_string(&verify_out_ron).expect("read verify ron");
    let roundtrip = ModSandboxAttestationVerificationReport::from_ron_str(&ron_disk)
        .expect("roundtrip verification report RON");
    assert!(roundtrip.verify_self_digest());
    assert_eq!(roundtrip.decision, ModSandboxAttestationDecision::Allow);

    let inspect_stdout = run_hub_args([
        "mod-sandbox-attestation",
        "inspect",
        "--bundle",
        &json_s,
        "--format",
        "json",
        "--out",
        &inspect_json_s,
    ])
    .expect("inspect json");
    assert_eq!(
        fs::read_to_string(&inspect_out_json).expect("read inspect out"),
        inspect_stdout
    );
    let inspect_parsed = parse_json(&inspect_stdout);
    let iobj = inspect_parsed.as_object().expect("inspect obj");
    assert_eq!(
        iobj.get("mod_id").and_then(|v| v.as_str().ok()),
        Some("mod.alpha")
    );
    assert_eq!(
        iobj.get("issuer_id").and_then(|v| v.as_str().ok()),
        Some("issuer.release")
    );
    assert_eq!(
        iobj.get("self_digest_valid").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        iobj.get("attestation_digest_blake3")
            .and_then(|v| v.as_str().ok()),
        Some(bundle.attestation_digest_hex().as_str())
    );
}

#[test]
fn tampered_digest_epoch_window_and_warning_gate_trigger_exit_87() {
    let dir = TempDir::new("mod_attest_tamper");
    let mut tampered = build_clean_bundle("mod.tamper", "issuer.ci", 100, 200, 1024, 0x22);
    tampered.issuer_id = String::from("issuer.evil");

    let tampered_path = dir.path().join("tampered.json");
    write_file(
        &tampered_path,
        tampered.to_deterministic_json(true).as_bytes(),
    );
    let tampered_s = tampered_path.to_string_lossy().into_owned();

    let verify_err = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &tampered_s,
        "--epoch",
        "150",
        "--json",
    ])
    .expect_err("tampered bundle must be denied");
    assert_eq!(verify_err.exit_code(), EXIT_MOD_SANDBOX_ATTESTATION_DENIED);
    assert_eq!(EXIT_MOD_SANDBOX_ATTESTATION_DENIED, 87);
    assert!(matches!(
        verify_err,
        HubError::ModSandboxAttestationDenied {
            code: "MOD_SANDBOX_ATTESTATION_TAMPERED",
            ..
        }
    ));

    let bin_tamper = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "verify",
            "--bundle",
            &tampered_s,
            "--epoch",
            "150",
            "--json",
        ])
        .output()
        .expect("spawn tamper verify");
    assert_eq!(bin_tamper.status.code(), Some(87));
    let tamper_json = parse_json(&String::from_utf8(bin_tamper.stdout).expect("utf8"));
    let tobj = tamper_json.as_object().expect("tamper obj");
    assert_eq!(
        tobj.get("decision").and_then(|v| v.as_str().ok()),
        Some("Deny")
    );
    assert_eq!(
        tobj.get("error_code").and_then(|v| v.as_str().ok()),
        Some("MOD_SANDBOX_ATTESTATION_TAMPERED")
    );

    let inspect_err = run_hub_args([
        "mod-sandbox-attestation",
        "inspect",
        "--bundle",
        &tampered_s,
        "--json",
    ])
    .expect_err("inspect without --allow-unverified must reject tampered bundle");
    assert_eq!(inspect_err.exit_code(), 87);

    let inspect_allowed = run_hub_args([
        "mod-sandbox-attestation",
        "inspect",
        "--bundle",
        &tampered_s,
        "--allow-unverified",
        "--json",
    ])
    .expect("inspect --allow-unverified must succeed");
    assert_eq!(
        parse_json(&inspect_allowed)
            .as_object()
            .expect("obj")
            .get("self_digest_valid")
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    let valid = build_clean_bundle("mod.window", "issuer.ci", 500, 600, 1024, 0x23);
    let valid_path = dir.path().join("window.json");
    write_file(&valid_path, valid.to_deterministic_json(true).as_bytes());
    let valid_s = valid_path.to_string_lossy().into_owned();

    let expired_err = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &valid_s,
        "--epoch",
        "601",
        "--json",
    ])
    .expect_err("expired epoch must fail with 87");
    assert_eq!(expired_err.exit_code(), 87);

    let (warn_bundle, _) = build_warning_bundle("mod.warn");
    let warn_path = dir.path().join("warn.json");
    write_file(
        &warn_path,
        warn_bundle.to_deterministic_json(true).as_bytes(),
    );
    let warn_s = warn_path.to_string_lossy().into_owned();

    let warn_ok = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &warn_s,
        "--epoch",
        "150",
        "--json",
    ])
    .expect("warnings allowed by default");
    assert_eq!(
        parse_json(&warn_ok)
            .as_object()
            .expect("obj")
            .get("decision")
            .and_then(|v| v.as_str().ok()),
        Some("AllowWithWarnings")
    );

    let warn_denied = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &warn_s,
        "--epoch",
        "150",
        "--fail-on-warn",
        "--json",
    ])
    .expect_err("--fail-on-warn must deny with exit 87");
    assert_eq!(warn_denied.exit_code(), 87);
}

#[test]
fn revocation_hits_in_verify_and_batch_check_revocation_cover_all_four_categories() {
    let dir = TempDir::new("mod_attest_revocation");
    let scan_dir = dir.path().join("bundles");

    let b_att = build_clean_bundle("mod.rev_att", "issuer.good", 100, 200, 1024, 0x31);
    let b_pkg = build_clean_bundle("mod.rev_pkg", "issuer.good", 100, 200, 2048, 0x32);
    let b_mod = build_clean_bundle("mod.rev_id", "issuer.good", 100, 200, 3072, 0x33);
    let b_iss = build_clean_bundle("mod.rev_iss", "issuer.bad", 100, 200, 4096, 0x34);
    let b_clean = build_clean_bundle("mod.clean", "issuer.good", 100, 200, 512, 0x35);

    let p_att = scan_dir.join("01_att.json");
    let p_pkg = scan_dir.join("02_pkg.ron");
    let p_mod = scan_dir.join("03_mod.json");
    let p_iss = scan_dir.join("04_iss.ron");
    let p_clean = scan_dir.join("05_clean.json");

    write_file(&p_att, b_att.to_deterministic_json(true).as_bytes());
    write_file(
        &p_pkg,
        b_pkg.to_canonical_ron().expect("pkg ron").as_bytes(),
    );
    write_file(&p_mod, b_mod.to_deterministic_json(true).as_bytes());
    write_file(
        &p_iss,
        b_iss.to_canonical_ron().expect("iss ron").as_bytes(),
    );
    write_file(&p_clean, b_clean.to_deterministic_json(true).as_bytes());

    let rev_json = format!(
        "{{\n  \"revoked_attestation_digests\": [\"{}\"],\n  \"revoked_package_digests\": [\"{}\"],\n  \"revoked_mod_ids\": [\"mod.rev_id\"],\n  \"revoked_issuers\": [\"issuer.bad\"]\n}}\n",
        b_att.attestation_digest_hex(),
        b_pkg.package_digest_hex()
    );
    let rev_path = dir.path().join("revocations.json");
    write_file(&rev_path, rev_json.as_bytes());

    let rev_s = rev_path.to_string_lossy().into_owned();
    let scan_s = scan_dir.to_string_lossy().into_owned();
    let p_att_s = p_att.to_string_lossy().into_owned();
    let p_clean_s = p_clean.to_string_lossy().into_owned();
    let out_report_path = dir.path().join("reports/rev_audit.json");
    let out_report_s = out_report_path.to_string_lossy().into_owned();

    let verify_rev = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &p_att_s,
        "--epoch",
        "150",
        "--revocations",
        &rev_s,
        "--json",
    ])
    .expect_err("revoked bundle must fail verify");
    assert_eq!(verify_rev.exit_code(), 87);
    assert!(matches!(
        verify_rev,
        HubError::ModSandboxAttestationDenied {
            code: "MOD_SANDBOX_ATTESTATION_REVOKED",
            ..
        }
    ));

    let batch_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "check-revocation",
            "--revocations",
            &rev_s,
            "--dir",
            &scan_s,
            "--format",
            "json",
            "--out",
            &out_report_s,
        ])
        .output()
        .expect("spawn check-revocation");
    assert_eq!(batch_bin.status.code(), Some(87));

    let batch_stdout = String::from_utf8(batch_bin.stdout).expect("utf8");
    let disk_report = fs::read_to_string(&out_report_path).expect("read revocation report");
    assert_eq!(
        disk_report.trim_end_matches('\n'),
        batch_stdout.trim_end_matches('\n')
    );
    let parsed = parse_json(&batch_stdout);
    let obj = parsed.as_object().expect("batch obj");
    assert_eq!(
        obj.get("checked_count").and_then(|v| v.as_u64().ok()),
        Some(5)
    );
    assert_eq!(
        obj.get("revoked_count").and_then(|v| v.as_u64().ok()),
        Some(4)
    );
    assert_eq!(
        obj.get("clean_count").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    let cats = obj
        .get("hit_counts_by_category")
        .and_then(|v| v.as_object().ok())
        .expect("hit_counts_by_category");
    assert_eq!(
        cats.get("attestation_digest").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        cats.get("package_digest").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(cats.get("mod_id").and_then(|v| v.as_u64().ok()), Some(1));
    assert_eq!(cats.get("issuer_id").and_then(|v| v.as_u64().ok()), Some(1));

    let clean_only = run_hub_args([
        "mod-sandbox-attestation",
        "check-revocation",
        "--revocations",
        &rev_s,
        "--bundle",
        &p_clean_s,
        "--format",
        "ron",
    ])
    .expect("clean bundle check-revocation must pass with exit 0");
    assert!(clean_only.contains("revoked_count: 0"));
    assert!(clean_only.ends_with('\n'));
    assert!(!clean_only.contains('\r'));
}

#[test]
fn diff_detects_quota_changes_and_compliance_regressions_for_bundles_and_reports() {
    let dir = TempDir::new("mod_attest_diff");
    let clean = build_clean_bundle("mod.evolve", "issuer.ci", 100, 200, 1024, 0x41);
    let larger = build_clean_bundle("mod.evolve", "issuer.ci", 100, 200, 4096, 0x42);
    let blocked = build_blocked_bundle("mod.evolve");

    let clean_p = dir.path().join("clean.json");
    let larger_p = dir.path().join("larger.ron");
    let blocked_p = dir.path().join("blocked.json");
    write_file(&clean_p, clean.to_deterministic_json(true).as_bytes());
    write_file(
        &larger_p,
        larger.to_canonical_ron().expect("larger ron").as_bytes(),
    );
    write_file(&blocked_p, blocked.to_deterministic_json(true).as_bytes());

    let clean_s = clean_p.to_string_lossy().into_owned();
    let larger_s = larger_p.to_string_lossy().into_owned();
    let blocked_s = blocked_p.to_string_lossy().into_owned();

    let same_out = run_hub_args([
        "mod-sandbox-attestation",
        "diff",
        "--before",
        &clean_s,
        "--after",
        &clean_s,
        "--fail-on-changes",
        "--json",
    ])
    .expect("identical bundles must pass --fail-on-changes");
    assert_eq!(
        parse_json(&same_out)
            .as_object()
            .expect("obj")
            .get("has_changes")
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    let quota_diff = run_hub_args([
        "mod-sandbox-attestation",
        "diff",
        &clean_s,
        &larger_s,
        "--fail-on-regression",
        "--json",
    ])
    .expect("non-regressing quota change passes --fail-on-regression");
    let q_parsed = parse_json(&quota_diff);
    let q_obj = q_parsed.as_object().expect("q obj");
    assert_eq!(
        q_obj.get("has_changes").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        q_obj.get("has_regression").and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    let udelta = q_obj
        .get("utilization_delta")
        .and_then(|v| v.as_object().ok())
        .expect("utilization_delta");
    assert_eq!(
        udelta
            .get("total_bytes_delta")
            .and_then(|v| v.as_i64().ok()),
        Some(3072)
    );

    let reg_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "diff",
            "--before",
            &clean_s,
            "--after",
            &blocked_s,
            "--fail-on-regression",
            "--json",
        ])
        .output()
        .expect("spawn diff regression");
    assert_eq!(reg_bin.status.code(), Some(87));
    let reg_parsed = parse_json(&String::from_utf8(reg_bin.stdout).expect("utf8"));
    let robj = reg_parsed.as_object().expect("reg obj");
    assert_eq!(
        robj.get("has_regression").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        robj.get("before_status").and_then(|v| v.as_str().ok()),
        Some("Pass")
    );
    assert_eq!(
        robj.get("after_status").and_then(|v| v.as_str().ok()),
        Some("Block")
    );

    // Also diff two verification reports (Allow -> Deny)
    let rep_allow = dir.path().join("rep_allow.ron");
    let rep_deny = dir.path().join("rep_deny.ron");
    let rep_allow_s = rep_allow.to_string_lossy().into_owned();
    let rep_deny_s = rep_deny.to_string_lossy().into_owned();

    run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &clean_s,
        "--epoch",
        "150",
        "--format",
        "ron",
        "--out",
        &rep_allow_s,
    ])
    .expect("generate allow report");
    let _ = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &blocked_s,
        "--epoch",
        "150",
        "--format",
        "ron",
        "--out",
        &rep_deny_s,
    ])
    .expect_err("generate deny report");

    let rep_diff_err = run_hub_args([
        "mod-sandbox-attestation",
        "diff",
        "--before",
        &rep_allow_s,
        "--after",
        &rep_deny_s,
        "--fail-on-regression",
        "--format",
        "text",
    ])
    .expect_err("report Allow -> Deny must fail --fail-on-regression with 87");
    assert_eq!(rep_diff_err.exit_code(), 87);

    let mismatch_err = run_hub_args([
        "mod-sandbox-attestation",
        "diff",
        "--before",
        &clean_s,
        "--after",
        &rep_allow_s,
    ])
    .expect_err("diffing bundle vs report must fail with 89");
    assert_eq!(
        mismatch_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_FAILED
    );
    assert_eq!(EXIT_MOD_SANDBOX_ATTESTATION_FAILED, 89);
}

#[test]
fn exit_codes_88_and_89_map_precisely_for_missing_targets_and_parse_errors() {
    let dir = TempDir::new("mod_attest_errors");
    let missing_s = dir
        .path()
        .join("does_not_exist.json")
        .to_string_lossy()
        .into_owned();

    let missing_err = run_hub_args([
        "mod-sandbox-attestation",
        "verify",
        "--bundle",
        &missing_s,
        "--json",
    ])
    .expect_err("missing bundle must fail with 88");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND
    );
    assert_eq!(EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND, 88);
    assert!(matches!(
        missing_err,
        HubError::ModSandboxAttestationNotFound { .. }
    ));

    let missing_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "inspect",
            "--bundle",
            &missing_s,
            "--json",
        ])
        .output()
        .expect("spawn missing inspect");
    assert_eq!(missing_bin.status.code(), Some(88));

    let broken_path = dir.path().join("broken.json");
    write_file(&broken_path, b"{not valid json");
    let broken_s = broken_path.to_string_lossy().into_owned();
    let parse_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-sandbox-attestation",
            "verify",
            "--bundle",
            &broken_s,
            "--json",
        ])
        .output()
        .expect("spawn broken json");
    assert_eq!(parse_bin.status.code(), Some(89));

    let bad_utf8 = dir.path().join("bad_utf8.ron");
    write_file(&bad_utf8, &[0xff, 0xfe, 0xfd]);
    let bad_utf8_s = bad_utf8.to_string_lossy().into_owned();
    let utf8_err = run_hub_args(["mod-sandbox-attestation", "verify", "--bundle", &bad_utf8_s])
        .expect_err("invalid utf8 must fail with 89");
    assert_eq!(utf8_err.exit_code(), 89);

    let arg_err = run_hub_args(["mod-sandbox-attestation", "unknown-cmd"])
        .expect_err("unknown subcommand must fail with 89");
    assert_eq!(arg_err.exit_code(), 89);
}

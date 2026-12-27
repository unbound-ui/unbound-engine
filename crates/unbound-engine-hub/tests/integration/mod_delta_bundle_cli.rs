use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{ModDeltaFileDigest, ModDeltaManifest, ModId, ModSemVer};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_IO, EXIT_MOD_DELTA_BUNDLE_CHANGES, EXIT_MOD_DELTA_BUNDLE_FAILED,
    EXIT_MOD_DELTA_BUNDLE_REJECTED, EXIT_OK, HubError, parse_mod_delta_manifest_str,
    parse_mod_delta_plan_str, run_hub_args,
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

fn build_manifest(mod_id: &str, version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
    ModDeltaManifest::build(
        ModId::parse(mod_id).expect("valid mod id"),
        version,
        files
            .iter()
            .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
    )
    .expect("build manifest")
}

#[test]
fn plan_verify_apply_full_green_roundtrip_and_fail_on_changes() {
    let dir = TempDir::new("mod_delta_bundle_roundtrip");
    let base = build_manifest(
        "community.weapons",
        ModSemVer::new(1, 0, 0),
        &[
            ("data/keep.ron", b"keep-bytes"),
            ("data/modify.ron", b"old-content"),
            ("textures/remove.png", b"removed-png"),
        ],
    );
    let target = build_manifest(
        "community.weapons",
        ModSemVer::new(1, 1, 0),
        &[
            ("data/keep.ron", b"keep-bytes"),
            ("data/modify.ron", b"new-content-longer"),
            ("audio/added.ogg", b"added-ogg-payload"),
        ],
    );

    let base_path = dir.path().join("base.manifest.ron");
    let target_path = dir.path().join("target.manifest.ron");
    let bundle_path = dir.path().join("out/patch.delta.ron");
    let updated_path = dir.path().join("out/updated.manifest.ron");
    let plan_report_json = dir.path().join("reports/plan.json");
    let verify_report_ron = dir.path().join("reports/verify.ron");
    let apply_report_json = dir.path().join("reports/apply.json");

    write_file(
        &base_path,
        base.to_canonical_ron().expect("base ron").as_bytes(),
    );
    write_file(
        &target_path,
        target.to_canonical_ron().expect("target ron").as_bytes(),
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let bundle_s = bundle_path.to_string_lossy().into_owned();
    let updated_s = updated_path.to_string_lossy().into_owned();
    let plan_report_s = plan_report_json.to_string_lossy().into_owned();
    let verify_report_s = verify_report_ron.to_string_lossy().into_owned();
    let apply_report_s = apply_report_json.to_string_lossy().into_owned();

    // 1. Plan -> JSON report + RON bundle
    let plan_stdout = run_hub_args([
        "mod-delta-bundle",
        "plan",
        "--base",
        &base_s,
        "--target",
        &target_s,
        "--bundle-out",
        &bundle_s,
        "--format",
        "json",
        "--out",
        &plan_report_s,
    ])
    .expect("plan should pass");

    let exported_plan_report = fs::read_to_string(&plan_report_json).expect("read plan report");
    assert!(!exported_plan_report.contains('\r'));
    assert!(exported_plan_report.ends_with('\n'));
    assert_eq!(exported_plan_report.trim_end(), plan_stdout.trim_end());

    let parsed_plan = parse_json(&exported_plan_report);
    let plan_obj = parsed_plan.as_object().expect("json object");
    assert_eq!(
        plan_obj.get("status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );
    assert_eq!(
        plan_obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_OK))
    );
    assert_eq!(
        plan_obj.get("has_changes").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        plan_obj.get("entry_count").and_then(|v| v.as_u64().ok()),
        Some(3)
    );
    let stats_obj = plan_obj
        .get("stats")
        .and_then(|v| v.as_object().ok())
        .expect("stats object");
    assert_eq!(
        stats_obj.get("added_count").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        stats_obj
            .get("modified_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        stats_obj.get("removed_count").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        stats_obj
            .get("unchanged_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );

    // Plan with --fail-on-changes returns dedicated exit code 70
    let fail_changes_err = run_hub_args([
        "mod-delta-bundle",
        "plan",
        "--base",
        &base_s,
        "--target",
        &target_s,
        "--fail-on-changes",
        "--json",
    ])
    .expect_err("plan --fail-on-changes must return changes exit code");
    assert_eq!(fail_changes_err.exit_code(), EXIT_MOD_DELTA_BUNDLE_CHANGES);
    assert!(matches!(
        fail_changes_err,
        HubError::ModDeltaBundleChanges { .. }
    ));

    // 2. Verify via compiled binary -> exit 0 + RON report
    let verify_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-delta-bundle",
            "verify",
            "--base",
            &base_s,
            "--bundle",
            &bundle_s,
            "--format",
            "ron",
            "--out",
            &verify_report_s,
        ])
        .output()
        .expect("run hub binary verify");
    assert!(
        verify_bin.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&verify_bin.stderr)
    );
    let exported_verify_ron =
        fs::read_to_string(&verify_report_ron).expect("read verify ron report");
    assert!(!exported_verify_ron.contains('\r'));
    assert!(exported_verify_ron.ends_with('\n'));
    assert!(exported_verify_ron.contains("ModDeltaBundleVerifyCliReport("));
    assert!(exported_verify_ron.contains("status: \"ok\""));
    assert!(exported_verify_ron.contains("entries_verified: 3"));

    // 3. Apply -> writes updated manifest + JSON audit report
    let apply_stdout = run_hub_args([
        "mod-delta-bundle",
        "apply",
        "--base",
        &base_s,
        "--bundle",
        &bundle_s,
        "--manifest-out",
        &updated_s,
        "--format",
        "json",
        "--out",
        &apply_report_s,
    ])
    .expect("apply should pass");

    let parsed_apply = parse_json(&apply_stdout);
    let apply_obj = parsed_apply.as_object().expect("apply json object");
    assert_eq!(
        apply_obj.get("status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );
    assert_eq!(
        apply_obj
            .get("updated_manifest_digest_blake3")
            .and_then(|v| v.as_str().ok()),
        Some(target.manifest_digest_hex().as_str())
    );
    assert_eq!(
        apply_obj
            .get("updated_file_count")
            .and_then(|v| v.as_u64().ok()),
        Some(3)
    );

    let reloaded = parse_mod_delta_manifest_str(
        &fs::read_to_string(&updated_path).expect("read updated manifest"),
    )
    .expect("parse updated manifest");
    assert_eq!(reloaded, target);
}

#[test]
fn rejects_base_drift_tampered_digest_reserved_path_and_invalid_inputs() {
    let dir = TempDir::new("mod_delta_bundle_reject");
    let base = build_manifest(
        "community.weapons",
        ModSemVer::new(1, 0, 0),
        &[("data/a.ron", b"alpha-v1"), ("data/b.ron", b"beta-v1")],
    );
    let target = build_manifest(
        "community.weapons",
        ModSemVer::new(1, 0, 1),
        &[("data/a.ron", b"alpha-v2"), ("data/b.ron", b"beta-v1")],
    );
    let drifted = build_manifest(
        "community.weapons",
        ModSemVer::new(1, 0, 0),
        &[("data/a.ron", b"alpha-drifted"), ("data/b.ron", b"beta-v1")],
    );

    let base_path = dir.path().join("base.ron");
    let target_path = dir.path().join("target.ron");
    let drifted_path = dir.path().join("drifted.ron");
    let bundle_path = dir.path().join("patch.ron");

    write_file(
        &base_path,
        base.to_canonical_ron().expect("base ron").as_bytes(),
    );
    write_file(
        &target_path,
        target.to_canonical_ron().expect("target ron").as_bytes(),
    );
    write_file(
        &drifted_path,
        drifted.to_canonical_ron().expect("drifted ron").as_bytes(),
    );

    let base_s = base_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let drifted_s = drifted_path.to_string_lossy().into_owned();
    let bundle_s = bundle_path.to_string_lossy().into_owned();

    run_hub_args([
        "mod-delta-bundle",
        "plan",
        "--base",
        &base_s,
        "--target",
        &target_s,
        "--bundle-out",
        &bundle_s,
    ])
    .expect("plan should pass");

    // 1. Base drift on verify & apply -> EXIT_MOD_DELTA_BUNDLE_REJECTED (69), and apply must not write output
    let atomic_out = dir.path().join("should_not_exist.manifest.ron");
    let atomic_out_s = atomic_out.to_string_lossy().into_owned();

    let drift_verify = run_hub_args([
        "mod-delta-bundle",
        "verify",
        "--base",
        &drifted_s,
        "--bundle",
        &bundle_s,
        "--json",
    ])
    .expect_err("drifted base verify must fail");
    assert_eq!(drift_verify.exit_code(), EXIT_MOD_DELTA_BUNDLE_REJECTED);

    let drift_apply_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-delta-bundle",
            "apply",
            "--base",
            &drifted_s,
            "--bundle",
            &bundle_s,
            "--manifest-out",
            &atomic_out_s,
            "--json",
        ])
        .output()
        .expect("run hub binary drifted apply");
    assert_eq!(
        drift_apply_bin.status.code(),
        Some(i32::from(EXIT_MOD_DELTA_BUNDLE_REJECTED))
    );
    assert!(
        !atomic_out.exists(),
        "failed apply must remain atomic and never create --manifest-out"
    );

    // 2. Tampered plan digest -> EXIT_MOD_DELTA_BUNDLE_REJECTED (69)
    let bundle_ron = fs::read_to_string(&bundle_path).expect("read bundle ron");
    let plan = parse_mod_delta_plan_str(&bundle_ron).expect("parse plan");
    let tampered_ron = bundle_ron.replacen(&plan.plan_digest_hex(), &"0".repeat(64), 1);
    let tampered_path = dir.path().join("tampered.delta.ron");
    write_file(&tampered_path, tampered_ron.as_bytes());
    let tampered_s = tampered_path.to_string_lossy().into_owned();

    let tamper_err = run_hub_args([
        "mod-delta-bundle",
        "verify",
        "--base",
        &base_s,
        "--bundle",
        &tampered_s,
        "--json",
    ])
    .expect_err("tampered bundle must fail");
    assert_eq!(tamper_err.exit_code(), EXIT_MOD_DELTA_BUNDLE_REJECTED);

    // 3. Reserved path inside bundle -> EXIT_MOD_DELTA_BUNDLE_REJECTED (69)
    let reserved_ron = bundle_ron.replacen("data/a.ron", "engine/internal/boot.ron", 1);
    let reserved_path = dir.path().join("reserved.delta.ron");
    write_file(&reserved_path, reserved_ron.as_bytes());
    let reserved_s = reserved_path.to_string_lossy().into_owned();

    let reserved_err = run_hub_args([
        "mod-delta-bundle",
        "verify",
        "--base",
        &base_s,
        "--bundle",
        &reserved_s,
        "--json",
    ])
    .expect_err("reserved path bundle must fail");
    assert_eq!(reserved_err.exit_code(), EXIT_MOD_DELTA_BUNDLE_REJECTED);

    // 4. Traversal path inside manifest -> EXIT_MOD_DELTA_BUNDLE_REJECTED (69)
    let base_ron = fs::read_to_string(&base_path).expect("read base ron");
    let traversal_ron = base_ron.replace("data/a.ron", "../escape.ron");
    let traversal_path = dir.path().join("traversal.manifest.ron");
    write_file(&traversal_path, traversal_ron.as_bytes());
    let traversal_s = traversal_path.to_string_lossy().into_owned();

    let traversal_err = run_hub_args([
        "mod-delta-bundle",
        "plan",
        "--base",
        &traversal_s,
        "--target",
        &target_s,
        "--json",
    ])
    .expect_err("traversal path manifest must fail");
    assert_eq!(traversal_err.exit_code(), EXIT_MOD_DELTA_BUNDLE_REJECTED);

    // 5. Missing file -> EXIT_IO (3)
    let missing_s = dir
        .path()
        .join("missing.manifest.ron")
        .to_string_lossy()
        .into_owned();
    let io_err = run_hub_args([
        "mod-delta-bundle",
        "verify",
        "--base",
        &missing_s,
        "--bundle",
        &bundle_s,
        "--json",
    ])
    .expect_err("missing base must fail");
    assert_eq!(io_err.exit_code(), EXIT_IO);

    // 6. Malformed RON/JSON -> EXIT_MOD_DELTA_BUNDLE_FAILED (71)
    let broken_path = dir.path().join("broken.delta.json");
    write_file(&broken_path, b"{not valid json");
    let broken_s = broken_path.to_string_lossy().into_owned();
    let parse_err = run_hub_args([
        "mod-delta-bundle",
        "verify",
        "--base",
        &base_s,
        "--bundle",
        &broken_s,
        "--json",
    ])
    .expect_err("malformed bundle must fail");
    assert_eq!(parse_err.exit_code(), EXIT_MOD_DELTA_BUNDLE_FAILED);
}

#[test]
fn ron_and_json_roundtrip_and_cross_order_crlf_byte_determinism() {
    let dir = TempDir::new("mod_delta_bundle_det");

    // Same logical manifests built with reversed entry insertion order
    let base_a = build_manifest(
        "community.det",
        ModSemVer::new(1, 0, 0),
        &[
            ("textures/z.png", b"tex-z"),
            ("data/a.ron", b"data-a-v1"),
            ("audio/m.ogg", b"audio-m"),
        ],
    );
    let base_b = build_manifest(
        "community.det",
        ModSemVer::new(1, 0, 0),
        &[
            ("audio/m.ogg", b"audio-m"),
            ("data/a.ron", b"data-a-v1"),
            ("textures/z.png", b"tex-z"),
        ],
    );
    assert_eq!(base_a, base_b);

    let target_a = build_manifest(
        "community.det",
        ModSemVer::new(2, 0, 0),
        &[
            ("data/a.ron", b"data-a-v2"),
            ("ui/panel.ron", b"panel-v2"),
            ("audio/m.ogg", b"audio-m"),
        ],
    );
    let target_b = build_manifest(
        "community.det",
        ModSemVer::new(2, 0, 0),
        &[
            ("ui/panel.ron", b"panel-v2"),
            ("audio/m.ogg", b"audio-m"),
            ("data/a.ron", b"data-a-v2"),
        ],
    );
    assert_eq!(target_a, target_b);

    // Write LF RON vs CRLF JSON with reordered JSON object keys
    let base_ron_lf = dir.path().join("base_lf.ron");
    let target_ron_lf = dir.path().join("target_lf.ron");
    let base_json_crlf = dir.path().join("base_crlf.json");
    let target_json_crlf = dir.path().join("target_crlf.json");

    write_file(
        &base_ron_lf,
        base_a.to_canonical_ron().expect("base ron").as_bytes(),
    );
    write_file(
        &target_ron_lf,
        target_a.to_canonical_ron().expect("target ron").as_bytes(),
    );
    write_file(
        &base_json_crlf,
        base_b
            .to_deterministic_json(true)
            .replace('\n', "\r\n")
            .as_bytes(),
    );
    write_file(
        &target_json_crlf,
        target_b
            .to_deterministic_json(true)
            .replace('\n', "\r\n")
            .as_bytes(),
    );

    let bundle_from_ron = dir.path().join("bundle_a.json");
    let bundle_from_json = dir.path().join("bundle_b.json");
    let updated_from_ron = dir.path().join("updated_a.ron");
    let updated_from_json = dir.path().join("updated_b.ron");

    let base_ron_s = base_ron_lf.to_string_lossy().into_owned();
    let target_ron_s = target_ron_lf.to_string_lossy().into_owned();
    let base_json_s = base_json_crlf.to_string_lossy().into_owned();
    let target_json_s = target_json_crlf.to_string_lossy().into_owned();
    let bundle_a_s = bundle_from_ron.to_string_lossy().into_owned();
    let bundle_b_s = bundle_from_json.to_string_lossy().into_owned();
    let updated_a_s = updated_from_ron.to_string_lossy().into_owned();
    let updated_b_s = updated_from_json.to_string_lossy().into_owned();

    // Plan byte-determinism across (LF RON) vs (CRLF JSON) for text, json, ron
    for fmt in ["text", "json", "ron"] {
        let out_a = run_hub_args([
            "mod-delta-bundle",
            "plan",
            "--base",
            &base_ron_s,
            "--target",
            &target_ron_s,
            "--bundle-out",
            &bundle_a_s,
            "--format",
            fmt,
        ])
        .expect("plan A");
        let out_b = run_hub_args([
            "mod-delta-bundle",
            "plan",
            "--base",
            &base_json_s,
            "--target",
            &target_json_s,
            "--bundle-out",
            &bundle_b_s,
            "--format",
            fmt,
        ])
        .expect("plan B");
        assert_eq!(
            out_a.as_bytes(),
            out_b.as_bytes(),
            "plan output mismatch for format `{fmt}`"
        );
    }

    assert_eq!(
        fs::read(&bundle_from_ron).expect("read bundle A"),
        fs::read(&bundle_from_json).expect("read bundle B"),
        "exported bundle JSON artifacts must be byte-identical"
    );

    // Cross-format CRLF bundle -> verify & apply must also be byte-identical
    let crlf_bundle_path = dir.path().join("bundle_crlf.json");
    let bundle_text = fs::read_to_string(&bundle_from_ron).expect("read bundle text");
    write_file(
        &crlf_bundle_path,
        bundle_text.replace('\n', "\r\n").as_bytes(),
    );
    let crlf_bundle_s = crlf_bundle_path.to_string_lossy().into_owned();

    for fmt in ["text", "json", "ron"] {
        let verify_a = run_hub_args([
            "mod-delta-bundle",
            "verify",
            "--base",
            &base_ron_s,
            "--bundle",
            &bundle_a_s,
            "--format",
            fmt,
        ])
        .expect("verify A");
        let verify_b = run_hub_args([
            "mod-delta-bundle",
            "verify",
            "--base",
            &base_json_s,
            "--bundle",
            &crlf_bundle_s,
            "--format",
            fmt,
        ])
        .expect("verify B");
        assert_eq!(
            verify_a.as_bytes(),
            verify_b.as_bytes(),
            "verify output mismatch for format `{fmt}`"
        );

        let apply_a = run_hub_args([
            "mod-delta-bundle",
            "apply",
            "--base",
            &base_ron_s,
            "--bundle",
            &bundle_a_s,
            "--manifest-out",
            &updated_a_s,
            "--format",
            fmt,
        ])
        .expect("apply A");
        let apply_b = run_hub_args([
            "mod-delta-bundle",
            "apply",
            "--base",
            &base_json_s,
            "--bundle",
            &crlf_bundle_s,
            "--manifest-out",
            &updated_b_s,
            "--format",
            fmt,
        ])
        .expect("apply B");
        assert_eq!(
            apply_a.as_bytes(),
            apply_b.as_bytes(),
            "apply output mismatch for format `{fmt}`"
        );
    }

    assert_eq!(
        fs::read(&updated_from_ron).expect("read updated A"),
        fs::read(&updated_from_json).expect("read updated B"),
        "exported updated manifest RON artifacts must be byte-identical"
    );
    let final_manifest = parse_mod_delta_manifest_str(
        &fs::read_to_string(&updated_from_ron).expect("read updated A"),
    )
    .expect("parse updated A");
    assert_eq!(final_manifest, target_a);
}

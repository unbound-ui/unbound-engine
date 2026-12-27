use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME,
    ModSandboxAttestationDeltaAuditFinding, ModSandboxAttestationDeltaAuditStatus,
    ModSandboxAttestationDeltaLockPolicy, ModSandboxAttestationDeltaOpKind,
    ModSandboxAttestationDeltaPatchBuildParams, ModSandboxAttestationDeltaPatchSnapshot,
    ModSandboxAttestationDeltaPreflightAudit, ModSandboxAttestationDeltaRecord,
    ModSandboxAttestationDeltaRecordDelta, ModSandboxAttestationDeltaRevocationDelta,
    ModSandboxAttestationDeltaRevocationEntry, ModSandboxAttestationDeltaRevocationKey,
    ModSandboxAttestationDeltaRevocationSeverity, ModSandboxAttestationDeltaRevocationTargetKind,
    ModSandboxAttestationDeltaSignaturePolicy, ModSandboxAttestationDeltaTrustAnchor,
    ModSandboxAttestationDeltaTrustAnchorDelta, ModSandboxAttestationDeltaTrustTier,
    mod_sandbox_attestation_delta_patch_history_file_name, run_hub_args,
    save_mod_sandbox_attestation_delta_patch_snapshot,
};

use super::{TempDir, parse_json};
use unbound_engine_hub::json::ParsedJson;

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a str> {
    val.as_object().ok()?.get(key)?.as_str().ok()
}

fn json_i64(val: &ParsedJson, key: &str) -> Option<i64> {
    val.as_object().ok()?.get(key)?.as_i64().ok()
}

fn json_bool(val: &ParsedJson, key: &str) -> Option<bool> {
    val.as_object().ok()?.get(key)?.as_bool().ok()
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_anchor(
    anchor_id: &str,
    sig_policy: ModSandboxAttestationDeltaSignaturePolicy,
    max_chain_depth: u8,
) -> ModSandboxAttestationDeltaTrustAnchor {
    let mut prefixes = BTreeSet::new();
    prefixes.insert(String::from("core."));
    ModSandboxAttestationDeltaTrustAnchor {
        anchor_id: anchor_id.to_owned(),
        issuer_id: String::from("unbound-official-ca"),
        public_key_digest_blake3_hex: hex64('a'),
        trust_tier: ModSandboxAttestationDeltaTrustTier::Official,
        signature_policy: sig_policy,
        max_chain_depth,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::Protected,
        allowed_mod_prefixes: prefixes,
        notes: String::from("official trust anchor"),
    }
}

fn make_record(
    mod_id: &str,
    anchor_id: &str,
    sig_policy: ModSandboxAttestationDeltaSignaturePolicy,
) -> ModSandboxAttestationDeltaRecord {
    ModSandboxAttestationDeltaRecord {
        mod_id: mod_id.to_owned(),
        issuer_id: String::from("unbound-official-ca"),
        anchor_id: anchor_id.to_owned(),
        attestation_digest_blake3_hex: hex64('b'),
        package_digest_blake3_hex: hex64('c'),
        policy_digest_blake3_hex: hex64('d'),
        issued_epoch: 10,
        valid_until_epoch: 200,
        trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
        signature_policy: sig_policy,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
        notes: String::from("integration test attestation"),
    }
}

fn build_clean_snapshot(seq: u64, patch_id: &str) -> ModSandboxAttestationDeltaPatchSnapshot {
    let mut anchor_deltas = BTreeMap::new();
    anchor_deltas.insert(
        String::from("anchor-root-1"),
        ModSandboxAttestationDeltaTrustAnchorDelta {
            anchor_id: String::from("anchor-root-1"),
            op: ModSandboxAttestationDeltaOpKind::Add,
            before_anchor: None,
            after_anchor: Some(make_anchor(
                "anchor-root-1",
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
                3,
            )),
            reason: String::from("register root anchor"),
        },
    );
    let mut attestation_deltas = BTreeMap::new();
    attestation_deltas.insert(
        String::from("core.render-bridge"),
        ModSandboxAttestationDeltaRecordDelta {
            mod_id: String::from("core.render-bridge"),
            op: ModSandboxAttestationDeltaOpKind::Add,
            before_record: None,
            after_record: Some(make_record(
                "core.render-bridge",
                "anchor-root-1",
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
            )),
            reason: String::from("attest core mod"),
        },
    );
    ModSandboxAttestationDeltaPatchSnapshot::build(ModSandboxAttestationDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        logical_timestamp_ticks: seq * 500,
        base_baseline_id: String::from("baseline-prod"),
        base_baseline_sequence: seq - 1,
        base_baseline_blake3_hex: hex64('1'),
        base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Community,
        target_baseline_sequence: seq,
        target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas: BTreeMap::new(),
        preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
        notes: format!("clean patch seq {seq}"),
    })
    .expect("build clean snapshot")
}

fn build_risky_snapshot(seq: u64, patch_id: &str) -> ModSandboxAttestationDeltaPatchSnapshot {
    let mut anchor_deltas = BTreeMap::new();
    anchor_deltas.insert(
        String::from("anchor-root-1"),
        ModSandboxAttestationDeltaTrustAnchorDelta {
            anchor_id: String::from("anchor-root-1"),
            op: ModSandboxAttestationDeltaOpKind::Update,
            before_anchor: Some(make_anchor(
                "anchor-root-1",
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
                3,
            )),
            after_anchor: Some(make_anchor(
                "anchor-root-1",
                ModSandboxAttestationDeltaSignaturePolicy::DigestOnly,
                6,
            )),
            reason: String::from("downgrade anchor signature policy"),
        },
    );
    let mut revocation_deltas = BTreeMap::new();
    let rev = ModSandboxAttestationDeltaRevocationEntry {
        key: ModSandboxAttestationDeltaRevocationKey {
            kind: ModSandboxAttestationDeltaRevocationTargetKind::ModId,
            target: String::from("evil.mod"),
        },
        severity: ModSandboxAttestationDeltaRevocationSeverity::Critical,
        revoked_at_epoch: 50,
        reason: String::from("critical compromise"),
    };
    revocation_deltas.insert(
        rev.key.canonical_key(),
        ModSandboxAttestationDeltaRevocationDelta {
            revocation_key: rev.key.canonical_key(),
            op: ModSandboxAttestationDeltaOpKind::Remove,
            before_entry: Some(rev),
            after_entry: None,
            reason: String::from("remove critical revocation"),
        },
    );
    let preflight_audit = ModSandboxAttestationDeltaPreflightAudit {
        status: ModSandboxAttestationDeltaAuditStatus::Blocked,
        protected_anchors_touched: 1,
        protected_attestations_touched: 0,
        immutable_items_touched: 1,
        trust_tier_downgrades: 1,
        signature_policy_downgrades: 1,
        revocation_rollbacks: 1,
        high_risk_revocation_removals: 1,
        findings: vec![ModSandboxAttestationDeltaAuditFinding {
            code: String::from("HIGH_RISK_REVOCATION_REMOVED"),
            target_id: String::from("mod_id:evil.mod"),
            blocking: true,
            message: String::from("critical revocation removal requires override"),
        }],
    };
    ModSandboxAttestationDeltaPatchSnapshot::build(ModSandboxAttestationDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        logical_timestamp_ticks: seq * 500,
        base_baseline_id: String::from("baseline-prod"),
        base_baseline_sequence: seq - 1,
        base_baseline_blake3_hex: hex64('2'),
        base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
        target_baseline_sequence: seq,
        target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Community,
        anchor_deltas,
        attestation_deltas: BTreeMap::new(),
        revocation_deltas,
        preflight_audit,
        notes: format!("risky patch seq {seq}"),
    })
    .expect("build risky snapshot")
}

#[test]
fn inspect_verify_strict_seq_and_formats_work_end_to_end() {
    let dir = TempDir::new("attest_delta_inspect_verify");
    let store = dir.path().join("store");
    let s1 = build_clean_snapshot(1, "patch-01");
    let s2 = build_clean_snapshot(2, "patch-02");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s2).expect("save s2");

    let out_json = dir.path().join("inspect.json");
    let inspect_out = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("inspect"),
        store.to_string_lossy().into_owned(),
        String::from("--json"),
        String::from("--out"),
        out_json.to_string_lossy().into_owned(),
    ])
    .expect("inspect json");
    let parsed = parse_json(&inspect_out);
    assert_eq!(json_str(&parsed, "integrity_status"), Some("Healthy"));
    assert_eq!(json_i64(&parsed, "history_valid_count"), Some(2));
    assert!(out_json.is_file());

    let ron_out = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("verify"),
        String::from("--store"),
        store.to_string_lossy().into_owned(),
        String::from("--strict"),
        String::from("--ron"),
    ])
    .expect("verify strict ron");
    assert!(ron_out.contains("verified: true"));

    let seq_out = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--seq"),
        String::from("1"),
        String::from("--format=json"),
    ])
    .expect("verify seq 1");
    let seq_json = parse_json(&seq_out);
    assert_eq!(json_bool(&seq_json, "verified"), Some(true));
    assert_eq!(json_i64(&seq_json, "target_seq"), Some(1));

    // Inject residual .tmp file -> non-strict passes, --strict fails with exit code 126
    fs::write(store.join("orphan.tmp"), b"partial").expect("write orphan tmp");
    let err = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--strict"),
        String::from("--json"),
    ])
    .expect_err("strict verify must fail with leftover tmp");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(matches!(
        err,
        HubError::ModSandboxAttestationDeltaPatchStoreVerifyFailed { .. }
    ));
}

#[test]
fn verify_rejects_tampered_digest_and_missing_seq_returns_128() {
    let dir = TempDir::new("attest_delta_tamper");
    let store = dir.path().join("store");
    let s1 = build_clean_snapshot(1, "patch-01");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s1).expect("save s1");

    // Missing seq -> exit code 128
    let missing_err = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--seq"),
        String::from("99"),
        String::from("--json"),
    ])
    .expect_err("missing seq must fail");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // Tamper active file notes -> exit code 126
    let active_path = store.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    fs::write(&active_path, raw.replace("clean patch seq 1", "TAMPERED"))
        .expect("write tampered active");

    let tamper_err = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--json"),
    ])
    .expect_err("tampered active must fail verify");
    assert_eq!(
        tamper_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED
    );
}

#[test]
fn diff_and_audit_gates_enforce_compliance_with_exit_code_127() {
    let dir = TempDir::new("attest_delta_diff_audit");
    let store = dir.path().join("store");
    let s1 = build_clean_snapshot(1, "patch-01");
    let s2 = build_risky_snapshot(2, "patch-02");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s2).expect("save s2");

    let diff_ok = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("diff"),
        store.to_string_lossy().into_owned(),
        String::from("--from"),
        String::from("1"),
        String::from("--to"),
        String::from("2"),
        String::from("--json"),
    ])
    .expect("diff without gates");
    let diff_json = parse_json(&diff_ok);
    assert_eq!(json_bool(&diff_json, "changed"), Some(true));
    assert_eq!(json_bool(&diff_json, "audit_regressed"), Some(true));
    assert_eq!(json_bool(&diff_json, "gate_passed"), Some(true));

    let diff_err = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("diff"),
        store.to_string_lossy().into_owned(),
        String::from("--from-seq=1"),
        String::from("--to-seq=2"),
        String::from("--fail-on-trust-tier-downgrade"),
        String::from("--fail-on-signature-policy-downgrade"),
        String::from("--fail-on-locked-change"),
        String::from("--fail-on-high-risk-revocation-removal"),
        String::from("--fail-on-audit-regression"),
        String::from("--fail-on-blocked"),
        String::from("--json"),
    ])
    .expect_err("diff gates must trigger 127");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let audit_err = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("audit"),
        store.to_string_lossy().into_owned(),
        String::from("--require-approved"),
        String::from("--fail-on-blocked"),
        String::from("--disallow-trust-tier-downgrade"),
        String::from("--disallow-signature-policy-downgrade"),
        String::from("--disallow-protected-mutation"),
        String::from("--disallow-immutable-mutation"),
        String::from("--disallow-revocation-rollback"),
        String::from("--disallow-high-risk-revocation-removal"),
        String::from("--min-trust-tier=Verified"),
        String::from("--min-signature-policy=Ed25519"),
        String::from("--max-chain-depth=4"),
        String::from("--json"),
    ])
    .expect_err("audit compliance gates must trigger 127");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
    let audit_json = parse_json(&audit_err.to_string());
    assert_eq!(json_i64(&audit_json, "history_count"), Some(2));
    assert_eq!(json_bool(&audit_json, "policy_gate_passed"), Some(false));
}

#[test]
fn prune_protects_active_snapshot_and_supports_dry_run_and_clean_tmp() {
    let dir = TempDir::new("attest_delta_prune");
    let store = dir.path().join("store");
    for seq in 1..=4 {
        let snap = build_clean_snapshot(seq, &format!("patch-0{seq}"));
        save_mod_sandbox_attestation_delta_patch_snapshot(&store, &snap).expect("save snap");
    }
    let quarantine_dir = store.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::write(quarantine_dir.join("001.corrupt"), b"bad1").expect("q1");
    fs::write(quarantine_dir.join("002.corrupt"), b"bad2").expect("q2");
    fs::write(store.join("leftover.tmp"), b"tmp").expect("tmp");

    // Dry run should not delete anything
    let dry_out = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("prune"),
        store.to_string_lossy().into_owned(),
        String::from("--max-history=1"),
        String::from("--max-quarantine=1"),
        String::from("--clean-tmp"),
        String::from("--dry-run"),
        String::from("--json"),
    ])
    .expect("prune dry run");
    let dry_json = parse_json(&dry_out);
    assert_eq!(json_bool(&dry_json, "dry_run"), Some(true));
    assert_eq!(json_i64(&dry_json, "protected_active_seq"), Some(4));
    assert!(store.join("leftover.tmp").is_file());

    // Real prune deletes oldest 3 history files, 1 quarantine file, and leftover.tmp, preserving active seq 4
    let prune_out = run_hub_args(vec![
        String::from("mod-sandbox-attestation-delta-patch-store"),
        String::from("prune"),
        store.to_string_lossy().into_owned(),
        String::from("--max-history=1"),
        String::from("--max-quarantine=1"),
        String::from("--clean-tmp"),
        String::from("--json"),
    ])
    .expect("prune real");
    let prune_json = parse_json(&prune_out);
    assert_eq!(json_i64(&prune_json, "retained_history_count"), Some(1));
    assert_eq!(json_i64(&prune_json, "retained_quarantine_count"), Some(1));
    assert!(!store.join("leftover.tmp").exists());
    let active_hist = store
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_sandbox_attestation_delta_patch_history_file_name(
            4, "patch-04",
        ));
    assert!(active_hist.is_file());
}

#[test]
fn binary_e2e_exit_codes_126_127_128_and_json_stdout() {
    let dir = TempDir::new("attest_delta_bin_e2e");
    let store = dir.path().join("store");
    let s1 = build_clean_snapshot(1, "patch-01");
    let s2 = build_risky_snapshot(2, "patch-02");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_sandbox_attestation_delta_patch_snapshot(&store, &s2).expect("save s2");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 128: missing store dir
    let out_128 = Command::new(bin)
        .args([
            "mod-sandbox-attestation-delta-patch-store",
            "inspect",
            dir.path().join("no_such_dir").to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run bin 128");
    assert_eq!(
        out_128.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );
    let stdout_128 = String::from_utf8(out_128.stdout).expect("utf8");
    let j128 = parse_json(&stdout_128);
    assert_eq!(json_str(&j128, "status"), Some("failed"));

    // 127: audit violation
    let out_127 = Command::new(bin)
        .args([
            "mod-sandbox-attestation-delta-patch-store",
            "audit",
            store.to_str().expect("utf8"),
            "--fail-on-blocked",
            "--json",
        ])
        .output()
        .expect("run bin 127");
    assert_eq!(
        out_127.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    let stdout_127 = String::from_utf8(out_127.stdout).expect("utf8");
    let j127 = parse_json(&stdout_127);
    assert_eq!(json_bool(&j127, "policy_gate_passed"), Some(false));

    // 126: strict verify failure on residual tmp
    fs::write(store.join("stale.tmp"), b"x").expect("write stale tmp");
    let out_126 = Command::new(bin)
        .args([
            "mod-sandbox-attestation-delta-patch-store",
            "verify",
            store.to_str().expect("utf8"),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run bin 126");
    assert_eq!(
        out_126.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    let stdout_126 = String::from_utf8(out_126.stdout).expect("utf8");
    let j126 = parse_json(&stdout_126);
    assert_eq!(json_bool(&j126, "verified"), Some(false));
}

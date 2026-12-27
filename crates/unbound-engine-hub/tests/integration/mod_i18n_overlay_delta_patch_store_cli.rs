//! 端到端集成测试：`unbound-engine-hub mod-i18n-overlay-delta-patch-store`（Spec #297）。
//!
//! 覆盖：
//! - 退出码 `123`/`124`/`125` 唯一性与顺序性；
//! - 5 大子操作（`inspect`、`verify`、`diff`、`audit`、`prune`）；
//! - 3 种输出格式（`text`、`json`、`ron`）及快捷开关 `--json`、`--ron`；
//! - `--out <path>` 原子写盘（无残留 `.tmp`）；
//! - 篡改摘要、未知字段、浮点数、严格模式残留文件、策略降级/契约变更/阻塞门禁与二进制退出码验证；
//! - 跨调用字节级确定性。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX, MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX,
    ModI18nOverlayDeltaAuditFinding, ModI18nOverlayDeltaAuditStatus, ModI18nOverlayDeltaOpKind,
    ModI18nOverlayDeltaPatchBuildParams, ModI18nOverlayDeltaPatchSnapshot,
    ModI18nOverlayDeltaPatchStoreAuditOptions, ModI18nOverlayDeltaPatchStoreDiffOptions,
    ModI18nOverlayDeltaPatchStoreInspectOptions, ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    ModI18nOverlayDeltaPatchStoreOutputFormat, ModI18nOverlayDeltaPatchStorePruneOptions,
    ModI18nOverlayDeltaPatchStoreVerifyOptions, ModI18nOverlayDeltaPreflightAudit,
    ModI18nOverlayEntryDelta, ModI18nOverlayLayerDelta, ModI18nOverlayLockPolicy,
    ModI18nOverlayPlaceholderContractDelta, ModI18nOverlayPolicyDelta,
    ModI18nOverlayPolicyTargetKind, audit_mod_i18n_overlay_delta_patch_store_cli,
    diff_mod_i18n_overlay_delta_patch_store_cli, inspect_mod_i18n_overlay_delta_patch_store_cli,
    mod_i18n_overlay_delta_patch_history_file_name, prune_mod_i18n_overlay_delta_patch_store_cli,
    run_hub_args, save_mod_i18n_overlay_delta_patch_snapshot,
    to_canonical_mod_i18n_overlay_delta_patch_ron, verify_mod_i18n_overlay_delta_patch_store_cli,
};

static STORE_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = STORE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_mod_i18n_overlay_patch_store_{tag}_{pid}_{seq}"
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn hex_of(seed: &str) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(seed.as_bytes());
    hash_to_hex(&h.finalize())
}

fn json_field<'a>(value: &'a ParsedJson, key: &str) -> Option<&'a ParsedJson> {
    value.as_object().ok()?.get(key)
}

fn make_clean_snapshot(seq: u64, text_suffix: &str) -> ModI18nOverlayDeltaPatchSnapshot {
    ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("i18n-overlay-clean-{seq:04}"),
        base_manifest_id: String::from("main-overlay-manifest"),
        target_manifest_id: String::from("main-overlay-manifest"),
        base_default_locale: String::from("en-US"),
        target_default_locale: String::from("en-US"),
        base_manifest_blake3_hex: hex_of("base-manifest"),
        target_manifest_blake3_hex: hex_of(&format!("target-clean-{seq}-{text_suffix}")),
        layer_deltas: vec![ModI18nOverlayLayerDelta {
            mod_id: String::from("mod.community-zh"),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_priority: None,
            target_priority: Some(20),
            base_notes: None,
            target_notes: Some(String::from("Community zh-CN overlay")),
        }],
        entry_deltas: vec![ModI18nOverlayEntryDelta {
            mod_id: String::from("mod.community-zh"),
            locale: String::from("zh-CN"),
            message_key: String::from("ui.hud.greeting"),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_text: None,
            target_text: Some(format!("Hello {{player}} ({text_suffix})")),
        }],
        policy_deltas: vec![ModI18nOverlayPolicyDelta {
            target_kind: ModI18nOverlayPolicyTargetKind::Namespace,
            target: String::from("ui.legal"),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_policy: None,
            target_policy: Some(ModI18nOverlayLockPolicy::Protected),
        }],
        contract_deltas: Vec::new(),
        preflight_audit: ModI18nOverlayDeltaPreflightAudit::default(),
        tags: BTreeSet::from([String::from("spec-297")]),
        metadata: BTreeMap::from([(String::from("track"), String::from("hub"))]),
    })
    .expect("build clean snapshot")
}

fn make_risky_snapshot(
    seq: u64,
    status: ModI18nOverlayDeltaAuditStatus,
) -> ModI18nOverlayDeltaPatchSnapshot {
    let finding = ModI18nOverlayDeltaAuditFinding {
        code: String::from("POLICY_DOWNGRADE"),
        severity: status,
        target_key: String::from("Namespace:ui.legal"),
        detail: String::from("downgraded Immutable lock to Unlocked"),
    };
    ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("i18n-overlay-risky-{seq:04}"),
        base_manifest_id: String::from("main-overlay-manifest"),
        target_manifest_id: String::from("main-overlay-manifest-v2"),
        base_default_locale: String::from("en-US"),
        target_default_locale: String::from("zh-CN"),
        base_manifest_blake3_hex: hex_of("base-manifest"),
        target_manifest_blake3_hex: hex_of(&format!("target-risky-{seq}")),
        layer_deltas: Vec::new(),
        entry_deltas: Vec::new(),
        policy_deltas: vec![ModI18nOverlayPolicyDelta {
            target_kind: ModI18nOverlayPolicyTargetKind::Namespace,
            target: String::from("ui.legal"),
            op: ModI18nOverlayDeltaOpKind::Modify,
            base_policy: Some(ModI18nOverlayLockPolicy::Immutable),
            target_policy: Some(ModI18nOverlayLockPolicy::Unlocked),
        }],
        contract_deltas: vec![ModI18nOverlayPlaceholderContractDelta {
            message_key: String::from("ui.hud.greeting"),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_placeholders: None,
            target_placeholders: Some(BTreeSet::from([String::from("player")])),
        }],
        preflight_audit: ModI18nOverlayDeltaPreflightAudit {
            status,
            findings: vec![finding],
        },
        tags: BTreeSet::from([String::from("risky")]),
        metadata: BTreeMap::new(),
    })
    .expect("build risky snapshot")
}

fn assert_no_tmp_files_in(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("read dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX),
            "unexpected leftover temp file: {name}"
        );
    }
}

#[test]
fn mod_i18n_overlay_delta_patch_store_exit_codes_are_unique_and_sequential() {
    assert_eq!(EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED, 123);
    assert_eq!(EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION, 124);
    assert_eq!(
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        125
    );
    assert_eq!(
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR + 1
    );
}

#[test]
fn mod_i18n_overlay_delta_patch_store_inspect_verify_and_strict_mode() {
    let dir = temp_store_dir("inspect_verify");
    let s1 = make_clean_snapshot(1, "v1");
    let s2 = make_clean_snapshot(2, "v2");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s1).expect("save s1");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s2).expect("save s2");

    let inspect_report = inspect_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("inspect ok");
    assert_eq!(
        inspect_report.active_status,
        ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok
    );
    assert_eq!(
        inspect_report.backup_status,
        ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok
    );
    assert_eq!(inspect_report.history_items.len(), 2);
    assert_eq!(
        inspect_report
            .active_summary
            .as_ref()
            .map(|s| s.snapshot_seq),
        Some(2)
    );

    let verify_ok = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("strict verify ok");
    assert!(verify_ok.passed);
    assert_eq!(verify_ok.issues.len(), 0);

    // 注入残留 .tmp 与隔离文件，验证非严格通过、严格模式返回 123
    fs::write(
        dir.join(format!(
            "leftover{MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX}"
        )),
        b"partial",
    )
    .expect("write tmp");
    fs::write(
        dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join(format!(
                "bad_001{MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
        b"corrupt",
    )
    .expect("write quarantine");

    let verify_nonstrict = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect("non-strict verify ok");
    assert!(verify_nonstrict.passed);

    let strict_err = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("strict verify must fail");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mod_i18n_overlay_delta_patch_store_verify_rejects_tamper_unknown_field_and_float() {
    let dir = temp_store_dir("tamper");
    let s1 = make_clean_snapshot(1, "v1");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s1).expect("save s1");

    let active_path = dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    let canonical = to_canonical_mod_i18n_overlay_delta_patch_ron(&s1).expect("encode ron");

    // 1. 摘要篡改
    let tampered = canonical.replacen("Hello {player} (v1)", "Hello {player} (HACK)", 1);
    fs::write(&active_path, &tampered).expect("write tampered");
    let err = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("tampered must fail");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // 2. 未知字段
    let with_unknown = canonical.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 123,",
        1,
    );
    fs::write(&active_path, &with_unknown).expect("write unknown");
    let err_u = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect_err("unknown field must fail");
    assert_eq!(
        err_u.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // 3. 浮点数禁止
    let with_float = canonical.replacen(
        "target_priority: Some(20)",
        "target_priority: Some(20.5)",
        1,
    );
    fs::write(&active_path, &with_float).expect("write float");
    let err_f = verify_mod_i18n_overlay_delta_patch_store_cli(
        &ModI18nOverlayDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Ron,
            out_path: None,
        },
    )
    .expect_err("float must fail");
    assert_eq!(
        err_f.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mod_i18n_overlay_delta_patch_store_diff_and_audit_gates() {
    let dir = temp_store_dir("diff_audit");
    let s1 = make_clean_snapshot(1, "v1");
    let s2 = make_risky_snapshot(2, ModI18nOverlayDeltaAuditStatus::Blocked);
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s1).expect("save s1");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s2).expect("save s2");

    // diff 默认无门禁通过
    let diff_ok =
        diff_mod_i18n_overlay_delta_patch_store_cli(&ModI18nOverlayDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_removed: false,
            fail_on_policy_downgrade: false,
            fail_on_contract_change: false,
            fail_on_audit_regression: false,
            fail_on_blocked: false,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("diff ok");
    assert!(diff_ok.passed);
    assert!(!diff_ok.diff.is_empty());
    assert_eq!(diff_ok.to_policy_downgrades, 1);

    // diff 门禁全部触发返回 124
    let diff_err =
        diff_mod_i18n_overlay_delta_patch_store_cli(&ModI18nOverlayDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: true,
            fail_on_removed: true,
            fail_on_policy_downgrade: true,
            fail_on_contract_change: true,
            fail_on_audit_regression: true,
            fail_on_blocked: true,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("diff gate must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // audit 门禁触发返回 124
    let audit_err =
        audit_mod_i18n_overlay_delta_patch_store_cli(&ModI18nOverlayDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: true,
            disallow_policy_downgrade: true,
            disallow_contract_change: true,
            disallow_manifest_id_change: true,
            disallow_default_locale_change: true,
            max_findings: Some(0),
            max_total_deltas: Some(1),
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("audit must fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mod_i18n_overlay_delta_patch_store_prune_protects_active_and_supports_dry_run() {
    let dir = temp_store_dir("prune");
    for seq in 1..=4 {
        let snap = make_clean_snapshot(seq, &format!("v{seq}"));
        save_mod_i18n_overlay_delta_patch_snapshot(&dir, &snap).expect("save snap");
    }
    let q_dir = dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::write(
        q_dir.join(format!(
            "q1{MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX}"
        )),
        b"x",
    )
    .expect("q1");
    fs::write(
        q_dir.join(format!(
            "q2{MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX}"
        )),
        b"y",
    )
    .expect("q2");
    fs::write(
        dir.join(format!("junk{MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX}")),
        b"tmp",
    )
    .expect("tmp");

    // dry-run 不删盘
    let dry =
        prune_mod_i18n_overlay_delta_patch_store_cli(&ModI18nOverlayDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry run ok");
    assert_eq!(dry.pruned_history_files.len(), 2);
    assert_eq!(dry.pruned_quarantine_files.len(), 1);
    assert_eq!(dry.cleaned_tmp_files.len(), 1);
    assert!(
        dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_i18n_overlay_delta_patch_history_file_name(1))
            .is_file()
    );

    // 真实裁剪
    let applied =
        prune_mod_i18n_overlay_delta_patch_store_cli(&ModI18nOverlayDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: ModI18nOverlayDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("prune ok");
    assert_eq!(applied.protected_active_seq, Some(4));
    assert_eq!(applied.remaining_history_count, 2);
    assert_eq!(applied.remaining_quarantine_count, 1);
    assert!(
        !dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_i18n_overlay_delta_patch_history_file_name(1))
            .exists()
    );
    assert!(
        dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_i18n_overlay_delta_patch_history_file_name(4))
            .is_file()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mod_i18n_overlay_delta_patch_store_hub_dispatch_and_out_file_formats() {
    let dir = temp_store_dir("dispatch_formats");
    let out_dir = temp_store_dir("dispatch_out");
    let s1 = make_clean_snapshot(1, "v1");
    let s2 = make_clean_snapshot(2, "v2");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s1).expect("save s1");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s2).expect("save s2");

    let store_str = dir.to_string_lossy().into_owned();
    let json_out = out_dir.join("inspect.json");
    let ron_out = out_dir.join("verify.ron");
    let text_out = out_dir.join("diff.txt");

    let out_json_1 = run_hub_args(vec![
        String::from("mod-i18n-overlay-delta-patch-store"),
        String::from("inspect"),
        String::from("--store"),
        store_str.clone(),
        String::from("--json"),
        String::from("--out"),
        json_out.to_string_lossy().into_owned(),
    ])
    .expect("inspect json 1");
    let out_json_2 = run_hub_args(vec![
        String::from("mod-i18n-overlay-delta-patch-store"),
        String::from("inspect"),
        store_str.clone(),
        String::from("--format"),
        String::from("json"),
    ])
    .expect("inspect json 2");
    assert_eq!(
        out_json_1, out_json_2,
        "JSON output must be byte-deterministic"
    );
    let disk_json = fs::read_to_string(&json_out).expect("read json out");
    assert_eq!(disk_json.trim_end_matches('\n'), out_json_1);
    let parsed = ParsedJson::parse(&out_json_1).expect("parse inspect json");
    assert_eq!(
        json_field(&parsed, "status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );

    let out_ron = run_hub_args(vec![
        String::from("mod-i18n-overlay-delta-patch-store"),
        String::from("verify"),
        store_str.clone(),
        String::from("--ron"),
        String::from("--out"),
        ron_out.to_string_lossy().into_owned(),
    ])
    .expect("verify ron");
    assert!(out_ron.contains("passed: true"));
    let disk_ron = fs::read_to_string(&ron_out).expect("read ron out");
    assert_eq!(disk_ron.trim_end_matches('\n'), out_ron);

    let out_text = run_hub_args(vec![
        String::from("mod-i18n-overlay-delta-patch-store"),
        String::from("diff"),
        store_str,
        String::from("--from"),
        String::from("1"),
        String::from("--to"),
        String::from("2"),
        String::from("--format=text"),
        String::from("--out"),
        text_out.to_string_lossy().into_owned(),
    ])
    .expect("diff text");
    assert!(out_text.contains("mod-i18n-overlay-delta-patch-store diff: passed"));
    let disk_text = fs::read_to_string(&text_out).expect("read text out");
    assert_eq!(disk_text.trim_end_matches('\n'), out_text);

    assert_no_tmp_files_in(&out_dir);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn mod_i18n_overlay_delta_patch_store_binary_exit_codes_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let dir = temp_store_dir("bin_exit_codes");
    let s1 = make_clean_snapshot(1, "v1");
    let s2 = make_risky_snapshot(2, ModI18nOverlayDeltaAuditStatus::Blocked);
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s1).expect("save s1");
    save_mod_i18n_overlay_delta_patch_snapshot(&dir, &s2).expect("save s2");
    let store_str = dir.to_string_lossy().into_owned();

    // 0: verify 成功
    let ok = Command::new(bin)
        .args([
            "mod-i18n-overlay-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run verify");
    assert_eq!(ok.status.code(), Some(0));

    // 124: audit --fail-on-blocked 违规
    let audit_fail = Command::new(bin)
        .args([
            "mod-i18n-overlay-delta-patch-store",
            "audit",
            &store_str,
            "--fail-on-blocked",
            "--json",
        ])
        .output()
        .expect("run audit");
    assert_eq!(
        audit_fail.status.code(),
        Some(i32::from(
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    let audit_stdout = String::from_utf8(audit_fail.stdout).expect("utf8");
    let audit_json = ParsedJson::parse(audit_stdout.trim()).expect("parse audit json");
    assert_eq!(
        json_field(&audit_json, "exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    assert_eq!(
        json_field(&audit_json, "error_code").and_then(|v| v.as_str().ok()),
        Some("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION")
    );

    // 125: 缺失目录
    let missing_dir = dir.join("does_not_exist");
    let missing = Command::new(bin)
        .args([
            "mod-i18n-overlay-delta-patch-store",
            "inspect",
            &missing_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run missing");
    assert_eq!(
        missing.status.code(),
        Some(i32::from(
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );
    let missing_stdout = String::from_utf8(missing.stdout).expect("utf8");
    let missing_json = ParsedJson::parse(missing_stdout.trim()).expect("parse missing json");
    assert_eq!(
        json_field(&missing_json, "error_code").and_then(|v| v.as_str().ok()),
        Some("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIR_NOT_FOUND")
    );

    // 123: 篡改活跃快照后 verify 失败
    let active_path = dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, b"(corrupted: 1.5)").expect("corrupt active");
    let verify_fail = Command::new(bin)
        .args([
            "mod-i18n-overlay-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run verify fail");
    assert_eq!(
        verify_fail.status.code(),
        Some(i32::from(
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    let verify_stdout = String::from_utf8(verify_fail.stdout).expect("utf8");
    let verify_json = ParsedJson::parse(verify_stdout.trim()).expect("parse verify json");
    assert_eq!(
        json_field(&verify_json, "error_code").and_then(|v| v.as_str().ok()),
        Some("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED")
    );

    let _ = fs::remove_dir_all(&dir);
}

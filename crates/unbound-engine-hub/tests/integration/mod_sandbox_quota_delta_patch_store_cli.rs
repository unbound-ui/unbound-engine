use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX, ModSandboxQuotaDeltaAuditFinding,
    ModSandboxQuotaDeltaAuditStatus, ModSandboxQuotaDeltaOpKind,
    ModSandboxQuotaDeltaPatchBuildParams, ModSandboxQuotaDeltaPatchSnapshot,
    ModSandboxQuotaDeltaPatchStoreAuditOptions, ModSandboxQuotaDeltaPatchStoreDiffOptions,
    ModSandboxQuotaDeltaPatchStoreInspectOptions, ModSandboxQuotaDeltaPatchStoreIntegrityStatus,
    ModSandboxQuotaDeltaPatchStoreOutputFormat, ModSandboxQuotaDeltaPatchStorePruneOptions,
    ModSandboxQuotaDeltaPatchStoreVerifyOptions, ModSandboxQuotaEntry, ModSandboxQuotaEntryDelta,
    ModSandboxQuotaLimits, ModSandboxQuotaLockPolicy, ModSandboxQuotaTier,
    audit_mod_sandbox_quota_delta_patch_store_cli, diff_mod_sandbox_quota_delta_patch_store_cli,
    inspect_mod_sandbox_quota_delta_patch_store_cli,
    mod_sandbox_quota_delta_patch_history_file_name, prune_mod_sandbox_quota_delta_patch_store_cli,
    run_hub_args, save_mod_sandbox_quota_delta_patch_snapshot,
    verify_mod_sandbox_quota_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_mod_sandbox_quota_delta_patch_store_it_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn hex_of(seed: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(seed.as_bytes());
    hash_to_hex(&hasher.finalize())
}

fn json_field<'a>(value: &'a ParsedJson, key: &str) -> Option<&'a ParsedJson> {
    value.as_object().ok().and_then(|obj| obj.get(key))
}

fn make_entry(
    mod_id: &str,
    tier: ModSandboxQuotaTier,
    limits: ModSandboxQuotaLimits,
    lock_policy: ModSandboxQuotaLockPolicy,
    allowed_mount_domains: &[&str],
    denied_extensions: &[&str],
) -> ModSandboxQuotaEntry {
    ModSandboxQuotaEntry::new(
        mod_id,
        tier,
        limits,
        lock_policy,
        allowed_mount_domains
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        denied_extensions.iter().map(|s| (*s).to_owned()).collect(),
        "integration test",
    )
    .expect("valid mod sandbox quota entry")
}

fn make_clean_snapshot(seq: u64, memory_mib: u64) -> ModSandboxQuotaDeltaPatchSnapshot {
    let mut limits = ModSandboxQuotaLimits::strict_preset();
    limits.max_memory_bytes = memory_mib * 1024 * 1024;
    let entry = make_entry(
        "gameplay.combat_hud",
        ModSandboxQuotaTier::Standard,
        limits,
        ModSandboxQuotaLockPolicy::Unlocked,
        &["assets", "locales"],
        &["dll", "exe"],
    );
    let delta = ModSandboxQuotaEntryDelta::new(
        "gameplay.combat_hud",
        ModSandboxQuotaDeltaOpKind::Add,
        None,
        Some(entry),
    )
    .expect("valid clean delta");

    ModSandboxQuotaDeltaPatchSnapshot::build(ModSandboxQuotaDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("quota-patch-v{seq}"),
        base_profile_id: String::from("default-sandbox"),
        target_profile_id: String::from("default-sandbox"),
        base_catalog_blake3_hex: hex_of(&format!("quota-base-{seq}")),
        target_catalog_blake3_hex: hex_of(&format!("quota-target-{seq}")),
        quota_deltas: vec![delta],
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::from([String::from("spec-293")]),
        metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
    })
    .expect("build clean quota snapshot")
}

fn make_risky_snapshot(
    seq: u64,
    include_removed: bool,
    include_privilege_escalation: bool,
    include_locked_mutation: bool,
    blocked: bool,
    profile_change: bool,
) -> ModSandboxQuotaDeltaPatchSnapshot {
    let mut deltas = Vec::new();

    if include_privilege_escalation {
        let base_limits = ModSandboxQuotaLimits::strict_preset();
        let mut escalated_limits = ModSandboxQuotaLimits::standard_preset();
        escalated_limits.max_memory_bytes = 512 * 1024 * 1024;
        escalated_limits.require_content_digest = false;
        let base = make_entry(
            "community.shader_pack",
            ModSandboxQuotaTier::Standard,
            base_limits,
            ModSandboxQuotaLockPolicy::Unlocked,
            &["assets"],
            &["dll", "exe"],
        );
        let target = make_entry(
            "community.shader_pack",
            ModSandboxQuotaTier::Elevated,
            escalated_limits,
            ModSandboxQuotaLockPolicy::Unlocked,
            &["assets", "scripts"],
            &["dll"],
        );
        deltas.push(
            ModSandboxQuotaEntryDelta::new(
                "community.shader_pack",
                ModSandboxQuotaDeltaOpKind::Modify,
                Some(base),
                Some(target),
            )
            .expect("privilege escalation delta"),
        );
    }

    if include_locked_mutation {
        let base = make_entry(
            "core.anti_cheat",
            ModSandboxQuotaTier::Strict,
            ModSandboxQuotaLimits::strict_preset(),
            ModSandboxQuotaLockPolicy::Immutable,
            &["assets"],
            &["dll", "exe", "so"],
        );
        let mut target_limits = ModSandboxQuotaLimits::strict_preset();
        target_limits.max_file_handles = 16;
        let target = make_entry(
            "core.anti_cheat",
            ModSandboxQuotaTier::Strict,
            target_limits,
            ModSandboxQuotaLockPolicy::Immutable,
            &["assets"],
            &["dll", "exe", "so"],
        );
        deltas.push(
            ModSandboxQuotaEntryDelta::new(
                "core.anti_cheat",
                ModSandboxQuotaDeltaOpKind::Modify,
                Some(base),
                Some(target),
            )
            .expect("locked mutation delta"),
        );
    }

    if include_removed {
        let base = make_entry(
            "legacy.telemetry",
            ModSandboxQuotaTier::Strict,
            ModSandboxQuotaLimits::strict_preset(),
            ModSandboxQuotaLockPolicy::Unlocked,
            &["logs"],
            &["exe"],
        );
        deltas.push(
            ModSandboxQuotaEntryDelta::new(
                "legacy.telemetry",
                ModSandboxQuotaDeltaOpKind::Remove,
                Some(base),
                None,
            )
            .expect("remove delta"),
        );
    }

    if deltas.is_empty() {
        let entry = make_entry(
            "gameplay.ui_skin",
            ModSandboxQuotaTier::Standard,
            ModSandboxQuotaLimits::strict_preset(),
            ModSandboxQuotaLockPolicy::Unlocked,
            &["assets"],
            &["exe"],
        );
        deltas.push(
            ModSandboxQuotaEntryDelta::new(
                "gameplay.ui_skin",
                ModSandboxQuotaDeltaOpKind::Add,
                None,
                Some(entry),
            )
            .expect("fallback add delta"),
        );
    }

    let extra_audit_findings = if blocked {
        vec![ModSandboxQuotaDeltaAuditFinding {
            code: String::from("QUOTA_POLICY_HARD_BLOCK"),
            severity: ModSandboxQuotaDeltaAuditStatus::Blocked,
            target_mod_id: String::from("community.shader_pack"),
            detail: String::from("policy explicitly blocks unsigned shader quota expansion"),
        }]
    } else {
        Vec::new()
    };

    ModSandboxQuotaDeltaPatchSnapshot::build(ModSandboxQuotaDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("quota-risky-v{seq}"),
        base_profile_id: String::from("default-sandbox"),
        target_profile_id: if profile_change {
            String::from("tournament-sandbox")
        } else {
            String::from("default-sandbox")
        },
        base_catalog_blake3_hex: hex_of(&format!("risky-base-{seq}")),
        target_catalog_blake3_hex: hex_of(&format!("risky-target-{seq}")),
        quota_deltas: deltas,
        extra_audit_findings,
        tags: BTreeSet::from([String::from("spec-293"), String::from("risky")]),
        metadata: BTreeMap::from([(String::from("channel"), String::from("canary"))]),
    })
    .expect("build risky quota snapshot")
}

#[test]
fn mod_sandbox_quota_delta_patch_store_exit_codes_are_unique_and_sequential() {
    assert_eq!(EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED, 120);
    assert_eq!(
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        121
    );
    assert_eq!(
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        122
    );

    let codes = [
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    ];
    let unique: BTreeSet<u8> = codes.into_iter().collect();
    assert_eq!(unique.len(), codes.len());
}

#[test]
fn mod_sandbox_quota_delta_patch_store_inspect_verify_and_strict_mode() {
    let store_dir = temp_store_dir("inspect_verify");
    let snap1 = make_clean_snapshot(1, 64);
    let snap2 = make_clean_snapshot(2, 96);
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap1).expect("save snap1");
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap2).expect("save snap2");

    let (inspect, inspect_rendered) = inspect_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreInspectOptions {
            store_dir: store_dir.clone(),
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("inspect store");
    let inspect_json = ParsedJson::parse(&inspect_rendered).expect("valid inspect json");
    assert_eq!(
        json_field(&inspect_json, "schema_version").and_then(|v| v.as_u64().ok()),
        Some(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION)
    );
    assert_eq!(
        inspect.integrity_status,
        ModSandboxQuotaDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );
    assert_eq!(inspect.valid_history_count, 2);
    assert!(inspect.backup_present);

    let (verify, _) = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: true,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("verify healthy store");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);

    // 验证 --seq 指定单个历史快照
    let (verify_seq1, _) = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: Some(1),
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect("verify seq 1");
    assert!(verify_seq1.verified);
    assert_eq!(verify_seq1.checks.len(), 1);
    assert_eq!(verify_seq1.checks[0].snapshot_seq, Some(1));

    // 注入残留 .tmp 与隔离文件，非严格模式通过，严格模式必须以退出码 120 失败
    let leftover_tmp = store_dir.join(format!(
        "orphan_write{MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&leftover_tmp, "partial").expect("write leftover tmp");
    let quarantine_dir = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine");
    fs::write(
        quarantine_dir.join(format!(
            "corrupted_0001{MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX}"
        )),
        "bad",
    )
    .expect("write quarantine file");

    let (verify_relaxed, _) = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("relaxed verify");
    assert!(verify_relaxed.verified);
    assert_eq!(verify_relaxed.leftover_tmp_files.len(), 1);
    assert_eq!(verify_relaxed.quarantine_files.len(), 1);

    let err_strict = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: true,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("strict verify must fail on residual tmp/quarantine");
    assert_eq!(
        err_strict.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn mod_sandbox_quota_delta_patch_store_verify_rejects_tamper_unknown_field_and_float() {
    let store_dir = temp_store_dir("verify_corrupt");
    let snap = make_clean_snapshot(1, 64);
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap).expect("save snap");

    let active_path = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let original = fs::read_to_string(&active_path).expect("read active");

    // 1. 篡改 payload 字段但不更新摘要 -> exit 120
    let tampered = original.replace("default-sandbox", "tampered-sandbox");
    fs::write(&active_path, &tampered).expect("write tampered");
    let err_tamper = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("tampered digest must fail verify");
    assert_eq!(
        err_tamper.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // 2. 注入未知字段 -> exit 120
    let with_unknown = original.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_unknown_field: 42,",
        1,
    );
    fs::write(&active_path, &with_unknown).expect("write unknown field");
    let err_unknown = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect_err("unknown field must fail verify");
    assert_eq!(
        err_unknown.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(
        err_unknown
            .to_string()
            .contains("unknown field `rogue_unknown_field`")
    );

    // 3. 注入浮点字面量 -> exit 120
    let with_float = original.replacen(
        "warning_threshold_bps: 7500,",
        "warning_threshold_bps: 7500.5,",
        1,
    );
    fs::write(&active_path, &with_float).expect("write float");
    let err_float = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("float literal must fail verify");
    assert_eq!(
        err_float.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // 4. 注入非法硬上限越界（> 4 GiB）-> exit 120
    let with_overflow = original.replacen(
        "max_memory_bytes: 67108864,",
        "max_memory_bytes: 999999999999,",
        1,
    );
    fs::write(&active_path, &with_overflow).expect("write overflow");
    let err_overflow = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            target_seq: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("hard ceiling overflow must fail verify");
    assert_eq!(
        err_overflow.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn mod_sandbox_quota_delta_patch_store_diff_and_audit_gates() {
    let store_dir = temp_store_dir("diff_audit");
    let snap1 = make_clean_snapshot(1, 64);
    let snap2 = make_risky_snapshot(2, true, true, true, true, true);
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap1).expect("save snap1");
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap2).expect("save snap2");

    // 1. 无门禁约束 diff 成功并返回结构化差异统计
    let (diff_ok, _) =
        diff_mod_sandbox_quota_delta_patch_store_cli(&ModSandboxQuotaDeltaPatchStoreDiffOptions {
            store_dir: store_dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_removed: false,
            fail_on_privilege_escalation: false,
            fail_on_locked_change: false,
            fail_on_audit_regression: false,
            fail_on_blocked: false,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("unconstrained diff ok");
    assert!(diff_ok.changed);
    assert!(diff_ok.removed_change_count >= 1);
    assert!(diff_ok.privilege_escalation_count >= 1);
    assert!(diff_ok.locked_change_count >= 1);
    assert!(diff_ok.audit_regressed);
    assert!(diff_ok.gate_passed);

    // 2. 开启全部差异门禁 -> exit 121
    let diff_err =
        diff_mod_sandbox_quota_delta_patch_store_cli(&ModSandboxQuotaDeltaPatchStoreDiffOptions {
            store_dir: store_dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: true,
            fail_on_removed: true,
            fail_on_privilege_escalation: true,
            fail_on_locked_change: true,
            fail_on_audit_regression: true,
            fail_on_blocked: true,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("constrained diff must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 3. 无门禁约束 audit 返回完整跃迁和状态
    let (audit_ok, _) = audit_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreAuditOptions {
            store_dir: store_dir.clone(),
            require_clean: false,
            fail_on_blocked: false,
            fail_on_warnings: false,
            disallow_privilege_escalation: false,
            disallow_locked_change: false,
            disallow_profile_id_change: false,
            disallow_elevated_tier: false,
            require_content_digest: false,
            max_findings: None,
            max_memory_bytes: None,
            max_cpu_budget_us: None,
            max_frame_slice_us: None,
            max_file_handles: None,
            max_asset_cache_bytes: None,
            max_rate_ops_per_sec: None,
            max_warning_threshold_bps: None,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("unconstrained audit ok");
    assert_eq!(audit_ok.active_summary.snapshot_seq, 2);
    assert_eq!(
        audit_ok.active_summary.audit_status,
        ModSandboxQuotaDeltaAuditStatus::Blocked
    );
    assert_eq!(audit_ok.transitions.len(), 1);
    assert!(audit_ok.transitions[0].audit_regressed);

    // 4. 开启全部合规审计门禁 -> exit 121
    let audit_err = audit_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreAuditOptions {
            store_dir: store_dir.clone(),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: true,
            disallow_privilege_escalation: true,
            disallow_locked_change: true,
            disallow_profile_id_change: true,
            disallow_elevated_tier: true,
            require_content_digest: true,
            max_findings: Some(0),
            max_memory_bytes: Some(128 * 1024 * 1024),
            max_cpu_budget_us: Some(40_000),
            max_frame_slice_us: Some(2_500),
            max_file_handles: Some(64),
            max_asset_cache_bytes: Some(64 * 1024 * 1024),
            max_rate_ops_per_sec: Some(2_000),
            max_warning_threshold_bps: Some(7_000),
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("constrained audit must fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn mod_sandbox_quota_delta_patch_store_prune_protects_active_and_supports_dry_run() {
    let store_dir = temp_store_dir("prune");
    for seq in 1..=4 {
        let snap = make_clean_snapshot(seq, 64 + seq * 8);
        save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap).expect("save snap");
    }

    let quarantine_dir = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine");
    for idx in 1..=3 {
        fs::write(
            quarantine_dir.join(format!(
                "bad_{idx:04}{MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "corrupted",
        )
        .expect("write quarantine");
    }
    let tmp_file = store_dir.join(format!(
        "stale_write{MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&tmp_file, "partial").expect("write tmp");

    // 1. --dry-run 只预览不删除
    let (dry, _) = prune_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStorePruneOptions {
            store_dir: store_dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("dry-run prune");
    assert!(dry.dry_run);
    assert_eq!(dry.pruned_history_files.len(), 2);
    assert_eq!(dry.pruned_quarantine_files.len(), 2);
    assert_eq!(dry.cleaned_tmp_files.len(), 1);
    assert!(tmp_file.exists());

    // 2. 实际修剪并校验活跃快照始终保留
    let (applied, _) = prune_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStorePruneOptions {
            store_dir: store_dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron,
            out_path: None,
        },
    )
    .expect("apply prune");
    assert!(!applied.dry_run);
    assert_eq!(applied.retained_history_count, 2);
    assert_eq!(applied.retained_quarantine_count, 1);
    assert!(!tmp_file.exists());
    assert!(
        store_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME)
            .exists()
    );
    assert!(
        store_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_sandbox_quota_delta_patch_history_file_name(4))
            .exists()
    );

    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn mod_sandbox_quota_delta_patch_store_hub_dispatch_and_out_file_formats() {
    let store_dir = temp_store_dir("dispatch_out");
    let snap = make_clean_snapshot(1, 64);
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap).expect("save snap");

    let json_out = store_dir.join("inspect_report.json");
    let ron_out = store_dir.join("verify_report.ron");

    let inspect_stdout = run_hub_args(vec![
        String::from("mod-sandbox-quota-delta-patch-store"),
        String::from("inspect"),
        store_dir.display().to_string(),
        String::from("--json"),
        String::from("--out"),
        json_out.display().to_string(),
    ])
    .expect("run_hub_args inspect --json --out");

    let parsed = ParsedJson::parse(&inspect_stdout).expect("valid inspect json");
    assert_eq!(
        json_field(&parsed, "command").and_then(|v| v.as_str().ok()),
        Some("mod-sandbox-quota-delta-patch-store")
    );
    assert_eq!(
        json_field(&parsed, "action").and_then(|v| v.as_str().ok()),
        Some("inspect")
    );
    let json_out_text = fs::read_to_string(&json_out).expect("read json out");
    assert!(json_out_text.ends_with('\n'));
    assert_eq!(json_out_text.trim_end(), inspect_stdout.trim_end());

    let verify_stdout = run_hub_args(vec![
        String::from("mod-sandbox-quota-delta-patch-store"),
        String::from("verify"),
        String::from("--store"),
        store_dir.display().to_string(),
        String::from("--ron"),
        String::from("--out"),
        ron_out.display().to_string(),
    ])
    .expect("run_hub_args verify --ron --out");
    assert!(verify_stdout.contains("verified: true"));
    let ron_out_text = fs::read_to_string(&ron_out).expect("read ron out");
    assert!(ron_out_text.ends_with('\n'));
    assert_eq!(ron_out_text.trim_end(), verify_stdout.trim_end());

    let _ = fs::remove_dir_all(&store_dir);
}

#[test]
fn mod_sandbox_quota_delta_patch_store_binary_exit_codes_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let store_dir = temp_store_dir("bin_e2e");
    let snap1 = make_clean_snapshot(1, 64);
    let snap2 = make_risky_snapshot(2, false, true, false, false, false);
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap1).expect("save snap1");
    save_mod_sandbox_quota_delta_patch_snapshot(&store_dir, &snap2).expect("save snap2");

    // 1. 正常 inspect -> exit 0
    let ok_out = Command::new(bin)
        .args([
            "mod-sandbox-quota-delta-patch-store",
            "inspect",
            store_dir.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn hub inspect");
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json =
        ParsedJson::parse(&String::from_utf8_lossy(&ok_out.stdout)).expect("valid ok json");
    assert_eq!(
        json_field(&ok_json, "integrity_status").and_then(|v| v.as_str().ok()),
        Some("healthy")
    );

    // 2. audit 违规 (--disallow-privilege-escalation) -> exit 121
    let audit_out = Command::new(bin)
        .args([
            "mod-sandbox-quota-delta-patch-store",
            "audit",
            store_dir.to_str().expect("utf8 path"),
            "--disallow-privilege-escalation",
            "--json",
        ])
        .output()
        .expect("spawn hub audit");
    assert_eq!(
        audit_out.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    let audit_json =
        ParsedJson::parse(&String::from_utf8_lossy(&audit_out.stdout)).expect("valid audit json");
    assert_eq!(
        json_field(&audit_json, "policy_gate_passed").and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    // 3. 缺失 seq 的 diff -> exit 122
    let missing_out = Command::new(bin)
        .args([
            "mod-sandbox-quota-delta-patch-store",
            "diff",
            store_dir.to_str().expect("utf8 path"),
            "--from-seq",
            "1",
            "--to-seq",
            "999",
            "--json",
        ])
        .output()
        .expect("spawn hub diff missing seq");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    // 4. 篡改活跃快照后 verify -> exit 120
    let active_path = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let original = fs::read_to_string(&active_path).expect("read active");
    fs::write(
        &active_path,
        original.replace("default-sandbox", "corrupted"),
    )
    .expect("tamper active");
    let verify_out = Command::new(bin)
        .args([
            "mod-sandbox-quota-delta-patch-store",
            "verify",
            store_dir.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn hub verify tampered");
    assert_eq!(
        verify_out.status.code(),
        Some(i32::from(
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    let verify_json =
        ParsedJson::parse(&String::from_utf8_lossy(&verify_out.stdout)).expect("valid verify json");
    assert_eq!(
        json_field(&verify_json, "verified").and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    let _ = fs::remove_dir_all(&store_dir);
}

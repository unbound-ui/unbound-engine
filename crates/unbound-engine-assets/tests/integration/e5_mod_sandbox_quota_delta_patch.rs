use unbound_engine_assets::{
    MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION, ModSandboxQuotaDeltaDiagnosticCode,
    ModSandboxQuotaDeltaError, ModSandboxQuotaDeltaPatch, ModSandboxQuotaDeltaPreflightOptions,
    ModSandboxQuotaDeltaRollbackPlan, ModSandboxQuotaDeltaSafetyCeiling, ModSandboxQuotaPolicy,
    ModSandboxQuotaPreset, ModSandboxQuotaScalarDelta, ModSandboxQuotaScalarField,
    ModSandboxQuotaSetEntryDelta, ModSandboxQuotaSetField, ModSandboxQuotaSetOpKind,
    apply_mod_sandbox_quota_delta, apply_mod_sandbox_quota_delta_cloned_with_options,
    apply_mod_sandbox_quota_delta_rollback, apply_mod_sandbox_quota_delta_with_options,
    diagnose_mod_sandbox_quota_delta, diagnose_mod_sandbox_quota_delta_with_options,
    plan_mod_sandbox_quota_delta, verify_mod_sandbox_quota_delta,
    verify_mod_sandbox_quota_delta_with_options,
};

fn build_target_from_strict() -> ModSandboxQuotaPolicy {
    let mut target = ModSandboxQuotaPolicy::strict();
    target.preset = ModSandboxQuotaPreset::Custom;
    target.max_file_count = 1_024;
    target.max_total_bytes = 128 * 1024 * 1024;
    target.max_single_file_bytes = 16 * 1024 * 1024;
    target.max_path_depth = 8;
    target.max_override_ratio_bps = 3_500;
    target.warning_threshold_bps = 8_500;
    target.require_content_digest = false;
    target.allowed_extensions.insert(String::from("ktx3"));
    target.allowed_extensions.remove("csv");
    target.denied_extensions.remove("wasm");
    target
        .denied_mount_prefixes
        .insert(String::from("private/"));
    target.allowed_mount_domains.insert(String::from("mod_dlc"));
    target
}

#[test]
fn e5_end_to_end_plan_preflight_apply_and_rollback_lifecycle() {
    let base = ModSandboxQuotaPolicy::strict();
    let target = build_target_from_strict();

    // 1. 无变更空补丁
    let noop = plan_mod_sandbox_quota_delta(&base, &base, "strict-noop", 1).expect("noop plan");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_mod_sandbox_quota_delta(&base, &noop).expect("noop verify");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.scalar_ops_verified, 0);
    assert_eq!(noop_ver.set_ops_verified, 0);

    // 2. 完整增量补丁规划
    let patch =
        plan_mod_sandbox_quota_delta(&base, &target, "strict-to-custom-v2", 2).expect("plan patch");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.base_preset, ModSandboxQuotaPreset::Strict);
    assert_eq!(patch.target_preset, ModSandboxQuotaPreset::Custom);
    assert_eq!(patch.stats.scalar_changes, 8);
    assert!(patch.stats.preset_changed);
    assert!(patch.stats.digest_requirement_relaxed);
    assert_eq!(patch.stats.denylist_removals, 1);
    assert_eq!(patch.stats.allowlist_additions, 2);
    assert_eq!(patch.stats.set_entries_added, 3);
    assert_eq!(patch.stats.set_entries_removed, 2);

    // 3. 默认严格门禁拦截越权放宽（零副作用）
    let diag_blocked = diagnose_mod_sandbox_quota_delta(&base, &patch);
    assert!(diag_blocked.has_errors());
    assert!(diag_blocked.verify_self_digest());
    assert!(diag_blocked.diagnostics.iter().any(|d| {
        d.code == ModSandboxQuotaDeltaDiagnosticCode::ProtectedPolicyRelaxationUnapproved
    }));
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_sandbox_quota_delta(&mut working, &patch),
        Err(ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 4. 审批通过且在安全上限内：诊断清零、预检通过、原子应用并生成单步逆向回滚计划
    let ceiling = ModSandboxQuotaDeltaSafetyCeiling {
        max_file_count_ceiling: Some(2_048),
        max_total_bytes_ceiling: Some(256 * 1024 * 1024),
        max_single_file_bytes_ceiling: Some(32 * 1024 * 1024),
        max_path_depth_ceiling: Some(10),
        max_override_ratio_bps_ceiling: Some(5_000),
        locked_require_content_digest: false,
        locked_denied_extensions: ["exe", "dll"].into_iter().map(String::from).collect(),
        locked_denied_mount_prefixes: ["engine/internal/"].into_iter().map(String::from).collect(),
        locked_denied_mount_domains: ["engine_internal"].into_iter().map(String::from).collect(),
    };
    let opts = ModSandboxQuotaDeltaPreflightOptions::approved_with_ceiling(ceiling);

    let diag_ok = diagnose_mod_sandbox_quota_delta_with_options(&base, &patch, &opts);
    assert!(!diag_ok.has_errors());
    assert!(diag_ok.diagnostics.is_empty());
    assert!(diag_ok.verify_self_digest());

    let preflight =
        verify_mod_sandbox_quota_delta_with_options(&base, &patch, &opts).expect("preflight");
    assert!(preflight.verify_self_digest());
    assert_eq!(
        preflight.simulated_target_digest_blake3,
        target.compute_digest_blake3()
    );

    let (cloned_target, cloned_outcome) =
        apply_mod_sandbox_quota_delta_cloned_with_options(&base, &patch, &opts)
            .expect("apply cloned");
    assert_eq!(cloned_target, target);
    assert_eq!(cloned_outcome.verification, preflight);

    let outcome =
        apply_mod_sandbox_quota_delta_with_options(&mut working, &patch, &opts).expect("apply");
    assert_eq!(working, target);
    assert_eq!(outcome, cloned_outcome);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    // 5. 单步逆向回滚：精确恢复至应用前基线
    let rb_report =
        apply_mod_sandbox_quota_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
    assert_eq!(working, base);
    assert!(rb_report.verify_self_digest());
    assert_eq!(
        rb_report.simulated_target_digest_blake3,
        base.compute_digest_blake3()
    );
}

#[test]
fn e5_canonical_serialization_crlf_and_buffer_reuse() {
    let base = ModSandboxQuotaPolicy::strict();
    let target = build_target_from_strict();
    let patch = plan_mod_sandbox_quota_delta(&base, &target, "roundtrip-v1", 3).expect("patch");
    let opts = ModSandboxQuotaDeltaPreflightOptions::approved_with_ceiling(
        ModSandboxQuotaDeltaSafetyCeiling::default(),
    );
    let (_, outcome) =
        apply_mod_sandbox_quota_delta_cloned_with_options(&base, &patch, &opts).expect("apply");
    let diag = diagnose_mod_sandbox_quota_delta(&base, &patch);

    // Patch RON & JSON LF 规范与 CRLF 兼容往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron =
        ModSandboxQuotaDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n"))
            .expect("parse patch ron crlf");
    assert_eq!(parsed_patch_ron, patch);
    assert_eq!(
        parsed_patch_ron.to_canonical_ron().expect("re-ron"),
        patch_ron
    );

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        ModSandboxQuotaDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("parse patch json crlf");
    assert_eq!(parsed_patch_json, patch);
    assert_eq!(parsed_patch_json.to_deterministic_json(true), patch_json);

    // RollbackPlan RON & JSON 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    assert_eq!(
        ModSandboxQuotaDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n"))
            .expect("rb ron crlf"),
        outcome.rollback
    );
    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    assert_eq!(
        ModSandboxQuotaDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json crlf"),
        outcome.rollback
    );

    // *_into(&mut String) 脏缓冲复用逐字节一致
    let mut reuse_buf = String::from("DIRTY_PREFIX");
    patch
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("patch ron into");
    assert_eq!(reuse_buf, patch_ron);
    patch.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, patch_json);

    outcome
        .verification
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("ver ron into");
    assert_eq!(
        reuse_buf,
        outcome.verification.to_canonical_ron().expect("ver ron")
    );
    outcome
        .verification
        .to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, outcome.verification.to_deterministic_json(true));

    outcome
        .rollback
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("rb ron into");
    assert_eq!(reuse_buf, rb_ron);
    outcome
        .rollback
        .to_deterministic_json_into(&mut reuse_buf, false);
    assert_eq!(reuse_buf, rb_json);

    diag.to_canonical_ron_into(&mut reuse_buf)
        .expect("diag ron into");
    assert_eq!(reuse_buf, diag.to_canonical_ron().expect("diag ron"));
    diag.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, diag.to_deterministic_json(true));

    // 严格拒绝未知字段与 JSON 重复键
    let ron_unknown = patch_ron.replacen("schema_version:", "rogue_field: 1, schema_version:", 1);
    assert!(matches!(
        ModSandboxQuotaDeltaPatch::from_ron_str(&ron_unknown),
        Err(ModSandboxQuotaDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        ModSandboxQuotaDeltaPatch::from_json_str(&json_unknown),
        Err(ModSandboxQuotaDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        ModSandboxQuotaDeltaPatch::from_json_str(&json_dup_key),
        Err(ModSandboxQuotaDeltaError::Deserialize { format: "JSON", .. })
    ));
}

#[test]
fn e5_fault_injection_rejects_with_zero_side_effects() {
    let base = ModSandboxQuotaPolicy::strict();
    let target = build_target_from_strict();
    let patch = plan_mod_sandbox_quota_delta(&base, &target, "fault-test", 4).expect("patch");
    let opts = ModSandboxQuotaDeltaPreflightOptions::approved_with_ceiling(
        ModSandboxQuotaDeltaSafetyCeiling::default(),
    );

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_mod_sandbox_quota_delta(&base, &target, "fault-test", 0),
        Err(ModSandboxQuotaDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 自摘要篡改被拒绝且零副作用
    let mut tampered = patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xff;
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_sandbox_quota_delta_with_options(&mut working, &tampered, &opts),
        Err(ModSandboxQuotaDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let diag_tamper = diagnose_mod_sandbox_quota_delta_with_options(&base, &tampered, &opts);
    assert!(
        diag_tamper
            .diagnostics
            .iter()
            .any(|d| d.code == ModSandboxQuotaDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 3. 基线摘要失配被拒绝且零副作用
    let mut drifted = base.clone();
    drifted.max_file_count = 256;
    let mut working_drifted = drifted.clone();
    assert!(matches!(
        apply_mod_sandbox_quota_delta_with_options(&mut working_drifted, &patch, &opts),
        Err(ModSandboxQuotaDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted);

    // 4. 锁定项（locked_denied_extensions & locked_require_content_digest）拦截
    let locked_ceiling = ModSandboxQuotaDeltaSafetyCeiling {
        locked_require_content_digest: true,
        locked_denied_extensions: ["wasm"].into_iter().map(String::from).collect(),
        ..ModSandboxQuotaDeltaSafetyCeiling::default()
    };
    let locked_opts = ModSandboxQuotaDeltaPreflightOptions::approved_with_ceiling(locked_ceiling);
    assert!(matches!(
        apply_mod_sandbox_quota_delta_with_options(&mut working, &patch, &locked_opts),
        Err(ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 5. 重复标量操作、非法配额数值、重复集合操作与非规范排序拦截
    let mut dup_scalar = patch.clone();
    if let Some(first) = dup_scalar.scalar_deltas.first().cloned() {
        dup_scalar.scalar_deltas.insert(0, first);
    }
    assert!(matches!(
        dup_scalar.validate_integrity(),
        Err(ModSandboxQuotaDeltaError::DuplicateOperation { .. })
    ));

    let mut bad_order = patch.clone();
    bad_order.scalar_deltas.reverse();
    assert!(matches!(
        bad_order.validate_integrity(),
        Err(ModSandboxQuotaDeltaError::NonCanonicalOrder { .. })
    ));

    let mut invalid_value = patch.clone();
    invalid_value.scalar_deltas = vec![ModSandboxQuotaScalarDelta {
        field: ModSandboxQuotaScalarField::MaxFileCount,
        base_value: String::from("512"),
        target_value: String::from("0"),
    }];
    assert!(matches!(
        invalid_value.validate_integrity(),
        Err(ModSandboxQuotaDeltaError::InvalidQuotaValue { .. })
    ));

    let mut dup_set = patch.clone();
    dup_set.set_deltas = vec![
        ModSandboxQuotaSetEntryDelta {
            field: ModSandboxQuotaSetField::AllowedExtensions,
            op: ModSandboxQuotaSetOpKind::Add,
            value: String::from("ktx3"),
        },
        ModSandboxQuotaSetEntryDelta {
            field: ModSandboxQuotaSetField::AllowedExtensions,
            op: ModSandboxQuotaSetOpKind::Add,
            value: String::from("ktx3"),
        },
    ];
    assert!(matches!(
        dup_set.validate_integrity(),
        Err(ModSandboxQuotaDeltaError::DuplicateOperation { .. })
    ));

    // 6. 回滚计划篡改与回滚时基线失配零副作用拒绝
    let mut applied = base.clone();
    let outcome =
        apply_mod_sandbox_quota_delta_with_options(&mut applied, &patch, &opts).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0x55;
    assert!(matches!(
        apply_mod_sandbox_quota_delta_rollback(&mut applied, &tampered_rb),
        Err(ModSandboxQuotaDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_base = base.clone();
    assert!(matches!(
        apply_mod_sandbox_quota_delta_rollback(&mut wrong_base, &outcome.rollback),
        Err(ModSandboxQuotaDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_base, base);

    // 7. 不支持的 schema 版本被拒绝
    let mut bad_schema = patch;
    bad_schema.schema_version = MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION + 42;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(ModSandboxQuotaDeltaError::UnsupportedSchemaVersion { .. })
    ));
}

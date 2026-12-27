use unbound_engine_assets::{
    MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION, ModAuditAssetEntry, ModAuditPackageInput, ModId,
    ModSandboxAttestationDecision, ModSandboxAttestationDeltaDiagnosticCode,
    ModSandboxAttestationDeltaError, ModSandboxAttestationDeltaOpKind,
    ModSandboxAttestationDeltaPatch, ModSandboxAttestationDeltaPreflightOptions,
    ModSandboxAttestationDeltaRollbackPlan, ModSandboxAttestationIssueOptions,
    ModSandboxAttestationRecord, ModSandboxAttestationVerifyOptions, ModSandboxQuotaPolicy,
    ModSandboxRevocationEntry, ModSandboxRevocationKey, ModSandboxRevocationSeverity,
    ModSandboxRevocationTargetKind, ModSandboxSignaturePolicy, ModSandboxTrustAnchor,
    ModSandboxTrustAnchorDelta, ModSandboxTrustBaselineSnapshot, ModSandboxTrustTier,
    apply_mod_sandbox_attestation_delta, apply_mod_sandbox_attestation_delta_cloned_with_options,
    apply_mod_sandbox_attestation_delta_rollback, apply_mod_sandbox_attestation_delta_with_options,
    diagnose_mod_sandbox_attestation_delta, diagnose_mod_sandbox_attestation_delta_with_options,
    issue_mod_sandbox_attestation, plan_mod_sandbox_attestation_delta,
    verify_mod_sandbox_attestation, verify_mod_sandbox_attestation_delta,
    verify_mod_sandbox_attestation_delta_with_options,
};

fn hash_tag(tag: &str) -> [u8; 32] {
    *blake3::hash(tag.as_bytes()).as_bytes()
}

fn make_anchor(
    anchor_id: &str,
    issuer_id: &str,
    tier: ModSandboxTrustTier,
    sig: ModSandboxSignaturePolicy,
    max_depth: u32,
    protected: bool,
) -> ModSandboxTrustAnchor {
    ModSandboxTrustAnchor::new(
        anchor_id,
        issuer_id,
        hash_tag(&format!("pk:{anchor_id}")),
        tier,
        sig,
        max_depth,
    )
    .with_protected_core(protected)
}

fn make_record(
    mod_name: &str,
    issuer_id: &str,
    anchor_id: &str,
    tier: ModSandboxTrustTier,
    sig: ModSandboxSignaturePolicy,
    protected: bool,
) -> ModSandboxAttestationRecord {
    ModSandboxAttestationRecord {
        mod_id: ModId::parse(mod_name).expect("mod_id"),
        issuer_id: issuer_id.to_owned(),
        anchor_id: anchor_id.to_owned(),
        attestation_digest_blake3: hash_tag(&format!("att:{mod_name}")),
        package_digest_blake3: hash_tag(&format!("pkg:{mod_name}")),
        policy_digest_blake3: hash_tag(&format!("pol:{mod_name}")),
        issued_epoch: 100,
        valid_until_epoch: 1000,
        trust_tier: tier,
        signature_policy: sig,
        protected_core: protected,
    }
}

fn build_base_snapshot() -> ModSandboxTrustBaselineSnapshot {
    ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("survivor-trust-v1")
        .with_baseline_sequence(10)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "core-root-v1",
            "issuer.unbound.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            2,
            true,
        ))
        .add_trust_anchor(make_anchor(
            "community-ca-v1",
            "issuer.unbound.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            4,
            false,
        ))
        .add_attestation_record(make_record(
            "mod_core_runtime",
            "issuer.unbound.core",
            "core-root-v1",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
        ))
        .add_attestation_record(make_record(
            "mod_alpha",
            "issuer.unbound.community",
            "community-ca-v1",
            ModSandboxTrustTier::Community,
            ModSandboxSignaturePolicy::Ed25519,
            false,
        ))
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_bad_legacy"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::Critical,
                50,
                "known sandbox escape attempt",
            ),
        )
        .build()
        .expect("base snapshot")
}

fn build_target_snapshot() -> ModSandboxTrustBaselineSnapshot {
    ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("survivor-trust-v2")
        .with_baseline_sequence(11)
        .with_minimum_trust_tier(ModSandboxTrustTier::Verified)
        .add_trust_anchor(make_anchor(
            "core-root-v1",
            "issuer.unbound.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            2,
            true,
        ))
        .add_trust_anchor(make_anchor(
            "community-ca-v1",
            "issuer.unbound.community",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            3,
            false,
        ))
        .add_trust_anchor(
            make_anchor(
                "partner-ca-v1",
                "issuer.unbound.partner",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                3,
                false,
            )
            .with_allowed_mod_prefix("mod_partner_"),
        )
        .add_attestation_record(make_record(
            "mod_core_runtime",
            "issuer.unbound.core",
            "core-root-v1",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
        ))
        .add_attestation_record(make_record(
            "mod_alpha",
            "issuer.unbound.community",
            "community-ca-v1",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        ))
        .add_attestation_record(make_record(
            "mod_partner_dlc",
            "issuer.unbound.partner",
            "partner-ca-v1",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        ))
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_bad_legacy"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::Critical,
                50,
                "known sandbox escape attempt",
            ),
        )
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_compromised"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::High,
                120,
                "compromised signing key",
            ),
        )
        .build()
        .expect("target snapshot")
}

#[test]
fn e5_end_to_end_plan_verify_apply_rollback_and_attestation_bridge() {
    let base = build_base_snapshot();
    let target = build_target_snapshot();

    // 1. 幂等空补丁
    let noop = plan_mod_sandbox_attestation_delta(&base, &base, 1).expect("noop");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_mod_sandbox_attestation_delta(&base, &noop).expect("verify noop");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.anchor_ops_verified, 0);
    assert_eq!(noop_ver.attestation_ops_verified, 0);
    assert_eq!(noop_ver.revocation_ops_verified, 0);

    // 2. 完整升级补丁（严格升级信任等级与签名策略，新增撤销条目，默认严格门禁应放行）
    let patch = plan_mod_sandbox_attestation_delta(&base, &target, 2).expect("plan");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.stats.anchors_added, 1);
    assert_eq!(patch.stats.anchors_modified, 1);
    assert_eq!(patch.stats.anchors_removed, 0);
    assert_eq!(patch.stats.attestations_added, 1);
    assert_eq!(patch.stats.attestations_modified, 1);
    assert_eq!(patch.stats.attestations_removed, 0);
    assert_eq!(patch.stats.revocations_added, 1);
    assert!(patch.stats.baseline_id_changed);
    assert!(patch.stats.sequence_changed);
    assert!(patch.stats.minimum_trust_tier_changed);

    // 3. 离线诊断零错误、离线预检通过
    let diag = diagnose_mod_sandbox_attestation_delta(&base, &patch);
    assert!(!diag.has_errors());
    assert!(diag.diagnostics.is_empty());
    assert!(diag.verify_self_digest());

    let ver = verify_mod_sandbox_attestation_delta(&base, &patch).expect("verify");
    assert!(ver.verify_self_digest());
    assert_eq!(
        ver.simulated_target_digest_blake3,
        target.baseline_digest_blake3
    );

    // 4. 原子应用并桥接 mod_sandbox_attestation 验签与撤销列表
    let mut working = base.clone();
    let outcome = apply_mod_sandbox_attestation_delta(&mut working, &patch).expect("apply");
    assert_eq!(working, target);
    assert_eq!(outcome.verification, ver);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    let policy = ModSandboxQuotaPolicy::standard();
    let pkg_input = ModAuditPackageInput::full_bundle(
        ModId::parse("mod_compromised").expect("id"),
        vec![
            ModAuditAssetEntry::new("config/item.ron", 128)
                .with_mount_domain("mod")
                .with_overrides_baseline(false),
        ],
    );
    let bundle = issue_mod_sandbox_attestation(
        &pkg_input,
        &policy,
        &ModSandboxAttestationIssueOptions::new("issuer.unbound.community", 100, 500),
    )
    .expect("issue bundle");
    let rec_from_bundle = ModSandboxAttestationRecord::from_bundle(
        &bundle,
        "community-ca-v1",
        ModSandboxTrustTier::Verified,
        ModSandboxSignaturePolicy::Ed25519MultiSig,
    );
    assert_eq!(
        rec_from_bundle.attestation_digest_blake3,
        bundle.attestation_digest_blake3
    );

    let verify_report = verify_mod_sandbox_attestation(
        &bundle,
        &ModSandboxAttestationVerifyOptions::at_epoch(150)
            .with_revocations(working.to_revocation_list()),
    );
    assert_eq!(verify_report.decision, ModSandboxAttestationDecision::Deny);

    // 5. 单步逆向回滚精确还原至原基线（字节与语义双重等价）
    let rb_ver = apply_mod_sandbox_attestation_delta_rollback(&mut working, &outcome.rollback)
        .expect("rollback");
    assert_eq!(working, base);
    assert_eq!(working.baseline_digest_blake3, base.baseline_digest_blake3);
    assert_eq!(
        working.to_canonical_ron().expect("ron working"),
        base.to_canonical_ron().expect("ron base")
    );
    assert!(rb_ver.verify_self_digest());
    assert_eq!(
        rb_ver.simulated_target_digest_blake3,
        base.baseline_digest_blake3
    );
}

#[test]
fn e5_dual_layer_digest_tamper_drift_and_structural_faults_blocked() {
    let base = build_base_snapshot();
    let target = build_target_snapshot();
    let patch = plan_mod_sandbox_attestation_delta(&base, &target, 4).expect("patch");

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_mod_sandbox_attestation_delta(&base, &target, 0),
        Err(ModSandboxAttestationDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 内层载荷 BLAKE3 摘要篡改阻断且零副作用
    let mut bad_payload = patch.clone();
    bad_payload.payload_digest_blake3[0] ^= 0x80;
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta(&mut working, &bad_payload),
        Err(ModSandboxAttestationDeltaError::PayloadDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let diag_payload = diagnose_mod_sandbox_attestation_delta(&base, &bad_payload);
    assert!(
        diag_payload
            .diagnostics
            .iter()
            .any(|d| d.code == ModSandboxAttestationDeltaDiagnosticCode::PayloadDigestMismatch)
    );

    // 3. 外层封套 BLAKE3 摘要篡改阻断且零副作用
    let mut bad_envelope = patch.clone();
    bad_envelope.patch_digest_blake3[15] ^= 0x0f;
    assert!(matches!(
        apply_mod_sandbox_attestation_delta(&mut working, &bad_envelope),
        Err(ModSandboxAttestationDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let diag_env = diagnose_mod_sandbox_attestation_delta(&base, &bad_envelope);
    assert!(
        diag_env
            .diagnostics
            .iter()
            .any(|d| d.code == ModSandboxAttestationDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 4. 基线摘要漂移阻断且零副作用
    let drifted = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("survivor-trust-v1")
        .with_baseline_sequence(10)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "core-root-v1",
            "issuer.unbound.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            2,
            true,
        ))
        .build()
        .expect("drifted");
    let mut working_drifted = drifted.clone();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta(&mut working_drifted, &patch),
        Err(ModSandboxAttestationDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted);

    // 5. 重复操作、乱序操作与不支持的 schema 版本阻断
    let mut dup_anchor = patch.clone();
    dup_anchor.anchor_deltas = vec![
        ModSandboxTrustAnchorDelta {
            anchor_id: String::from("dup-ca"),
            op: ModSandboxAttestationDeltaOpKind::Add,
            base_anchor: None,
            target_anchor: Some(make_anchor(
                "dup-ca",
                "issuer.dup",
                ModSandboxTrustTier::Verified,
                ModSandboxSignaturePolicy::Ed25519,
                2,
                false,
            )),
        },
        ModSandboxTrustAnchorDelta {
            anchor_id: String::from("dup-ca"),
            op: ModSandboxAttestationDeltaOpKind::Add,
            base_anchor: None,
            target_anchor: Some(make_anchor(
                "dup-ca",
                "issuer.dup",
                ModSandboxTrustTier::Verified,
                ModSandboxSignaturePolicy::Ed25519,
                2,
                false,
            )),
        },
    ];
    assert!(matches!(
        dup_anchor.validate_integrity(),
        Err(ModSandboxAttestationDeltaError::DuplicateOperation { .. })
    ));

    let mut bad_order = patch.clone();
    bad_order.anchor_deltas.reverse();
    assert!(matches!(
        bad_order.validate_integrity(),
        Err(ModSandboxAttestationDeltaError::NonCanonicalOrder { .. })
    ));

    let mut bad_schema = patch.clone();
    bad_schema.schema_version = MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION + 7;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(ModSandboxAttestationDeltaError::UnsupportedSchemaVersion { .. })
    ));

    // 6. 回滚计划自摘要篡改与回滚基线失配零副作用拒绝
    let mut applied = base.clone();
    let outcome = apply_mod_sandbox_attestation_delta(&mut applied, &patch).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0x5a;
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_rollback(&mut applied, &tampered_rb),
        Err(ModSandboxAttestationDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_base = base.clone();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_rollback(&mut wrong_base, &outcome.rollback),
        Err(ModSandboxAttestationDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_base, base);
}

#[test]
fn e5_trust_downgrade_signature_downgrade_and_protected_core_guards() {
    let base = build_target_snapshot();

    // 1. 尝试同时降低全局最低信任等级、非核心锚签名策略，并修改受保护核心证明
    let downgraded = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("survivor-trust-v2")
        .with_baseline_sequence(12)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "core-root-v1",
            "issuer.unbound.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            2,
            true,
        ))
        .add_trust_anchor(make_anchor(
            "community-ca-v1",
            "issuer.unbound.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            3,
            false,
        ))
        .add_trust_anchor(
            make_anchor(
                "partner-ca-v1",
                "issuer.unbound.partner",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                3,
                false,
            )
            .with_allowed_mod_prefix("mod_partner_"),
        )
        .add_attestation_record(make_record(
            "mod_core_runtime",
            "issuer.unbound.core",
            "core-root-v1",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            false,
        ))
        .add_attestation_record(make_record(
            "mod_alpha",
            "issuer.unbound.community",
            "community-ca-v1",
            ModSandboxTrustTier::Community,
            ModSandboxSignaturePolicy::Ed25519,
            false,
        ))
        .add_attestation_record(make_record(
            "mod_partner_dlc",
            "issuer.unbound.partner",
            "partner-ca-v1",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        ))
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_bad_legacy"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::Critical,
                50,
                "known sandbox escape attempt",
            ),
        )
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_compromised"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::High,
                120,
                "compromised signing key",
            ),
        )
        .build()
        .expect("downgraded");

    let patch = plan_mod_sandbox_attestation_delta(&base, &downgraded, 3).expect("plan");

    let diag = diagnose_mod_sandbox_attestation_delta(&base, &patch);
    assert!(diag.has_errors());
    assert!(diag.diagnostics.iter().any(|d| {
        d.code == ModSandboxAttestationDeltaDiagnosticCode::TrustTierDowngradeUnapproved
    }));
    assert!(diag.diagnostics.iter().any(|d| {
        d.code == ModSandboxAttestationDeltaDiagnosticCode::ProtectedCoreMutationUnapproved
    }));

    let mut working = base.clone();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta(&mut working, &patch),
        Err(ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 开启审批策略后允许应用并完整回滚
    let approved = ModSandboxAttestationDeltaPreflightOptions::approved_security_changes();
    let outcome = apply_mod_sandbox_attestation_delta_with_options(&mut working, &patch, &approved)
        .expect("apply approved");
    assert_eq!(working, downgraded);
    assert!(outcome.verification.approved_security_overrides >= 4);

    apply_mod_sandbox_attestation_delta_rollback(&mut working, &outcome.rollback)
        .expect("rollback");
    assert_eq!(working, base);

    // 2. 证书/信任链约束违反（证明引用不存在的信任锚）在构建阶段即被阻断
    let bad_chain = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("bad-chain-v1")
        .with_baseline_sequence(1)
        .add_attestation_record(make_record(
            "mod_orphan",
            "issuer.ghost",
            "missing-ca",
            ModSandboxTrustTier::Community,
            ModSandboxSignaturePolicy::Ed25519,
            false,
        ))
        .build();
    assert!(matches!(
        bad_chain,
        Err(ModSandboxAttestationDeltaError::TrustChainConstraintViolation { .. })
    ));
}

#[test]
fn e5_revocation_list_rollback_and_high_risk_removal_blocked() {
    let base = build_target_snapshot();

    // 1. 移除高危（Critical）撤销项，并尝试将 High 降级为 Advisory
    let rolled_back = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("survivor-trust-v2")
        .with_baseline_sequence(12)
        .with_minimum_trust_tier(ModSandboxTrustTier::Verified)
        .add_trust_anchor(make_anchor(
            "core-root-v1",
            "issuer.unbound.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            2,
            true,
        ))
        .add_trust_anchor(make_anchor(
            "community-ca-v1",
            "issuer.unbound.community",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            3,
            false,
        ))
        .add_trust_anchor(
            make_anchor(
                "partner-ca-v1",
                "issuer.unbound.partner",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                3,
                false,
            )
            .with_allowed_mod_prefix("mod_partner_"),
        )
        .add_attestation_record(make_record(
            "mod_core_runtime",
            "issuer.unbound.core",
            "core-root-v1",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
        ))
        .add_attestation_record(make_record(
            "mod_alpha",
            "issuer.unbound.community",
            "community-ca-v1",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        ))
        .add_attestation_record(make_record(
            "mod_partner_dlc",
            "issuer.unbound.partner",
            "partner-ca-v1",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        ))
        .add_revocation(
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_compromised"),
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationSeverity::Advisory,
                120,
                "downgraded advisory",
            ),
        )
        .build()
        .expect("rolled_back");

    let patch = plan_mod_sandbox_attestation_delta(&base, &rolled_back, 5).expect("plan");
    let diag = diagnose_mod_sandbox_attestation_delta(&base, &patch);
    assert!(diag.has_errors());
    assert!(diag.diagnostics.iter().any(|d| {
        d.code == ModSandboxAttestationDeltaDiagnosticCode::RevocationRollbackUnapproved
    }));

    // 仅允许普通撤销回退仍拦截高危项
    let only_advisory = ModSandboxAttestationDeltaPreflightOptions {
        allow_revocation_rollback: true,
        allow_high_risk_revocation_removal: false,
        ..ModSandboxAttestationDeltaPreflightOptions::default()
    };
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_with_options(&mut working, &patch, &only_advisory),
        Err(ModSandboxAttestationDeltaError::RevocationRollbackUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 显式允许高危撤销解除后通过并可完整回滚
    let allow_high_risk = ModSandboxAttestationDeltaPreflightOptions {
        allow_revocation_rollback: true,
        allow_high_risk_revocation_removal: true,
        ..ModSandboxAttestationDeltaPreflightOptions::default()
    };
    let outcome =
        apply_mod_sandbox_attestation_delta_with_options(&mut working, &patch, &allow_high_risk)
            .expect("apply high risk");
    assert_eq!(working, rolled_back);
    assert_eq!(outcome.verification.approved_security_overrides, 2);

    apply_mod_sandbox_attestation_delta_rollback(&mut working, &outcome.rollback)
        .expect("rollback");
    assert_eq!(working, base);
}

#[test]
fn e5_canonical_ron_json_roundtrip_crlf_strict_reject_and_buffer_reuse() {
    let base = build_base_snapshot();
    let target = build_target_snapshot();
    let patch = plan_mod_sandbox_attestation_delta(&base, &target, 6).expect("patch");
    let opts = ModSandboxAttestationDeltaPreflightOptions::default();
    let (_, outcome) =
        apply_mod_sandbox_attestation_delta_cloned_with_options(&base, &patch, &opts)
            .expect("apply");
    let diag = diagnose_mod_sandbox_attestation_delta_with_options(&base, &patch, &opts);
    let _ver =
        verify_mod_sandbox_attestation_delta_with_options(&base, &patch, &opts).expect("verify");

    // 1. Snapshot RON & JSON LF 规范与 CRLF 兼容往返
    let snap_ron = base.to_canonical_ron().expect("snap ron");
    assert!(snap_ron.ends_with('\n') && !snap_ron.contains('\r'));
    assert_eq!(
        ModSandboxTrustBaselineSnapshot::from_ron_str(&snap_ron.replace('\n', "\r\n"))
            .expect("snap ron crlf"),
        base
    );
    let snap_json = base.to_deterministic_json(true);
    assert!(snap_json.ends_with('\n') && !snap_json.contains('\r'));
    assert_eq!(
        ModSandboxTrustBaselineSnapshot::from_json_str(&snap_json.replace('\n', "\r\n"))
            .expect("snap json crlf"),
        base
    );

    // 2. Patch RON & JSON 往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron =
        ModSandboxAttestationDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n"))
            .expect("patch ron crlf");
    assert_eq!(parsed_patch_ron, patch);
    assert_eq!(
        parsed_patch_ron.to_canonical_ron().expect("re-ron"),
        patch_ron
    );

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        ModSandboxAttestationDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("patch json crlf");
    assert_eq!(parsed_patch_json, patch);
    assert_eq!(parsed_patch_json.to_deterministic_json(true), patch_json);

    // 3. RollbackPlan RON & JSON 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    assert_eq!(
        ModSandboxAttestationDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n"))
            .expect("rb ron crlf"),
        outcome.rollback
    );
    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    assert_eq!(
        ModSandboxAttestationDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json crlf"),
        outcome.rollback
    );

    // 4. *_into(&mut String) 脏缓冲复用确定性
    let mut reuse_buf = String::from("DIRTY_STALE_PREFIX");
    base.to_canonical_ron_into(&mut reuse_buf)
        .expect("snap ron into");
    assert_eq!(reuse_buf, snap_ron);
    base.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, snap_json);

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

    // 5. 严格拒绝未知字段与 JSON 重复键
    let ron_unknown = patch_ron.replacen("schema_version:", "rogue_field: 1, schema_version:", 1);
    assert!(matches!(
        ModSandboxAttestationDeltaPatch::from_ron_str(&ron_unknown),
        Err(ModSandboxAttestationDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaPatch::from_json_str(&json_unknown),
        Err(ModSandboxAttestationDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaPatch::from_json_str(&json_dup_key),
        Err(ModSandboxAttestationDeltaError::Deserialize { format: "JSON", .. })
    ));
}

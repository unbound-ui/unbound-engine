use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_ui::{
    AttestationAuditVerdict, AttestationComplianceStatus, AttestationDispositionTarget,
    AttestationEpochWindowStatus, AttestationIntegrityStatus, AttestationPackageKind,
    AttestationPolicyPreset, AttestationQuotaUtilizationView, AttestationReviewPhase,
    AttestationRevocationChannel, AttestationRiskLevel, AttestationViolationSeverity,
    AttestationViolationView, MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION,
    ModSandboxAttestationAction, ModSandboxAttestationCodecError, ModSandboxAttestationEntryInput,
    ModSandboxAttestationError, ModSandboxAttestationFilter, ModSandboxAttestationIntent,
    ModSandboxAttestationSortOrder, ModSandboxAttestationViewModel, ModSandboxRevocationListInput,
    compute_attestation_disposition_confirmation_token, format_mod_sandbox_attestation_summary,
    format_mod_sandbox_attestation_summary_into, format_mod_sandbox_attestation_view_json,
    format_mod_sandbox_attestation_view_json_into, format_mod_sandbox_attestation_view_ron,
    format_mod_sandbox_attestation_view_ron_into, parse_mod_sandbox_attestation_view_json_strict,
    parse_mod_sandbox_attestation_view_ron_strict,
};

fn digest_of(tag: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(tag.as_bytes());
    hash_to_hex(&hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn build_entry(
    attestation_id: &str,
    mod_id: &str,
    mod_version: &str,
    issuer_id: &str,
    issued_epoch: u64,
    valid_until_epoch: u64,
    integrity_status: AttestationIntegrityStatus,
    verdict: AttestationAuditVerdict,
) -> ModSandboxAttestationEntryInput {
    ModSandboxAttestationEntryInput {
        attestation_id: attestation_id.to_string(),
        mod_id: mod_id.to_string(),
        mod_version: mod_version.to_string(),
        package_kind: AttestationPackageKind::FullBundle,
        issuer_id: issuer_id.to_string(),
        issued_epoch,
        valid_until_epoch,
        policy_preset: AttestationPolicyPreset::Standard,
        policy_digest_blake3: digest_of(&format!("policy:{attestation_id}")),
        package_digest_blake3: digest_of(&format!("pkg:{attestation_id}")),
        audit_report_digest_blake3: digest_of(&format!("audit:{attestation_id}")),
        attestation_digest_blake3: digest_of(&format!("att:{attestation_id}")),
        integrity_status,
        verdict,
        utilization: AttestationQuotaUtilizationView::from_raw(
            20, 100, 2_048, 10_240, 512, 2_048, 3, 8, 2, 400, 2_000,
        ),
        violations: Vec::new(),
        tags: vec!["stable".to_string()],
    }
}

#[test]
fn e5_mod_sandbox_attestation_projects_four_revocation_channels_and_epoch_integrity_status() {
    let clean = build_entry(
        "att-clean",
        "mod.clean",
        "1.0.0",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let mut rev_att = build_entry(
        "att-rev-digest",
        "mod.rev.att",
        "1.0.1",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    rev_att.tags = vec!["beta".to_string(), "alpha".to_string(), "beta".to_string()];

    let rev_pkg = build_entry(
        "att-rev-pkg",
        "mod.rev.pkg",
        "1.0.2",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let rev_mod = build_entry(
        "att-rev-mod",
        "mod.banned.id",
        "1.0.3",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let rev_issuer = build_entry(
        "att-rev-issuer",
        "mod.thirdparty",
        "1.0.4",
        "issuer.compromised",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let tampered = build_entry(
        "att-tampered",
        "mod.tampered",
        "2.0.0",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::SelfDigestTampered,
        AttestationAuditVerdict::Pass,
    );
    let expired = build_entry(
        "att-expired",
        "mod.expired",
        "1.0.0",
        "issuer.official",
        50,
        90,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );

    let mut revocation_reasons = BTreeMap::new();
    revocation_reasons.insert(
        rev_att.attestation_digest_blake3.clone(),
        "key_rotation".to_string(),
    );
    revocation_reasons.insert(
        "issuer.compromised".to_string(),
        "ca_compromised".to_string(),
    );

    let rev_list = ModSandboxRevocationListInput {
        list_version: 7,
        revoked_attestation_digests: BTreeSet::from([rev_att.attestation_digest_blake3.clone()]),
        revoked_package_digests: BTreeSet::from([rev_pkg.package_digest_blake3.clone()]),
        revoked_mod_ids: BTreeSet::from(["mod.banned.id".to_string()]),
        revoked_issuers: BTreeSet::from(["issuer.compromised".to_string()]),
        revocation_reasons,
    };

    let vm = ModSandboxAttestationViewModel::new(
        vec![
            clean, rev_att, rev_pkg, rev_mod, rev_issuer, tampered, expired,
        ],
        rev_list,
        150,
    );
    let snap = vm.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap.revocation_list_version, 7);
    assert_eq!(snap.summary.total_count, 7);
    assert_eq!(snap.summary.compliant_count, 1);
    assert_eq!(snap.summary.non_compliant_count, 6);
    assert_eq!(snap.summary.revoked_count, 4);
    assert_eq!(snap.summary.integrity_issue_count, 1);
    assert_eq!(snap.summary.invalid_epoch_count, 1);
    assert_eq!(snap.summary.critical_risk_count, 5);
    assert_eq!(snap.summary.high_risk_count, 1);

    let find_item = |id: &str| {
        snap.items
            .iter()
            .find(|i| i.attestation_id == id)
            .expect("item must exist")
    };

    let item_att = find_item("att-rev-digest");
    assert!(item_att.revocation.attestation_digest_hit);
    assert_eq!(
        item_att.revocation.hit_channels,
        vec![AttestationRevocationChannel::AttestationDigest]
    );
    assert_eq!(
        item_att.revocation.matched_reason.as_deref(),
        Some("key_rotation")
    );
    assert_eq!(item_att.tags, vec!["alpha".to_string(), "beta".to_string()]);
    assert!(!item_att.approval_allowed);

    let item_pkg = find_item("att-rev-pkg");
    assert!(item_pkg.revocation.package_digest_hit);
    assert_eq!(
        item_pkg.revocation.hit_channels,
        vec![AttestationRevocationChannel::PackageDigest]
    );

    let item_mod = find_item("att-rev-mod");
    assert!(item_mod.revocation.mod_id_hit);
    assert_eq!(
        item_mod.revocation.hit_channels,
        vec![AttestationRevocationChannel::ModId]
    );

    let item_issuer = find_item("att-rev-issuer");
    assert!(item_issuer.revocation.issuer_hit);
    assert_eq!(
        item_issuer.revocation.hit_channels,
        vec![AttestationRevocationChannel::Issuer]
    );
    assert_eq!(
        item_issuer.revocation.matched_reason.as_deref(),
        Some("ca_compromised")
    );

    let item_tampered = find_item("att-tampered");
    assert_eq!(item_tampered.risk_level, AttestationRiskLevel::Critical);
    assert!(!item_tampered.approval_allowed);

    let item_expired = find_item("att-expired");
    assert_eq!(
        item_expired.epoch_status,
        AttestationEpochWindowStatus::Expired
    );
    assert_eq!(item_expired.risk_level, AttestationRiskLevel::High);
    assert!(!item_expired.approval_allowed);
}

#[test]
fn e5_mod_sandbox_attestation_filtering_sorting_and_cross_order_digest_invariance() {
    let mut e1 = build_entry(
        "att-01-clean",
        "mod.alpha",
        "1.0.0",
        "issuer.a",
        110,
        300,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    e1.utilization = AttestationQuotaUtilizationView::from_raw(
        10, 100, 1024, 10_240, 128, 2048, 2, 8, 0, 0, 2000,
    );

    let mut e2 = build_entry(
        "att-02-warn",
        "mod.beta",
        "1.2.0",
        "issuer.b",
        130,
        220,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Warn,
    );
    e2.utilization = AttestationQuotaUtilizationView::from_raw(
        85, 100, 8_500, 10_000, 1_000, 2_000, 4, 8, 1, 500, 2_000,
    );
    e2.violations.push(AttestationViolationView {
        code: "WARN_QUOTA_HIGH".to_string(),
        severity: AttestationViolationSeverity::Warning,
        path: "assets/tex/big.dds".to_string(),
        detail: "接近单包配额上限".to_string(),
    });

    let mut e3 = build_entry(
        "att-03-tampered",
        "mod.gamma",
        "2.0.0",
        "issuer.b",
        120,
        180,
        AttestationIntegrityStatus::PackageDigestMismatch,
        AttestationAuditVerdict::Block,
    );
    e3.violations.push(AttestationViolationView {
        code: "BLK_PATH_ESCAPE".to_string(),
        severity: AttestationViolationSeverity::Blocker,
        path: "../escape.bin".to_string(),
        detail: "路径逃逸违规".to_string(),
    });
    e3.violations.push(AttestationViolationView {
        code: "WARN_DEPRECATED_API".to_string(),
        severity: AttestationViolationSeverity::Warning,
        path: "scripts/init.lua".to_string(),
        detail: "调用废弃接口".to_string(),
    });

    let vm_forward = ModSandboxAttestationViewModel::new(
        vec![e1.clone(), e2.clone(), e3.clone()],
        ModSandboxRevocationListInput::default(),
        150,
    );
    let vm_reversed = ModSandboxAttestationViewModel::new(
        vec![e3, e2, e1],
        ModSandboxRevocationListInput::default(),
        150,
    );

    let snap_f = vm_forward.snapshot();
    let snap_r = vm_reversed.snapshot();
    assert_eq!(snap_f.state_digest_blake3, snap_r.state_digest_blake3);
    assert_eq!(snap_f.view_digest_blake3, snap_r.view_digest_blake3);
    assert_eq!(
        format_mod_sandbox_attestation_view_json(&snap_f),
        format_mod_sandbox_attestation_view_json(&snap_r)
    );
    assert_eq!(
        format_mod_sandbox_attestation_view_ron(&snap_f),
        format_mod_sandbox_attestation_view_ron(&snap_r)
    );

    // 默认按风险降序：Critical -> Medium -> Low
    let ids_risk: Vec<&str> = snap_f
        .items
        .iter()
        .map(|i| i.attestation_id.as_str())
        .collect();
    assert_eq!(
        ids_risk,
        vec!["att-03-tampered", "att-02-warn", "att-01-clean"]
    );

    // 切换排序：峰值配额降序
    let (vm_quota, _) = vm_forward
        .with_action(ModSandboxAttestationAction::SetSortOrder {
            sort_order: ModSandboxAttestationSortOrder::PeakQuotaDescThenIdAsc,
        })
        .expect("sort by quota");
    let snap_quota = vm_quota.snapshot();
    let ids_quota: Vec<&str> = snap_quota
        .items
        .iter()
        .map(|i| i.attestation_id.as_str())
        .collect();
    assert_eq!(ids_quota[0], "att-02-warn");

    // 切换排序：最快过期优先
    let (vm_exp, _) = vm_forward
        .with_action(ModSandboxAttestationAction::SetSortOrder {
            sort_order: ModSandboxAttestationSortOrder::ValidUntilAscThenIdAsc,
        })
        .expect("sort by valid_until");
    let snap_exp = vm_exp.snapshot();
    let ids_exp: Vec<&str> = snap_exp
        .items
        .iter()
        .map(|i| i.attestation_id.as_str())
        .collect();
    assert_eq!(
        ids_exp,
        vec!["att-03-tampered", "att-02-warn", "att-01-clean"]
    );

    // 多维筛选：issuer.b + keyword "escape"
    let (vm_filtered, _) = vm_forward
        .with_action(ModSandboxAttestationAction::SetFilter {
            filter: ModSandboxAttestationFilter {
                issuer_id: Some("issuer.b".to_string()),
                keyword: "ESCAPE".to_string(),
                ..ModSandboxAttestationFilter::default()
            },
        })
        .expect("filter");
    let filtered_snap = vm_filtered.snapshot();
    assert_eq!(filtered_snap.summary.visible_count, 1);
    assert_eq!(filtered_snap.items[0].attestation_id, "att-03-tampered");

    // 按合规状态筛选
    let (vm_warn_only, _) = vm_forward
        .with_action(ModSandboxAttestationAction::SetFilter {
            filter: ModSandboxAttestationFilter {
                compliance_status: Some(AttestationComplianceStatus::CompliantWithWarnings),
                ..ModSandboxAttestationFilter::default()
            },
        })
        .expect("filter warnings");
    assert_eq!(vm_warn_only.snapshot().items.len(), 1);
    assert_eq!(
        vm_warn_only.snapshot().items[0].attestation_id,
        "att-02-warn"
    );
}

#[test]
fn e5_mod_sandbox_attestation_two_stage_disposition_blocks_revoked_and_tampered_approval() {
    let clean = build_entry(
        "att-ok",
        "mod.safe",
        "1.0.0",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let revoked = build_entry(
        "att-revoked",
        "mod.revoked",
        "1.0.0",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Pass,
    );
    let tampered = build_entry(
        "att-tampered",
        "mod.tampered",
        "1.0.0",
        "issuer.official",
        100,
        200,
        AttestationIntegrityStatus::SelfDigestTampered,
        AttestationAuditVerdict::Pass,
    );

    let rev_list = ModSandboxRevocationListInput {
        list_version: 1,
        revoked_mod_ids: BTreeSet::from(["mod.revoked".to_string()]),
        ..ModSandboxRevocationListInput::default()
    };

    let mut vm = ModSandboxAttestationViewModel::new(vec![clean, revoked, tampered], rev_list, 150);

    // 1. 强制拦截：已吊销证据包禁止 Approve
    let err_rev = vm
        .dispatch(ModSandboxAttestationAction::PreviewDisposition {
            attestation_id: "att-revoked".to_string(),
            target: AttestationDispositionTarget::Approve,
            reason: Some("attempt unsafe approve".to_string()),
        })
        .expect_err("revoked attestation must be blocked from approval");
    assert!(matches!(
        err_rev,
        ModSandboxAttestationError::ApprovalBlocked { ref attestation_id, ref reasons }
            if attestation_id == "att-revoked" && reasons.iter().any(|r| r == "revoked:mod_id")
    ));
    assert_eq!(
        vm.snapshot().disposition_state.phase,
        AttestationReviewPhase::Idle
    );

    // 2. 强制拦截：完整性篡改证据包禁止 Approve
    let err_tamp = vm
        .dispatch(ModSandboxAttestationAction::PreviewDisposition {
            attestation_id: "att-tampered".to_string(),
            target: AttestationDispositionTarget::Approve,
            reason: None,
        })
        .expect_err("tampered attestation must be blocked from approval");
    assert!(matches!(
        err_tamp,
        ModSandboxAttestationError::ApprovalBlocked { ref attestation_id, ref reasons }
            if attestation_id == "att-tampered"
                && reasons.iter().any(|r| r == "integrity:self_digest_tampered")
    ));

    // 3. 已吊销证据包允许执行两阶段隔离（Quarantine）
    let out_prev = vm
        .dispatch(ModSandboxAttestationAction::PreviewDisposition {
            attestation_id: "att-revoked".to_string(),
            target: AttestationDispositionTarget::Quarantine,
            reason: Some("隔离已吊销 Mod".to_string()),
        })
        .expect("quarantine preview allowed");
    assert_eq!(out_prev.phase, AttestationReviewPhase::Previewed);

    let out_req = vm
        .dispatch(ModSandboxAttestationAction::RequestDispositionConfirmation)
        .expect("request confirmation");
    assert_eq!(out_req.phase, AttestationReviewPhase::AwaitingConfirmation);
    let token = out_req.confirmation_token.expect("token issued");
    assert_eq!(token.len(), 64);

    // 错误令牌必须被拒绝
    let err_tok = vm
        .dispatch(ModSandboxAttestationAction::ConfirmDisposition {
            confirmation_token: "0000".to_string(),
        })
        .expect_err("invalid token rejected");
    assert!(matches!(
        err_tok,
        ModSandboxAttestationError::InvalidConfirmationToken { .. }
    ));

    // 正确令牌确认隔离并产出意图
    let out_confirm = vm
        .dispatch(ModSandboxAttestationAction::ConfirmDisposition {
            confirmation_token: token.clone(),
        })
        .expect("confirm quarantine");
    assert_eq!(out_confirm.phase, AttestationReviewPhase::Quarantined);
    assert!(matches!(
        out_confirm.emitted_intent,
        Some(ModSandboxAttestationIntent::CommitDisposition {
            ref attestation_id,
            disposition: AttestationDispositionTarget::Quarantine,
            ..
        }) if attestation_id == "att-revoked"
    ));
    assert_eq!(vm.pending_intents().len(), 1);
    assert_eq!(vm.drain_pending_intents().len(), 1);
    assert!(vm.pending_intents().is_empty());

    // 4. 合规证据包完成 Preview -> Cancel -> Reset -> Preview -> Request -> Confirm Approved
    vm.dispatch(ModSandboxAttestationAction::ResetDispositionReview)
        .expect("reset");
    vm.dispatch(ModSandboxAttestationAction::PreviewDisposition {
        attestation_id: "att-ok".to_string(),
        target: AttestationDispositionTarget::Approve,
        reason: Some("合规通过".to_string()),
    })
    .expect("preview approve");
    let cancel_out = vm
        .dispatch(ModSandboxAttestationAction::CancelDisposition)
        .expect("cancel");
    assert_eq!(cancel_out.phase, AttestationReviewPhase::Cancelled);

    vm.dispatch(ModSandboxAttestationAction::PreviewDisposition {
        attestation_id: "att-ok".to_string(),
        target: AttestationDispositionTarget::Approve,
        reason: Some("复核放行".to_string()),
    })
    .expect("re-preview approve");
    let req_ok = vm
        .dispatch(ModSandboxAttestationAction::RequestDispositionConfirmation)
        .expect("request approve confirm");
    let ok_token = req_ok.confirmation_token.expect("approve token");

    // 校验确认令牌计算函数完全一致
    let snap_before_confirm = vm.snapshot();
    let ok_item = snap_before_confirm
        .items
        .iter()
        .find(|i| i.attestation_id == "att-ok")
        .expect("att-ok");
    let recomputed = compute_attestation_disposition_confirmation_token(
        "att-ok",
        &ok_item.item_digest_blake3,
        AttestationDispositionTarget::Approve,
        &snap_before_confirm.state_digest_blake3,
    );
    assert_eq!(ok_token, recomputed);

    // 若在确认前吊销清单热更新把 att-ok 吊销，确认令牌失效且放行被拦截
    let mut vm_late_revoke = vm.clone();
    vm_late_revoke
        .dispatch(ModSandboxAttestationAction::UpdateRevocationList {
            revocation_list: ModSandboxRevocationListInput {
                list_version: 2,
                revoked_mod_ids: BTreeSet::from(["mod.safe".to_string()]),
                ..ModSandboxRevocationListInput::default()
            },
        })
        .expect("late revoke update");
    assert_eq!(
        vm_late_revoke.snapshot().disposition_state.phase,
        AttestationReviewPhase::Previewed
    );
    let err_late = vm_late_revoke
        .dispatch(ModSandboxAttestationAction::RequestDispositionConfirmation)
        .expect_err("late revocation must block approval");
    assert!(matches!(
        err_late,
        ModSandboxAttestationError::ApprovalBlocked { .. }
    ));

    // 原视图模型未受影响，正常确认放行
    let approved = vm
        .dispatch(ModSandboxAttestationAction::ConfirmDisposition {
            confirmation_token: ok_token,
        })
        .expect("confirm approve");
    assert_eq!(approved.phase, AttestationReviewPhase::Approved);
    let final_snap = vm.snapshot();
    assert_eq!(final_snap.summary.approved_count, 1);
    assert_eq!(final_snap.summary.quarantined_count, 1);
}

#[test]
fn e5_mod_sandbox_attestation_version_diff_and_strict_json_ron_roundtrip() {
    let mut v1 = build_entry(
        "att-v1",
        "mod.campaign",
        "1.0.0",
        "issuer.a",
        100,
        200,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Warn,
    );
    v1.utilization = AttestationQuotaUtilizationView::from_raw(
        40, 100, 4_000, 10_000, 500, 2_000, 3, 8, 1, 200, 2_000,
    );
    v1.violations.push(AttestationViolationView {
        code: "WARN_OLD".to_string(),
        severity: AttestationViolationSeverity::Warning,
        path: "old.asset".to_string(),
        detail: "旧告警".to_string(),
    });
    v1.tags = vec!["campaign".to_string(), "legacy".to_string()];

    let mut v2 = build_entry(
        "att-v2",
        "mod.campaign",
        "1.1.0",
        "issuer.b",
        150,
        350,
        AttestationIntegrityStatus::Verified,
        AttestationAuditVerdict::Block,
    );
    v2.policy_preset = AttestationPolicyPreset::Strict;
    v2.utilization = AttestationQuotaUtilizationView::from_raw(
        90, 100, 9_000, 10_000, 1_500, 2_000, 5, 8, 2, 800, 2_000,
    );
    v2.violations.push(AttestationViolationView {
        code: "BLK_NEW".to_string(),
        severity: AttestationViolationSeverity::Blocker,
        path: "new.asset".to_string(),
        detail: "新阻断项".to_string(),
    });
    v2.tags = vec!["campaign".to_string(), "v2".to_string()];

    let rev_list = ModSandboxRevocationListInput {
        list_version: 3,
        revoked_issuers: BTreeSet::from(["issuer.b".to_string()]),
        ..ModSandboxRevocationListInput::default()
    };

    let mut vm = ModSandboxAttestationViewModel::new(vec![v1, v2], rev_list, 160);
    vm.dispatch(ModSandboxAttestationAction::SetDiffBaseline {
        attestation_id: Some("att-v1".to_string()),
    })
    .expect("set baseline");
    vm.dispatch(ModSandboxAttestationAction::SelectAttestation {
        attestation_id: Some("att-v2".to_string()),
    })
    .expect("select target");

    let snap = vm.snapshot();
    let diff = snap.version_diff.as_ref().expect("version diff present");
    assert_eq!(diff.baseline_attestation_id, "att-v1");
    assert_eq!(diff.target_attestation_id, "att-v2");
    assert!(!diff.mod_id_changed);
    assert!(diff.version_changed);
    assert!(diff.issuer_changed);
    assert!(diff.policy_preset_changed);
    assert!(diff.package_digest_changed);
    assert_eq!(diff.issued_epoch_delta, 50);
    assert_eq!(diff.valid_until_epoch_delta, 150);
    assert_eq!(diff.peak_quota_bps_delta, 5_000);
    assert_eq!(diff.warning_count_delta, -1);
    assert_eq!(diff.blocker_count_delta, 1);
    assert_eq!(diff.added_violation_codes, vec!["BLK_NEW".to_string()]);
    assert_eq!(diff.removed_violation_codes, vec!["WARN_OLD".to_string()]);
    assert_eq!(diff.added_tags, vec!["v2".to_string()]);
    assert_eq!(diff.removed_tags, vec!["legacy".to_string()]);
    assert_eq!(
        diff.newly_revoked_channels,
        vec![AttestationRevocationChannel::Issuer]
    );
    assert!(diff.cleared_revoked_channels.is_empty());

    // 缓冲复用 *_into 与直出接口字节完全一致
    let json = format_mod_sandbox_attestation_view_json(&snap);
    let mut json_buf = String::from("stale_prefix");
    format_mod_sandbox_attestation_view_json_into(&snap, &mut json_buf);
    assert_eq!(json, json_buf);

    let ron = format_mod_sandbox_attestation_view_ron(&snap);
    let mut ron_buf = String::from("stale_prefix");
    format_mod_sandbox_attestation_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron, ron_buf);

    let summary_text = format_mod_sandbox_attestation_summary(&snap);
    let mut summary_buf = String::from("stale");
    format_mod_sandbox_attestation_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary_text, summary_buf);
    assert!(summary_text.contains(&snap.view_digest_blake3));

    // 严格往返解析
    assert_eq!(
        parse_mod_sandbox_attestation_view_json_strict(&json).expect("json strict roundtrip"),
        snap
    );
    assert_eq!(
        parse_mod_sandbox_attestation_view_ron_strict(&ron).expect("ron strict roundtrip"),
        snap
    );

    // 拒绝未知字段
    let bad_unknown = json.replacen('{', "{\"unexpected_field\":1,", 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_view_json_strict(&bad_unknown),
        Err(ModSandboxAttestationCodecError::UnknownField { ref field }) if field == "unexpected_field"
    ));

    // 拒绝重复字段
    let bad_dup = json.replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"schema_version\":1,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_attestation_view_json_strict(&bad_dup),
        Err(ModSandboxAttestationCodecError::DuplicateField { ref field }) if field == "schema_version"
    ));

    // 拒绝不支持的 schema_version
    let bad_ver = ron.replacen("schema_version:1,", "schema_version:99,", 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_view_ron_strict(&bad_ver),
        Err(ModSandboxAttestationCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1
        })
    ));

    // 拒绝篡改视图摘要
    let bad_digest = json.replacen("\"current_epoch\":160", "\"current_epoch\":161", 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_view_json_strict(&bad_digest),
        Err(ModSandboxAttestationCodecError::DigestMismatch { ref field, .. }) if field == "view_digest_blake3"
    ));
}

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    MOD_SANDBOX_ATTESTATION_DELTA_MAX_PAGE_SIZE, MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION,
    ModSandboxAttestationDeltaAnnotationInput, ModSandboxAttestationDeltaAuditStatus,
    ModSandboxAttestationDeltaBatchInput, ModSandboxAttestationDeltaDecisionTarget,
    ModSandboxAttestationDeltaEntryInput, ModSandboxAttestationDeltaFilter,
    ModSandboxAttestationDeltaKind, ModSandboxAttestationDeltaLockPolicy,
    ModSandboxAttestationDeltaOpKind, ModSandboxAttestationDeltaPatchAction,
    ModSandboxAttestationDeltaPatchCodecError, ModSandboxAttestationDeltaPatchError,
    ModSandboxAttestationDeltaPatchIntent, ModSandboxAttestationDeltaPatchViewModel,
    ModSandboxAttestationDeltaReviewPhase, ModSandboxAttestationDeltaReviewStatus,
    ModSandboxAttestationDeltaReviewVerdict, ModSandboxAttestationDeltaRevocationSeverity,
    ModSandboxAttestationDeltaRevocationTargetKind, ModSandboxAttestationDeltaRiskKind,
    ModSandboxAttestationDeltaRiskSeverity, ModSandboxAttestationDeltaSignaturePolicy,
    ModSandboxAttestationDeltaSortOrder, ModSandboxAttestationDeltaTrustTier,
    ModSandboxAttestationDiffLineKind, compute_mod_sandbox_attestation_delta_batch_token,
    compute_mod_sandbox_attestation_delta_decision_token,
    format_mod_sandbox_attestation_delta_patch_summary,
    format_mod_sandbox_attestation_delta_patch_summary_into,
    format_mod_sandbox_attestation_delta_patch_view_json,
    format_mod_sandbox_attestation_delta_patch_view_json_into,
    format_mod_sandbox_attestation_delta_patch_view_ron,
    format_mod_sandbox_attestation_delta_patch_view_ron_into,
    parse_mod_sandbox_attestation_delta_patch_view_json_strict,
    parse_mod_sandbox_attestation_delta_patch_view_ron_strict,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn sample_clean_batch(patch_id: &str, sequence: u64) -> ModSandboxAttestationDeltaBatchInput {
    let base_digest = hex64('a');
    let payload_digest = hex64('b');
    let content_digest = hex64('c');
    let mut tags = BTreeSet::new();
    tags.insert("security".to_string());
    tags.insert("attestation".to_string());
    let mut metadata = BTreeMap::new();
    metadata.insert("channel".to_string(), "stable".to_string());
    ModSandboxAttestationDeltaBatchInput {
        patch_id: patch_id.to_string(),
        sequence,
        logical_timestamp_ticks: 1000 + sequence * 10,
        base_baseline_id: "baseline-main".to_string(),
        base_baseline_sequence: 10,
        base_baseline_blake3_hex: base_digest.clone(),
        expected_base_baseline_blake3_hex: Some(base_digest),
        base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Community,
        target_baseline_sequence: 11,
        target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
        payload_blake3_hex: payload_digest.clone(),
        expected_payload_blake3_hex: Some(payload_digest),
        content_blake3_hex: content_digest.clone(),
        expected_content_blake3_hex: Some(content_digest),
        preflight_audit_status: ModSandboxAttestationDeltaAuditStatus::Approved,
        rollback_plan_available: true,
        rollback_digest_blake3: Some(hex64('d')),
        applied_to_active: false,
        allow_sequence_regression: false,
        allow_trust_tier_downgrade: false,
        allow_signature_policy_downgrade: false,
        allow_protected_mutation: false,
        allow_immutable_mutation: false,
        allow_revocation_rollback: false,
        allow_high_risk_revocation_removal: false,
        approved_protected_anchors: BTreeSet::new(),
        approved_protected_mods: BTreeSet::new(),
        notes: "routine attestation delta".to_string(),
        tags,
        metadata,
    }
}

fn sample_entry_trust_anchor_add(
    entry_id: &str,
    patch_id: &str,
    anchor_id: &str,
) -> ModSandboxAttestationDeltaEntryInput {
    let mut prefixes = BTreeSet::new();
    prefixes.insert("community.".to_string());
    ModSandboxAttestationDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModSandboxAttestationDeltaKind::TrustAnchor,
        op_kind: ModSandboxAttestationDeltaOpKind::Add,
        anchor_id: Some(anchor_id.to_string()),
        mod_id: None,
        issuer_id: Some("issuer.community".to_string()),
        revocation_key: None,
        revocation_target_kind: None,
        revocation_target: None,
        effective_lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
        base_lock_policy: None,
        target_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Unlocked),
        base_trust_tier: None,
        target_trust_tier: Some(ModSandboxAttestationDeltaTrustTier::Verified),
        base_signature_policy: None,
        target_signature_policy: Some(ModSandboxAttestationDeltaSignaturePolicy::Ed25519),
        base_max_chain_depth: None,
        target_max_chain_depth: Some(3),
        base_public_key_digest_blake3_hex: None,
        target_public_key_digest_blake3_hex: Some(hex64('1')),
        base_allowed_mod_prefixes: BTreeSet::new(),
        target_allowed_mod_prefixes: prefixes,
        base_attestation_digest_blake3_hex: None,
        target_attestation_digest_blake3_hex: None,
        base_package_digest_blake3_hex: None,
        target_package_digest_blake3_hex: None,
        base_policy_digest_blake3_hex: None,
        target_policy_digest_blake3_hex: None,
        base_issued_epoch: None,
        target_issued_epoch: None,
        base_valid_until_epoch: None,
        target_valid_until_epoch: None,
        base_revocation_severity: None,
        target_revocation_severity: None,
        base_revoked_at_epoch: None,
        target_revoked_at_epoch: None,
        base_baseline_sequence: None,
        target_baseline_sequence: None,
        base_notes: None,
        target_notes: Some("add verified community anchor".to_string()),
        reason: "onboard verified partner".to_string(),
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModSandboxAttestationDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

fn sample_entry_attestation_update(
    entry_id: &str,
    patch_id: &str,
    mod_id: &str,
    lock_policy: ModSandboxAttestationDeltaLockPolicy,
    base_tier: ModSandboxAttestationDeltaTrustTier,
    target_tier: ModSandboxAttestationDeltaTrustTier,
) -> ModSandboxAttestationDeltaEntryInput {
    ModSandboxAttestationDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModSandboxAttestationDeltaKind::AttestationRecord,
        op_kind: ModSandboxAttestationDeltaOpKind::Update,
        anchor_id: Some("anchor.core.root".to_string()),
        mod_id: Some(mod_id.to_string()),
        issuer_id: Some("issuer.official".to_string()),
        revocation_key: None,
        revocation_target_kind: None,
        revocation_target: None,
        effective_lock_policy: lock_policy,
        base_lock_policy: Some(lock_policy),
        target_lock_policy: Some(lock_policy),
        base_trust_tier: Some(base_tier),
        target_trust_tier: Some(target_tier),
        base_signature_policy: Some(ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig),
        target_signature_policy: Some(ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig),
        base_max_chain_depth: None,
        target_max_chain_depth: None,
        base_public_key_digest_blake3_hex: None,
        target_public_key_digest_blake3_hex: None,
        base_allowed_mod_prefixes: BTreeSet::new(),
        target_allowed_mod_prefixes: BTreeSet::new(),
        base_attestation_digest_blake3_hex: Some(hex64('2')),
        target_attestation_digest_blake3_hex: Some(hex64('3')),
        base_package_digest_blake3_hex: Some(hex64('4')),
        target_package_digest_blake3_hex: Some(hex64('5')),
        base_policy_digest_blake3_hex: Some(hex64('6')),
        target_policy_digest_blake3_hex: Some(hex64('7')),
        base_issued_epoch: Some(100),
        target_issued_epoch: Some(110),
        base_valid_until_epoch: Some(500),
        target_valid_until_epoch: Some(600),
        base_revocation_severity: None,
        target_revocation_severity: None,
        base_revoked_at_epoch: None,
        target_revoked_at_epoch: None,
        base_baseline_sequence: None,
        target_baseline_sequence: None,
        base_notes: Some("v1 attestation".to_string()),
        target_notes: Some("v2 attestation".to_string()),
        reason: "refresh signed package".to_string(),
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModSandboxAttestationDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: vec![ModSandboxAttestationDeltaAnnotationInput {
            author: "sec-bot".to_string(),
            body: "initial automated check".to_string(),
            revision: 1,
        }],
    }
}

fn sample_entry_revocation_remove(
    entry_id: &str,
    patch_id: &str,
    revocation_key: &str,
    severity: ModSandboxAttestationDeltaRevocationSeverity,
) -> ModSandboxAttestationDeltaEntryInput {
    ModSandboxAttestationDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModSandboxAttestationDeltaKind::Revocation,
        op_kind: ModSandboxAttestationDeltaOpKind::Remove,
        anchor_id: None,
        mod_id: Some("mod.rogue.script".to_string()),
        issuer_id: Some("issuer.secops".to_string()),
        revocation_key: Some(revocation_key.to_string()),
        revocation_target_kind: Some(ModSandboxAttestationDeltaRevocationTargetKind::ModId),
        revocation_target: Some("mod.rogue.script".to_string()),
        effective_lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
        base_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Unlocked),
        target_lock_policy: None,
        base_trust_tier: None,
        target_trust_tier: None,
        base_signature_policy: None,
        target_signature_policy: None,
        base_max_chain_depth: None,
        target_max_chain_depth: None,
        base_public_key_digest_blake3_hex: None,
        target_public_key_digest_blake3_hex: None,
        base_allowed_mod_prefixes: BTreeSet::new(),
        target_allowed_mod_prefixes: BTreeSet::new(),
        base_attestation_digest_blake3_hex: None,
        target_attestation_digest_blake3_hex: None,
        base_package_digest_blake3_hex: None,
        target_package_digest_blake3_hex: None,
        base_policy_digest_blake3_hex: None,
        target_policy_digest_blake3_hex: None,
        base_issued_epoch: None,
        target_issued_epoch: None,
        base_valid_until_epoch: None,
        target_valid_until_epoch: None,
        base_revocation_severity: Some(severity),
        target_revocation_severity: None,
        base_revoked_at_epoch: Some(250),
        target_revoked_at_epoch: None,
        base_baseline_sequence: None,
        target_baseline_sequence: None,
        base_notes: Some("compromised build".to_string()),
        target_notes: None,
        reason: "lift revocation".to_string(),
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModSandboxAttestationDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

fn sample_entry_baseline_policy(
    entry_id: &str,
    patch_id: &str,
    base_seq: u64,
    target_seq: u64,
    base_tier: ModSandboxAttestationDeltaTrustTier,
    target_tier: ModSandboxAttestationDeltaTrustTier,
) -> ModSandboxAttestationDeltaEntryInput {
    ModSandboxAttestationDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModSandboxAttestationDeltaKind::BaselinePolicy,
        op_kind: ModSandboxAttestationDeltaOpKind::Update,
        anchor_id: None,
        mod_id: None,
        issuer_id: None,
        revocation_key: None,
        revocation_target_kind: None,
        revocation_target: None,
        effective_lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
        base_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Unlocked),
        target_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Unlocked),
        base_trust_tier: Some(base_tier),
        target_trust_tier: Some(target_tier),
        base_signature_policy: None,
        target_signature_policy: None,
        base_max_chain_depth: None,
        target_max_chain_depth: None,
        base_public_key_digest_blake3_hex: None,
        target_public_key_digest_blake3_hex: None,
        base_allowed_mod_prefixes: BTreeSet::new(),
        target_allowed_mod_prefixes: BTreeSet::new(),
        base_attestation_digest_blake3_hex: None,
        target_attestation_digest_blake3_hex: None,
        base_package_digest_blake3_hex: None,
        target_package_digest_blake3_hex: None,
        base_policy_digest_blake3_hex: None,
        target_policy_digest_blake3_hex: None,
        base_issued_epoch: None,
        target_issued_epoch: None,
        base_valid_until_epoch: None,
        target_valid_until_epoch: None,
        base_revocation_severity: None,
        target_revocation_severity: None,
        base_revoked_at_epoch: None,
        target_revoked_at_epoch: None,
        base_baseline_sequence: Some(base_seq),
        target_baseline_sequence: Some(target_seq),
        base_notes: Some("baseline v10".to_string()),
        target_notes: Some("baseline v11".to_string()),
        reason: "advance baseline minimum tier".to_string(),
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModSandboxAttestationDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

#[test]
fn order_invariance_filtering_sorting_and_safe_pagination() {
    let batches_fwd = vec![
        sample_clean_batch("patch-alpha", 1),
        sample_clean_batch("patch-beta", 2),
    ];
    let entries_fwd = vec![
        sample_entry_trust_anchor_add("e-anchor", "patch-alpha", "anchor.community.01"),
        sample_entry_attestation_update(
            "e-attest",
            "patch-alpha",
            "core.physics",
            ModSandboxAttestationDeltaLockPolicy::Protected,
            ModSandboxAttestationDeltaTrustTier::Official,
            ModSandboxAttestationDeltaTrustTier::Community,
        ),
        sample_entry_revocation_remove(
            "e-revoke",
            "patch-beta",
            "rev:mod.rogue.script",
            ModSandboxAttestationDeltaRevocationSeverity::Critical,
        ),
        sample_entry_baseline_policy(
            "e-policy",
            "patch-beta",
            10,
            11,
            ModSandboxAttestationDeltaTrustTier::Community,
            ModSandboxAttestationDeltaTrustTier::Verified,
        ),
    ];

    let mut batches_rev = batches_fwd.clone();
    batches_rev.reverse();
    let mut entries_rev = entries_fwd.clone();
    entries_rev.reverse();

    let vm_fwd = ModSandboxAttestationDeltaPatchViewModel::new(batches_fwd, entries_fwd);
    let vm_rev = ModSandboxAttestationDeltaPatchViewModel::new(batches_rev, entries_rev);

    let view_fwd = vm_fwd.snapshot();
    let view_rev = vm_rev.snapshot();

    assert_eq!(view_fwd.state_digest_blake3, view_rev.state_digest_blake3);
    assert_eq!(view_fwd.view_digest_blake3, view_rev.view_digest_blake3);
    assert_eq!(
        view_fwd.diff_summary.diff_digest_blake3,
        view_rev.diff_summary.diff_digest_blake3
    );
    assert_eq!(view_fwd.items, view_rev.items);
    assert_eq!(view_fwd.summary.total_entries, 4);
    assert_eq!(view_fwd.summary.total_batches, 2);

    // Filter by ASCII case-insensitive search + multi-dimensional flags
    let mut vm = vm_fwd;
    vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetFilter(
        ModSandboxAttestationDeltaFilter {
            search_query: Some("CORE.PHYSICS".to_string()),
            only_unapproved_protected_or_downgrade: true,
            only_annotated: true,
            ..Default::default()
        },
    ))
    .expect("filter action succeeds");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].entry_id, "e-attest");
    assert_eq!(
        filtered.items[0].verdict,
        ModSandboxAttestationDeltaReviewVerdict::Blocked
    );

    // Filter by high-risk revocations
    vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetFilter(
        ModSandboxAttestationDeltaFilter {
            only_high_risk_revocations: true,
            ..Default::default()
        },
    ))
    .expect("high-risk revocation filter succeeds");
    let rev_view = vm.snapshot();
    assert_eq!(rev_view.items.len(), 1);
    assert_eq!(rev_view.items[0].entry_id, "e-revoke");

    // Clear filter and exercise all sort orders + pagination clamping
    vm.dispatch(ModSandboxAttestationDeltaPatchAction::ClearFilter)
        .expect("clear filter");
    for order in [
        ModSandboxAttestationDeltaSortOrder::RiskThenAnchor,
        ModSandboxAttestationDeltaSortOrder::AnchorAsc,
        ModSandboxAttestationDeltaSortOrder::PatchSeqDesc,
        ModSandboxAttestationDeltaSortOrder::TrustTierDescThenAnchor,
        ModSandboxAttestationDeltaSortOrder::ReviewStatusThenRisk,
        ModSandboxAttestationDeltaSortOrder::KindThenOpAsc,
    ] {
        vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetSortOrder(order))
            .expect("set sort order");
        assert_eq!(vm.snapshot().items.len(), 4);
    }

    // Safe pagination clamping: 0 -> 1, 999 -> MAX_PAGE_SIZE, page 99 -> last page
    vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetPageSize(0))
        .expect("page size 0 clamped");
    assert_eq!(vm.snapshot().pagination.page_size, 1);
    assert_eq!(vm.snapshot().pagination.total_pages, 4);

    vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetPage(99))
        .expect("out-of-range page clamped");
    let last_page = vm.snapshot();
    assert_eq!(last_page.pagination.page_index, 3);
    assert!(last_page.pagination.has_prev);
    assert!(!last_page.pagination.has_next);
    assert_eq!(last_page.items.len(), 1);

    vm.dispatch(ModSandboxAttestationDeltaPatchAction::SetPageSize(999))
        .expect("page size clamped to max");
    assert_eq!(
        vm.snapshot().pagination.page_size,
        MOD_SANDBOX_ATTESTATION_DELTA_MAX_PAGE_SIZE
    );
}

#[test]
fn diagnostics_whitelist_gates_and_dual_layer_digest_drift() {
    // 1. Batch with baseline digest drift + payload digest mismatch + preflight blocked
    let mut bad_batch = sample_clean_batch("patch-tampered", 5);
    bad_batch.expected_base_baseline_blake3_hex = Some(hex64('f'));
    bad_batch.expected_payload_blake3_hex = Some(hex64('e'));
    bad_batch.preflight_audit_status = ModSandboxAttestationDeltaAuditStatus::Blocked;

    let mut invalid_entry =
        sample_entry_trust_anchor_add("e-bad-anchor", "patch-tampered", "anchor.bad");
    invalid_entry.target_max_chain_depth = Some(99);
    invalid_entry.target_public_key_digest_blake3_hex = Some("not-a-hex-digest".to_string());
    invalid_entry.effective_lock_policy = ModSandboxAttestationDeltaLockPolicy::Immutable;
    invalid_entry.op_kind = ModSandboxAttestationDeltaOpKind::Remove;

    let vm_bad =
        ModSandboxAttestationDeltaPatchViewModel::new(vec![bad_batch], vec![invalid_entry]);
    let bad_view = vm_bad.snapshot();
    let item = &bad_view.items[0];
    let kinds: BTreeSet<_> = item.risk_flags.iter().map(|r| r.kind).collect();
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::BaseBaselineDigestDrift));
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::PatchDigestIntegrityMismatch));
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::PreflightAuditBlocked));
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::InvalidChainDepth));
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::InvalidDigestHex));
    assert!(kinds.contains(&ModSandboxAttestationDeltaRiskKind::ImmutableMutationUnapproved));
    assert_eq!(
        item.verdict,
        ModSandboxAttestationDeltaReviewVerdict::Blocked
    );
    assert!(bad_view.batches[0].base_digest_drifted);
    assert!(!bad_view.batches[0].dual_digest_verified);

    // 2. Whitelist approval clears ProtectedMutationUnapproved & downgrade gates when permitted
    let mut approved_batch = sample_clean_batch("patch-approved", 6);
    approved_batch
        .approved_protected_mods
        .insert("core.physics".to_string());
    approved_batch.allow_trust_tier_downgrade = true;

    let protected_entry = sample_entry_attestation_update(
        "e-protected-ok",
        "patch-approved",
        "core.physics",
        ModSandboxAttestationDeltaLockPolicy::Protected,
        ModSandboxAttestationDeltaTrustTier::Official,
        ModSandboxAttestationDeltaTrustTier::Verified,
    );
    let vm_ok =
        ModSandboxAttestationDeltaPatchViewModel::new(vec![approved_batch], vec![protected_entry]);
    let ok_item = &vm_ok.snapshot().items[0];
    assert!(
        !ok_item
            .risk_flags
            .iter()
            .any(|r| r.severity == ModSandboxAttestationDeltaRiskSeverity::Blocking),
        "whitelisted protected mod with downgrade allowed should have no blocking risks: {:?}",
        ok_item.risk_flags
    );
    assert_eq!(
        ok_item.verdict,
        ModSandboxAttestationDeltaReviewVerdict::Ready
    );
}

#[test]
fn forward_diff_lines_and_inverse_rollback_preview() {
    let batch = sample_clean_batch("patch-diff", 3);
    let entries = vec![
        sample_entry_trust_anchor_add("e-add", "patch-diff", "anchor.new"),
        sample_entry_attestation_update(
            "e-upd",
            "patch-diff",
            "mod.quest",
            ModSandboxAttestationDeltaLockPolicy::Unlocked,
            ModSandboxAttestationDeltaTrustTier::Community,
            ModSandboxAttestationDeltaTrustTier::Verified,
        ),
        sample_entry_revocation_remove(
            "e-rem",
            "patch-diff",
            "rev:mod.rogue.script",
            ModSandboxAttestationDeltaRevocationSeverity::Advisory,
        ),
        sample_entry_baseline_policy(
            "e-pol",
            "patch-diff",
            10,
            11,
            ModSandboxAttestationDeltaTrustTier::Community,
            ModSandboxAttestationDeltaTrustTier::Verified,
        ),
    ];

    let vm = ModSandboxAttestationDeltaPatchViewModel::new(vec![batch], entries);
    let view = vm.snapshot();
    let by_id: BTreeMap<_, _> = view
        .items
        .iter()
        .map(|i| (i.entry_id.as_str(), i))
        .collect();

    // Add -> inverse preview has Removed lines
    let add_item = by_id["e-add"];
    assert!(
        add_item
            .diff_lines
            .iter()
            .any(|l| l.kind == ModSandboxAttestationDiffLineKind::Added)
    );
    assert!(add_item.rollback_preview.eligible);
    assert!(
        add_item
            .rollback_preview
            .preview_lines
            .iter()
            .any(|l| l.kind == ModSandboxAttestationDiffLineKind::Removed)
    );

    // Update -> inverse preview swaps before/after
    let upd_item = by_id["e-upd"];
    assert!(upd_item.rollback_preview.eligible);
    let tier_fwd = upd_item
        .diff_lines
        .iter()
        .find(|l| l.field == "trust_tier")
        .expect("trust_tier diff line");
    let tier_inv = upd_item
        .rollback_preview
        .preview_lines
        .iter()
        .find(|l| l.field == "trust_tier")
        .expect("inverse trust_tier diff line");
    assert_eq!(tier_fwd.before, tier_inv.after);
    assert_eq!(tier_fwd.after, tier_inv.before);

    // Remove -> inverse preview has Added lines
    let rem_item = by_id["e-rem"];
    assert!(rem_item.rollback_preview.eligible);
    assert!(
        rem_item
            .rollback_preview
            .preview_lines
            .iter()
            .any(|l| l.kind == ModSandboxAttestationDiffLineKind::Added)
    );

    // BaselinePolicy -> has sequence & trust_tier diff
    let pol_item = by_id["e-pol"];
    assert!(
        pol_item
            .diff_lines
            .iter()
            .any(|l| l.field == "baseline_sequence")
    );
}

#[test]
fn two_phase_single_and_batch_decision_state_machine_and_annotations() {
    let mut batch = sample_clean_batch("patch-review", 4);
    batch.allow_revocation_rollback = true;

    let e_ok_1 = sample_entry_trust_anchor_add("e-ok-1", "patch-review", "anchor.one");
    let mut e_ok_2 = sample_entry_trust_anchor_add("e-ok-2", "patch-review", "anchor.two");
    e_ok_2.rollback_supported = false;
    let e_blocked = sample_entry_attestation_update(
        "e-blocked",
        "patch-review",
        "core.kernel",
        ModSandboxAttestationDeltaLockPolicy::Protected,
        ModSandboxAttestationDeltaTrustTier::CoreSystem,
        ModSandboxAttestationDeltaTrustTier::Community,
    );

    let mut vm =
        ModSandboxAttestationDeltaPatchViewModel::new(vec![batch], vec![e_ok_1, e_ok_2, e_blocked]);

    // 1. Blocked entry cannot begin Approve
    let err = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::BeginDecision {
            entry_id: "e-blocked".to_string(),
            target: ModSandboxAttestationDeltaDecisionTarget::Approve,
            reason: "force approve".to_string(),
        })
        .unwrap_err();
    assert!(matches!(
        err,
        ModSandboxAttestationDeltaPatchError::BlockedByRiskFlags { .. }
    ));

    // 2. Rollback-ineligible entry cannot begin Rollback
    let err = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::BeginDecision {
            entry_id: "e-ok-2".to_string(),
            target: ModSandboxAttestationDeltaDecisionTarget::Rollback,
            reason: "rollback unsupported".to_string(),
        })
        .unwrap_err();
    assert!(matches!(
        err,
        ModSandboxAttestationDeltaPatchError::RollbackNotSupported(_)
    ));

    // 3. Valid single two-phase Approve with stale revision & invalid token rejection
    let begin_out = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::BeginDecision {
            entry_id: "e-ok-1".to_string(),
            target: ModSandboxAttestationDeltaDecisionTarget::Approve,
            reason: "verified anchor".to_string(),
        })
        .expect("begin decision");
    assert!(begin_out.changed);
    let view = vm.snapshot();
    assert_eq!(
        view.decision_state.phase,
        ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation
    );
    let token = view
        .decision_state
        .expected_token
        .clone()
        .expect("confirmation token present");
    let expected_token = compute_mod_sandbox_attestation_delta_decision_token(
        &view.state_digest_blake3,
        "e-ok-1",
        ModSandboxAttestationDeltaDecisionTarget::Approve,
        begin_out.view_revision,
    );
    assert_eq!(token, expected_token);

    // Stale revision rejected
    let stale_err = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::ConfirmDecision {
            token: token.clone(),
            expected_revision: begin_out.view_revision.saturating_sub(1),
        })
        .unwrap_err();
    assert!(matches!(
        stale_err,
        ModSandboxAttestationDeltaPatchError::StaleViewRevision { .. }
    ));

    // Invalid token rejected
    let bad_tok_err = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::ConfirmDecision {
            token: "0000000000000000".to_string(),
            expected_revision: begin_out.view_revision,
        })
        .unwrap_err();
    assert!(matches!(
        bad_tok_err,
        ModSandboxAttestationDeltaPatchError::InvalidConfirmationToken
    ));

    // Confirm succeeds
    let confirm_out = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::ConfirmDecision {
            token,
            expected_revision: begin_out.view_revision,
        })
        .expect("confirm decision");
    assert!(confirm_out.changed);
    assert!(matches!(
        confirm_out.emitted_intents.as_slice(),
        [ModSandboxAttestationDeltaPatchIntent::DecisionCommitted {
            entry_id,
            new_status: ModSandboxAttestationDeltaReviewStatus::Approved,
            ..
        }] if entry_id == "e-ok-1"
    ));

    // 4. Batch decision two-phase Defer
    let batch_begin = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::BeginBatchDecision {
            entry_ids: vec!["e-ok-2".to_string(), "e-blocked".to_string()],
            target: ModSandboxAttestationDeltaDecisionTarget::Defer,
            reason: "defer for security council".to_string(),
        })
        .expect("begin batch decision");
    let batch_view = vm.snapshot();
    let batch_token = batch_view
        .batch_decision_state
        .expected_token
        .clone()
        .expect("batch token");
    let expected_batch_token = compute_mod_sandbox_attestation_delta_batch_token(
        &batch_view.state_digest_blake3,
        &["e-blocked".to_string(), "e-ok-2".to_string()],
        ModSandboxAttestationDeltaDecisionTarget::Defer,
        batch_begin.view_revision,
    );
    assert_eq!(batch_token, expected_batch_token);

    let batch_confirm = vm
        .dispatch(
            ModSandboxAttestationDeltaPatchAction::ConfirmBatchDecision {
                token: batch_token,
                expected_revision: batch_begin.view_revision,
            },
        )
        .expect("confirm batch decision");
    assert!(matches!(
        batch_confirm.emitted_intents.as_slice(),
        [
            ModSandboxAttestationDeltaPatchIntent::BatchDecisionCommitted {
                new_status: ModSandboxAttestationDeltaReviewStatus::Deferred,
                ..
            }
        ]
    ));

    // 5. Annotation CRUD + drain_pending_intents
    let add_ann = vm
        .dispatch(ModSandboxAttestationDeltaPatchAction::AddAnnotation {
            entry_id: "e-ok-1".to_string(),
            author: "reviewer".to_string(),
            body: "looks solid".to_string(),
        })
        .expect("add annotation");
    let ann_id = match add_ann.emitted_intents.as_slice() {
        [ModSandboxAttestationDeltaPatchIntent::AnnotationAdded { annotation_id, .. }] => {
            annotation_id.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(ModSandboxAttestationDeltaPatchAction::RemoveAnnotation {
        entry_id: "e-ok-1".to_string(),
        annotation_id: ann_id,
    })
    .expect("remove annotation");

    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 4);
    assert!(vm.drain_pending_intents().is_empty());
}

#[test]
fn canonical_lf_export_into_buffer_reuse_and_strict_roundtrip_validation() {
    let batch = sample_clean_batch("patch-codec", 7);
    let entries = vec![
        sample_entry_trust_anchor_add("e-1", "patch-codec", "anchor.codec"),
        sample_entry_attestation_update(
            "e-2",
            "patch-codec",
            "mod.codec",
            ModSandboxAttestationDeltaLockPolicy::Unlocked,
            ModSandboxAttestationDeltaTrustTier::Community,
            ModSandboxAttestationDeltaTrustTier::Verified,
        ),
    ];
    let vm = ModSandboxAttestationDeltaPatchViewModel::new(vec![batch], entries);
    let view = vm.snapshot();
    assert_eq!(
        view.schema_version,
        MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION
    );

    // Summary LF + dirty buffer reuse
    let summary_a = format_mod_sandbox_attestation_delta_patch_summary(&view);
    assert!(!summary_a.contains('\r'));
    let mut dirty = "STALE_GARBAGE\r\n".to_string();
    format_mod_sandbox_attestation_delta_patch_summary_into(&view, &mut dirty);
    assert_eq!(summary_a, dirty);

    // JSON LF + dirty buffer reuse + strict roundtrip
    let json_a = format_mod_sandbox_attestation_delta_patch_view_json(&view);
    assert!(!json_a.contains('\r'));
    dirty = "DIRTY_JSON".to_string();
    format_mod_sandbox_attestation_delta_patch_view_json_into(&view, &mut dirty);
    assert_eq!(json_a, dirty);
    let parsed_json = parse_mod_sandbox_attestation_delta_patch_view_json_strict(&json_a)
        .expect("strict JSON roundtrip");
    assert_eq!(parsed_json, view);

    // RON LF + dirty buffer reuse + strict roundtrip
    let ron_a = format_mod_sandbox_attestation_delta_patch_view_ron(&view);
    assert!(!ron_a.contains('\r'));
    dirty = "DIRTY_RON".to_string();
    format_mod_sandbox_attestation_delta_patch_view_ron_into(&view, &mut dirty);
    assert_eq!(ron_a, dirty);
    let parsed_ron = parse_mod_sandbox_attestation_delta_patch_view_ron_strict(&ron_a)
        .expect("strict RON roundtrip");
    assert_eq!(parsed_ron, view);

    // Reject unknown field in JSON & RON
    let unknown_json = json_a.replacen(
        "\"schema_version\":",
        "\"rogue_field\":1,\"schema_version\":",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_json_strict(&unknown_json),
        Err(ModSandboxAttestationDeltaPatchCodecError::UnknownField(_))
    ));

    let unknown_ron = ron_a.replacen("schema_version:", "rogue_field: 1,\n  schema_version:", 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_ron_strict(&unknown_ron),
        Err(ModSandboxAttestationDeltaPatchCodecError::UnknownField(_))
    ));

    // Reject float in JSON
    let float_json = json_a.replacen("\"view_revision\": 1", "\"view_revision\": 1.5", 1);
    assert_ne!(float_json, json_a);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_json_strict(&float_json),
        Err(ModSandboxAttestationDeltaPatchCodecError::FloatNotAllowed(
            _
        ))
    ));

    // Reject duplicate field in JSON
    let dup_json = json_a.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert_ne!(dup_json, json_a);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_json_strict(&dup_json),
        Err(ModSandboxAttestationDeltaPatchCodecError::DuplicateField(_))
    ));

    // Reject schema version mismatch
    let bad_ver_json = json_a.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
    assert_ne!(bad_ver_json, json_a);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_json_strict(&bad_ver_json),
        Err(
            ModSandboxAttestationDeltaPatchCodecError::SchemaVersionMismatch {
                expected: 1,
                actual: 99
            }
        )
    ));

    // Reject view digest tampering
    let tampered_digest = if view.view_digest_blake3.starts_with('0') {
        format!("1{}", &view.view_digest_blake3[1..])
    } else {
        format!("0{}", &view.view_digest_blake3[1..])
    };
    let tampered_json = json_a.replacen(&view.view_digest_blake3, &tampered_digest, 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_view_json_strict(&tampered_json),
        Err(ModSandboxAttestationDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));
}

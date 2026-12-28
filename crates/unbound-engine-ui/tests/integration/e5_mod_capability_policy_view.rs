use std::collections::BTreeSet;

use unbound_engine_ui::{
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
    MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
    MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION, ModCapabilityDispositionTarget,
    ModCapabilityHostKind, ModCapabilityHotReloadPolicy, ModCapabilityIsolationLevel,
    ModCapabilityPolicyAction, ModCapabilityPolicyCodecError, ModCapabilityPolicyEntryInput,
    ModCapabilityPolicyError, ModCapabilityPolicyFilter, ModCapabilityPolicyIntent,
    ModCapabilityPolicySortOrder, ModCapabilityPolicyViewModel, ModCapabilityReviewPhase,
    ModCapabilityReviewStatus, ModCapabilityReviewVerdict, ModCapabilityScriptBudgetView,
    ModCapabilityViolationKind, ModCapabilityViolationSeverity, ModCapabilityViolationView,
    compute_capability_policy_approval_token, diff_mod_capability_policy_views,
    format_mod_capability_policy_summary, format_mod_capability_policy_summary_into,
    format_mod_capability_policy_view_json, format_mod_capability_policy_view_json_into,
    format_mod_capability_policy_view_ron, format_mod_capability_policy_view_ron_into,
    parse_mod_capability_policy_view_json_strict, parse_mod_capability_policy_view_ron_strict,
};

fn str_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

fn host_set(items: &[ModCapabilityHostKind]) -> BTreeSet<ModCapabilityHostKind> {
    items.iter().copied().collect()
}

fn clean_policy_entry() -> ModCapabilityPolicyEntryInput {
    ModCapabilityPolicyEntryInput {
        policy_id: "policy.alpha.clean".to_string(),
        mod_id: "mod.alpha".to_string(),
        display_name: "Alpha Combat Pack".to_string(),
        policy_version: 1,
        isolation_level: ModCapabilityIsolationLevel::StrictSandbox,
        fs_read_scopes: str_set(&["assets/alpha/", "data/alpha/"]),
        fs_write_scopes: str_set(&["saves/alpha/"]),
        network_outbound_enabled: false,
        network_domain_allowlist: BTreeSet::new(),
        script_budget: ModCapabilityScriptBudgetView {
            max_ops_per_tick: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
            max_heap_bytes: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES,
            max_frame_budget_us: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
            max_call_depth: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
        },
        localization_override_allowed: true,
        localization_namespaces: str_set(&["mod.alpha.ui"]),
        hot_reload_policy: ModCapabilityHotReloadPolicy::AssetsOnly,
        host_capabilities: host_set(&[
            ModCapabilityHostKind::ReadVfsAssets,
            ModCapabilityHostKind::RegisterUiWidget,
            ModCapabilityHostKind::LocalizationOverride,
        ]),
        approved_dangerous_capabilities: BTreeSet::new(),
        tags: str_set(&["combat", "verified"]),
        notes: "Baseline safe combat pack".to_string(),
        initial_review_status: ModCapabilityReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

fn warning_policy_entry() -> ModCapabilityPolicyEntryInput {
    ModCapabilityPolicyEntryInput {
        policy_id: "policy.beta.network_warn".to_string(),
        mod_id: "mod.beta".to_string(),
        display_name: "Beta Telemetry Pack".to_string(),
        policy_version: 2,
        isolation_level: ModCapabilityIsolationLevel::StandardSandbox,
        fs_read_scopes: str_set(&["assets/beta/"]),
        fs_write_scopes: BTreeSet::new(),
        network_outbound_enabled: true,
        network_domain_allowlist: str_set(&["api.beta-mod.example"]),
        script_budget: ModCapabilityScriptBudgetView {
            max_ops_per_tick: 200_000,
            max_heap_bytes: 16 * 1024 * 1024,
            max_frame_budget_us: 6_000,
            max_call_depth: 96,
        },
        localization_override_allowed: false,
        localization_namespaces: BTreeSet::new(),
        hot_reload_policy: ModCapabilityHotReloadPolicy::ScriptsAndAssets,
        host_capabilities: host_set(&[ModCapabilityHostKind::ReadVfsAssets]),
        approved_dangerous_capabilities: BTreeSet::new(),
        tags: str_set(&["telemetry", "network"]),
        notes: "Enables outbound network without declaring host capability".to_string(),
        initial_review_status: ModCapabilityReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

fn blocking_policy_entry() -> ModCapabilityPolicyEntryInput {
    ModCapabilityPolicyEntryInput {
        policy_id: "policy.gamma.escalation".to_string(),
        mod_id: "mod.gamma".to_string(),
        display_name: "Gamma Native Bridge".to_string(),
        policy_version: 3,
        isolation_level: ModCapabilityIsolationLevel::UnrestrictedHost,
        fs_read_scopes: str_set(&["assets/gamma/"]),
        fs_write_scopes: str_set(&["../escape/secrets", "saves/gamma/"]),
        network_outbound_enabled: true,
        network_domain_allowlist: str_set(&["*"]),
        script_budget: ModCapabilityScriptBudgetView {
            max_ops_per_tick: 1_000_000,
            max_heap_bytes: 128 * 1024 * 1024,
            max_frame_budget_us: 20_000,
            max_call_depth: 256,
        },
        localization_override_allowed: true,
        localization_namespaces: str_set(&["core.system"]),
        hot_reload_policy: ModCapabilityHotReloadPolicy::FullRuntime,
        host_capabilities: host_set(&[
            ModCapabilityHostKind::ReadVfsAssets,
            ModCapabilityHostKind::LoadNativePlugin,
            ModCapabilityHostKind::CrossModIpc,
        ]),
        approved_dangerous_capabilities: BTreeSet::new(),
        tags: str_set(&["native", "high-risk"]),
        notes: "Requests unapproved FFI and parent traversal write".to_string(),
        initial_review_status: ModCapabilityReviewStatus::Pending,
        extra_violations: vec![ModCapabilityViolationView {
            violation_id: "ext.gamma.audit_flag".to_string(),
            kind: ModCapabilityViolationKind::IsolationLevelMismatch,
            severity: ModCapabilityViolationSeverity::Error,
            rule_code: "E_CAP_EXT_AUDIT_FLAG".to_string(),
            field: "isolation_level".to_string(),
            offending_value: "unrestricted_host".to_string(),
            detail: "Upstream audit flagged isolation downgrade".to_string(),
            resolved: false,
        }],
    }
}

fn sample_entries() -> Vec<ModCapabilityPolicyEntryInput> {
    vec![
        clean_policy_entry(),
        warning_policy_entry(),
        blocking_policy_entry(),
    ]
}

#[test]
fn projection_detects_violations_verdicts_and_is_order_invariant() {
    let forward_vm = ModCapabilityPolicyViewModel::new(sample_entries());
    let reversed_entries = vec![
        blocking_policy_entry(),
        clean_policy_entry(),
        warning_policy_entry(),
    ];
    let reversed_vm = ModCapabilityPolicyViewModel::new(reversed_entries);

    let forward_view = forward_vm.snapshot();
    let reversed_view = reversed_vm.snapshot();

    assert_eq!(
        forward_view.schema_version,
        MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION
    );
    assert_eq!(
        forward_vm.state_digest_blake3(),
        reversed_vm.state_digest_blake3()
    );
    assert_eq!(
        forward_view.state_digest_blake3,
        reversed_view.state_digest_blake3
    );
    assert_eq!(
        forward_view.view_digest_blake3,
        reversed_view.view_digest_blake3
    );
    assert_eq!(forward_view, reversed_view);

    // Default sort is SeverityDescThenIdAsc: blocking -> warning -> clean.
    let ids: Vec<&str> = forward_view
        .items
        .iter()
        .map(|item| item.policy_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec![
            "policy.gamma.escalation",
            "policy.beta.network_warn",
            "policy.alpha.clean",
        ]
    );

    let gamma = &forward_view.items[0];
    assert_eq!(gamma.verdict, ModCapabilityReviewVerdict::Blocked);
    assert!(!gamma.approve_allowed);
    assert!(!gamma.approve_block_reasons.is_empty());
    assert!(gamma.unresolved_blocking_count > 0);
    assert_eq!(
        gamma.highest_unresolved_severity,
        Some(ModCapabilityViolationSeverity::Blocking)
    );
    assert!(
        gamma
            .dangerous_capabilities
            .contains(&ModCapabilityHostKind::LoadNativePlugin)
    );
    assert!(
        gamma
            .dangerous_capabilities
            .contains(&ModCapabilityHostKind::CrossModIpc)
    );
    assert!(
        gamma
            .violations
            .iter()
            .any(|v| v.kind == ModCapabilityViolationKind::FsPathEscape)
    );
    assert!(
        gamma
            .violations
            .iter()
            .any(|v| v.kind == ModCapabilityViolationKind::NetworkPolicyViolation)
    );
    assert!(
        gamma
            .violations
            .iter()
            .any(|v| v.kind == ModCapabilityViolationKind::DangerousCapabilityUnapproved)
    );

    let beta = &forward_view.items[1];
    assert_eq!(
        beta.verdict,
        ModCapabilityReviewVerdict::ApprovedWithWarnings
    );
    assert!(beta.approve_allowed);
    assert_eq!(beta.unresolved_blocking_count, 0);
    assert!(beta.unresolved_warning_count > 0);

    let alpha = &forward_view.items[2];
    assert_eq!(alpha.verdict, ModCapabilityReviewVerdict::Approved);
    assert!(alpha.approve_allowed);
    assert!(alpha.violations.is_empty());
    assert_eq!(alpha.highest_unresolved_severity, None);

    assert_eq!(forward_view.summary.total_policies, 3);
    assert_eq!(forward_view.summary.visible_policies, 3);
    assert_eq!(
        forward_view.summary.overall_verdict,
        ModCapabilityReviewVerdict::Blocked
    );
    assert_eq!(forward_view.summary.verdict_approved_count, 1);
    assert_eq!(forward_view.summary.verdict_warning_count, 1);
    assert_eq!(forward_view.summary.verdict_blocked_count, 1);
    assert_eq!(forward_view.summary.dangerous_policy_count, 1);
    assert_eq!(forward_view.summary.pending_review_count, 3);

    // JSON & RON outputs are byte-identical regardless of input order.
    let json_a = format_mod_capability_policy_view_json(&forward_view);
    let json_b = format_mod_capability_policy_view_json(&reversed_view);
    assert_eq!(json_a, json_b);

    let ron_a = format_mod_capability_policy_view_ron(&forward_view);
    let ron_b = format_mod_capability_policy_view_ron(&reversed_view);
    assert_eq!(ron_a, ron_b);
}

#[test]
fn multi_dimensional_filtering_and_all_sort_orders_are_deterministic() {
    let mut vm = ModCapabilityPolicyViewModel::new(sample_entries());

    // Filter by dangerous_only
    vm.dispatch(ModCapabilityPolicyAction::SetFilter {
        filter: ModCapabilityPolicyFilter {
            dangerous_only: true,
            ..Default::default()
        },
    })
    .expect("set dangerous_only filter");
    let snap = vm.snapshot();
    assert_eq!(snap.items.len(), 1);
    assert_eq!(snap.items[0].policy_id, "policy.gamma.escalation");
    assert_eq!(snap.summary.total_policies, 3);
    assert_eq!(snap.summary.visible_policies, 1);

    // Filter by violation_kind + keyword (case-insensitive)
    vm.dispatch(ModCapabilityPolicyAction::SetFilter {
        filter: ModCapabilityPolicyFilter {
            violation_kind: Some(ModCapabilityViolationKind::NetworkPolicyViolation),
            keyword: "TELEMETRY".to_string(),
            ..Default::default()
        },
    })
    .expect("set violation_kind + keyword filter");
    let snap = vm.snapshot();
    assert_eq!(snap.items.len(), 1);
    assert_eq!(snap.items[0].policy_id, "policy.beta.network_warn");

    // Filter by min_severity = Blocking
    vm.dispatch(ModCapabilityPolicyAction::SetFilter {
        filter: ModCapabilityPolicyFilter {
            min_severity: Some(ModCapabilityViolationSeverity::Blocking),
            ..Default::default()
        },
    })
    .expect("set min_severity filter");
    assert_eq!(vm.snapshot().items.len(), 1);

    // Filter by unresolved_only = true
    vm.dispatch(ModCapabilityPolicyAction::SetFilter {
        filter: ModCapabilityPolicyFilter {
            unresolved_only: true,
            ..Default::default()
        },
    })
    .expect("set unresolved_only filter");
    assert_eq!(vm.snapshot().items.len(), 2);

    // Filter by isolation_level & hot_reload_policy
    vm.dispatch(ModCapabilityPolicyAction::SetFilter {
        filter: ModCapabilityPolicyFilter {
            isolation_level: Some(ModCapabilityIsolationLevel::StrictSandbox),
            hot_reload_policy: Some(ModCapabilityHotReloadPolicy::AssetsOnly),
            ..Default::default()
        },
    })
    .expect("set isolation + hot reload filter");
    let snap = vm.snapshot();
    assert_eq!(snap.items.len(), 1);
    assert_eq!(snap.items[0].policy_id, "policy.alpha.clean");

    // Reset filter and test all sort orders
    vm.dispatch(ModCapabilityPolicyAction::ResetFilter)
        .expect("reset filter");

    vm.dispatch(ModCapabilityPolicyAction::SetSortOrder {
        sort_order: ModCapabilityPolicySortOrder::IdAsc,
    })
    .expect("sort IdAsc");
    assert_eq!(
        vm.snapshot()
            .items
            .iter()
            .map(|i| i.policy_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "policy.alpha.clean",
            "policy.beta.network_warn",
            "policy.gamma.escalation",
        ]
    );

    vm.dispatch(ModCapabilityPolicyAction::SetSortOrder {
        sort_order: ModCapabilityPolicySortOrder::ModIdAscThenIdAsc,
    })
    .expect("sort ModIdAscThenIdAsc");
    assert_eq!(
        vm.snapshot()
            .items
            .iter()
            .map(|i| i.mod_id.as_str())
            .collect::<Vec<_>>(),
        vec!["mod.alpha", "mod.beta", "mod.gamma"]
    );

    vm.dispatch(ModCapabilityPolicyAction::SetSortOrder {
        sort_order: ModCapabilityPolicySortOrder::IsolationLevelDescThenIdAsc,
    })
    .expect("sort IsolationLevelDescThenIdAsc");
    assert_eq!(
        vm.snapshot()
            .items
            .iter()
            .map(|i| i.policy_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "policy.gamma.escalation",
            "policy.beta.network_warn",
            "policy.alpha.clean",
        ]
    );

    vm.dispatch(ModCapabilityPolicyAction::SetSortOrder {
        sort_order: ModCapabilityPolicySortOrder::UnresolvedCountDescThenIdAsc,
    })
    .expect("sort UnresolvedCountDescThenIdAsc");
    assert_eq!(
        vm.snapshot()
            .items
            .iter()
            .map(|i| i.policy_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "policy.gamma.escalation",
            "policy.beta.network_warn",
            "policy.alpha.clean",
        ]
    );
}

#[test]
fn two_stage_review_state_machine_enforces_blocking_guard_and_token_verification() {
    let mut vm = ModCapabilityPolicyViewModel::new(sample_entries());

    // 1. Attempting to preview Approve on a policy with unresolved Blocking violations is blocked.
    let err = vm
        .dispatch(ModCapabilityPolicyAction::PreviewDisposition {
            policy_id: "policy.gamma.escalation".to_string(),
            target: ModCapabilityDispositionTarget::Approve,
            reason: Some("Try bypass".to_string()),
        })
        .expect_err("Approve must be blocked when unresolved Blocking violations exist");
    match err {
        ModCapabilityPolicyError::ApproveBlocked { policy_id, reasons } => {
            assert_eq!(policy_id, "policy.gamma.escalation");
            assert!(!reasons.is_empty());
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(
        vm.snapshot().review_state.phase,
        ModCapabilityReviewPhase::Idle
    );

    // 2. Defer and Reject are still allowed on the same blocked policy.
    let preview = vm
        .dispatch(ModCapabilityPolicyAction::PreviewDisposition {
            policy_id: "policy.gamma.escalation".to_string(),
            target: ModCapabilityDispositionTarget::Defer,
            reason: Some("Wait for security sign-off".to_string()),
        })
        .expect("Defer preview should succeed");
    assert_eq!(preview.phase, ModCapabilityReviewPhase::Previewed);

    let req = vm
        .dispatch(ModCapabilityPolicyAction::RequestApproval)
        .expect("RequestApproval for Defer should succeed");
    assert_eq!(req.phase, ModCapabilityReviewPhase::AwaitingApproval);
    let token = req
        .confirmation_token
        .clone()
        .expect("confirmation token must be issued");
    assert_eq!(token.len(), 64);

    // Wrong token is rejected.
    let bad_err = vm
        .dispatch(ModCapabilityPolicyAction::ConfirmApproval {
            confirmation_token: "0".repeat(64),
        })
        .expect_err("wrong confirmation token must be rejected");
    assert!(matches!(
        bad_err,
        ModCapabilityPolicyError::InvalidConfirmationToken { .. }
    ));

    // Confirm with exact token transitions to Deferred and emits intent.
    let committed = vm
        .dispatch(ModCapabilityPolicyAction::ConfirmApproval {
            confirmation_token: token.clone(),
        })
        .expect("ConfirmApproval with valid token should succeed");
    assert_eq!(committed.phase, ModCapabilityReviewPhase::Deferred);
    assert!(matches!(
        committed.emitted_intent,
        Some(ModCapabilityPolicyIntent::CommitDisposition {
            disposition: ModCapabilityDispositionTarget::Defer,
            ..
        })
    ));
    assert_eq!(vm.pending_intents().len(), 1);
    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 1);
    assert!(vm.pending_intents().is_empty());

    // 3. Cancel workflow: Idle -> Previewed -> AwaitingApproval -> Cancelled -> ResetReview -> Idle
    vm.dispatch(ModCapabilityPolicyAction::ResetReview)
        .expect("reset review to Idle");
    vm.dispatch(ModCapabilityPolicyAction::PreviewDisposition {
        policy_id: "policy.gamma.escalation".to_string(),
        target: ModCapabilityDispositionTarget::Reject,
        reason: Some("Policy too permissive".to_string()),
    })
    .expect("preview Reject");
    vm.dispatch(ModCapabilityPolicyAction::CancelReview)
        .expect("cancel preview");
    assert_eq!(
        vm.snapshot().review_state.phase,
        ModCapabilityReviewPhase::Cancelled
    );

    // 4. Resolving all Blocking violations unlocks Approve, and changing violation state
    // while AwaitingApproval invalidates the stale confirmation token.
    vm.dispatch(ModCapabilityPolicyAction::ResetReview)
        .expect("reset review");
    let gamma_blocking_ids: Vec<String> = vm
        .snapshot()
        .items
        .into_iter()
        .find(|i| i.policy_id == "policy.gamma.escalation")
        .expect("gamma item")
        .violations
        .into_iter()
        .filter(|v| v.severity == ModCapabilityViolationSeverity::Blocking)
        .map(|v| v.violation_id)
        .collect();
    assert!(!gamma_blocking_ids.is_empty());
    for vid in &gamma_blocking_ids {
        vm.dispatch(ModCapabilityPolicyAction::SetViolationResolved {
            policy_id: "policy.gamma.escalation".to_string(),
            violation_id: vid.clone(),
            resolved: true,
        })
        .expect("resolve blocking violation");
    }

    vm.dispatch(ModCapabilityPolicyAction::PreviewDisposition {
        policy_id: "policy.gamma.escalation".to_string(),
        target: ModCapabilityDispositionTarget::Approve,
        reason: Some("All blocking violations mitigated".to_string()),
    })
    .expect("Approve preview unlocked after resolving blocking violations");
    let req2 = vm
        .dispatch(ModCapabilityPolicyAction::RequestApproval)
        .expect("request approval");
    let stale_token = req2.confirmation_token.expect("token");

    // Re-open one blocking violation -> invalidates AwaitingApproval back to Previewed and clears token.
    vm.dispatch(ModCapabilityPolicyAction::SetViolationResolved {
        policy_id: "policy.gamma.escalation".to_string(),
        violation_id: gamma_blocking_ids[0].clone(),
        resolved: false,
    })
    .expect("reopen blocking violation");
    let reopened_snap = vm.snapshot();
    assert_eq!(
        reopened_snap.review_state.phase,
        ModCapabilityReviewPhase::Previewed
    );
    assert!(reopened_snap.review_state.confirmation_token.is_none());
    let stale_err = vm
        .dispatch(ModCapabilityPolicyAction::ConfirmApproval {
            confirmation_token: stale_token,
        })
        .expect_err("stale token after violation change must fail");
    assert!(matches!(
        stale_err,
        ModCapabilityPolicyError::InvalidReviewTransition { .. }
    ));

    // 5. Complete Approve flow on clean policy and verify token determinism.
    vm.dispatch(ModCapabilityPolicyAction::PreviewDisposition {
        policy_id: "policy.alpha.clean".to_string(),
        target: ModCapabilityDispositionTarget::Approve,
        reason: Some("Clean baseline approved".to_string()),
    })
    .expect("preview clean approve");
    let alpha_item = vm
        .snapshot()
        .items
        .into_iter()
        .find(|i| i.policy_id == "policy.alpha.clean")
        .expect("alpha item");
    let state_digest = vm.state_digest_blake3();
    let expected_token = compute_capability_policy_approval_token(
        "policy.alpha.clean",
        &alpha_item.item_digest_blake3,
        ModCapabilityDispositionTarget::Approve,
        &state_digest,
    );
    let req_alpha = vm
        .dispatch(ModCapabilityPolicyAction::RequestApproval)
        .expect("request approval for alpha");
    assert_eq!(
        req_alpha.confirmation_token.as_deref(),
        Some(expected_token.as_str())
    );
    let approved = vm
        .dispatch(ModCapabilityPolicyAction::ConfirmApproval {
            confirmation_token: expected_token,
        })
        .expect("confirm alpha approve");
    assert_eq!(approved.phase, ModCapabilityReviewPhase::Approved);
    let snap = vm.snapshot();
    assert_eq!(snap.summary.approved_review_count, 1);
    assert_eq!(snap.summary.deferred_review_count, 1);
}

#[test]
fn diff_preview_json_ron_buffer_reuse_and_strict_roundtrip_validation() {
    let mut vm = ModCapabilityPolicyViewModel::new(sample_entries());
    vm.dispatch(ModCapabilityPolicyAction::SetDiffBaseline {
        policy_id: Some("policy.alpha.clean".to_string()),
    })
    .expect("set baseline");
    vm.dispatch(ModCapabilityPolicyAction::SelectPolicy {
        policy_id: Some("policy.gamma.escalation".to_string()),
    })
    .expect("select target");

    let view = vm.snapshot();
    let diff = view
        .policy_diff
        .as_ref()
        .expect("policy_diff must be populated when baseline and target are selected");
    assert_eq!(diff.baseline_policy_id, "policy.alpha.clean");
    assert_eq!(diff.target_policy_id, "policy.gamma.escalation");
    assert!(diff.isolation_level_changed);
    assert!(diff.hot_reload_policy_changed);
    assert!(diff.network_outbound_changed);
    assert!(diff.verdict_changed);
    assert!(diff.script_ops_delta > 0);
    assert!(diff.unresolved_blocking_delta > 0);
    assert!(
        diff.added_host_capabilities
            .iter()
            .any(|s| s == "load_native_plugin")
    );
    assert!(diff.added_network_domains.iter().any(|s| s == "*"));
    assert_eq!(diff.diff_digest_blake3.len(), 64);

    // Snapshot-level diff
    let mut target_entries = sample_entries();
    target_entries.retain(|e| e.policy_id != "policy.beta.network_warn");
    let mut added = clean_policy_entry();
    added.policy_id = "policy.delta.new".to_string();
    added.mod_id = "mod.delta".to_string();
    target_entries.push(added);
    target_entries[0].notes = "Updated notes".to_string();
    let target_view = ModCapabilityPolicyViewModel::new(target_entries).snapshot();

    let set_diff = diff_mod_capability_policy_views(&view, &target_view);
    assert_eq!(
        set_diff.added_policy_ids,
        vec!["policy.delta.new".to_string()]
    );
    assert_eq!(
        set_diff.removed_policy_ids,
        vec!["policy.beta.network_warn".to_string()]
    );
    assert_eq!(set_diff.modified_policy_diffs.len(), 1);
    assert_eq!(set_diff.unchanged_policy_count, 1);
    assert_eq!(set_diff.diff_digest_blake3.len(), 64);

    // Summary & JSON/RON *_into buffer reuse (clears previous contents, LF-only)
    let mut summary_buf = "STALE_SUMMARY".to_string();
    format_mod_capability_policy_summary_into(&view, &mut summary_buf);
    assert_eq!(summary_buf, format_mod_capability_policy_summary(&view));
    assert!(!summary_buf.contains('\r'));

    let mut json_buf = "STALE_JSON".to_string();
    format_mod_capability_policy_view_json_into(&view, &mut json_buf);
    assert_eq!(json_buf, format_mod_capability_policy_view_json(&view));
    assert!(!json_buf.contains('\r'));

    let mut ron_buf = "STALE_RON".to_string();
    format_mod_capability_policy_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron_buf, format_mod_capability_policy_view_ron(&view));
    assert!(!ron_buf.contains('\r'));

    // Exact roundtrip
    let parsed_json =
        parse_mod_capability_policy_view_json_strict(&json_buf).expect("JSON strict roundtrip");
    assert_eq!(parsed_json, view);

    let parsed_ron =
        parse_mod_capability_policy_view_ron_strict(&ron_buf).expect("RON strict roundtrip");
    assert_eq!(parsed_ron, view);

    // Strict rejection: unknown field (JSON & RON)
    let unknown_json = json_buf.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 123,\n  \"schema_version\":",
        1,
    );
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&unknown_json),
        Err(ModCapabilityPolicyCodecError::UnknownField { .. })
    ));

    let unknown_ron = ron_buf.replacen(
        "schema_version:",
        "rogue_field: 123,\n    schema_version:",
        1,
    );
    assert!(matches!(
        parse_mod_capability_policy_view_ron_strict(&unknown_ron),
        Err(ModCapabilityPolicyCodecError::UnknownField { .. })
    ));

    // Strict rejection: duplicate field (JSON & RON)
    let rev_json_needle = format!("\"view_revision\":{},", view.view_revision);
    let dup_json = json_buf.replacen(
        &rev_json_needle,
        &format!("{rev_json_needle}{rev_json_needle}"),
        1,
    );
    assert_ne!(dup_json, json_buf);
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&dup_json),
        Err(ModCapabilityPolicyCodecError::DuplicateField { .. })
    ));

    let rev_ron_needle = if ron_buf.contains(&format!("view_revision: {},", view.view_revision)) {
        format!("view_revision: {},", view.view_revision)
    } else {
        format!("view_revision:{},", view.view_revision)
    };
    let dup_ron = ron_buf.replacen(
        &rev_ron_needle,
        &format!("{rev_ron_needle}{rev_ron_needle}"),
        1,
    );
    assert_ne!(dup_ron, ron_buf);
    assert!(matches!(
        parse_mod_capability_policy_view_ron_strict(&dup_ron),
        Err(ModCapabilityPolicyCodecError::DuplicateField { .. })
    ));

    // Strict rejection: missing required field
    let missing_json = json_buf.replacen(&rev_json_needle, "", 1);
    assert_ne!(missing_json, json_buf);
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&missing_json),
        Err(ModCapabilityPolicyCodecError::MissingField { .. })
    ));

    // Strict rejection: unsupported schema_version
    let bad_version_json = json_buf.replacen("\"schema_version\":1,", "\"schema_version\":99,", 1);
    assert_ne!(bad_version_json, json_buf);
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&bad_version_json),
        Err(ModCapabilityPolicyCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1,
        })
    ));

    // Strict rejection: tampered view_digest_blake3, item_digest_blake3, and diff_digest_blake3
    let tampered_view_json = json_buf.replacen(&view.view_digest_blake3, &"f".repeat(64), 1);
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&tampered_view_json),
        Err(ModCapabilityPolicyCodecError::DigestMismatch { .. })
    ));

    let tampered_item_ron = ron_buf.replacen(&view.items[0].item_digest_blake3, &"a".repeat(64), 1);
    assert!(matches!(
        parse_mod_capability_policy_view_ron_strict(&tampered_item_ron),
        Err(ModCapabilityPolicyCodecError::DigestMismatch { .. })
    ));

    let tampered_diff_json = json_buf.replacen(&diff.diff_digest_blake3, &"b".repeat(64), 1);
    assert!(matches!(
        parse_mod_capability_policy_view_json_strict(&tampered_diff_json),
        Err(ModCapabilityPolicyCodecError::DigestMismatch { .. })
    ));
}

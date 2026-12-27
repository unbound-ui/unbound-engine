use unbound_engine_assets::{
    MOD_QUARANTINE_DELTA_SCHEMA_VERSION, ModBlocklistEnforcement, ModBlocklistEntry,
    ModBlocklistEntryDelta, ModBlocklistEntryDeltaOp, ModBlocklistScope, ModId,
    ModQuarantineConflictKind, ModQuarantineDeltaDiagnosticCode, ModQuarantineDeltaError,
    ModQuarantineDeltaPatch, ModQuarantineDeltaPreflightOptions, ModQuarantineDeltaRollbackPlan,
    ModQuarantineDeltaVerificationReport, ModQuarantineEntry, ModQuarantineEntryDelta,
    ModQuarantineEntryDeltaOp, ModQuarantineProtectedRuleDelta, ModQuarantineProtectedRuleDeltaOp,
    ModQuarantineReasonKind, ModQuarantineSeverity, ModQuarantineSnapshot, ModQuarantineStatus,
    apply_mod_quarantine_delta, apply_mod_quarantine_delta_cloned,
    apply_mod_quarantine_delta_rollback, apply_mod_quarantine_delta_with_options,
    build_mod_quarantine_rollback_plan, detect_mod_quarantine_patch_conflicts,
    diagnose_mod_quarantine_delta, plan_mod_quarantine_delta,
    plan_mod_quarantine_delta_with_rollback, preflight_mod_quarantine_delta,
    preflight_mod_quarantine_delta_with_options, verify_mod_quarantine_delta,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn digest_hex(byte: u8) -> String {
    let mut out = String::with_capacity(64);
    for _ in 0..32 {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn build_v1_snapshot() -> ModQuarantineSnapshot {
    let locked_hold = ModQuarantineEntry::new(
        "q_sec_01",
        mod_id("rogue.memory_probe"),
        ModQuarantineSeverity::Critical,
        ModQuarantineReasonKind::SandboxViolation,
        "detected out-of-sandbox syscall probe",
        "sec.guard",
    )
    .with_status(ModQuarantineStatus::Active)
    .with_locked(true)
    .with_affected_version("1.0.0")
    .with_tag("sandbox")
    .with_metadata("incident", "INC-2026-01");

    let triage_hold = ModQuarantineEntry::new(
        "q_triage_02",
        mod_id("ui.experimental_hud"),
        ModQuarantineSeverity::Medium,
        ModQuarantineReasonKind::CrashLoop,
        "panic on resolution switch",
        "qa.bot",
    )
    .with_status(ModQuarantineStatus::UnderReview)
    .with_affected_version("0.4.2")
    .with_tag("ui");

    let permanent_ban = ModBlocklistEntry::new(
        "blk_core_01",
        ModBlocklistScope::ModId,
        "evil.stealer",
        ModBlocklistEnforcement::HardRevoke,
        "verified credential exfiltration",
        "sec.council",
    )
    .with_permanent(true)
    .with_tag("malware");

    let temp_digest_warn = ModBlocklistEntry::new(
        "blk_digest_02",
        ModBlocklistScope::ContentDigest,
        digest_hex(0x42),
        ModBlocklistEnforcement::WarnOnly,
        "unsigned community mirror",
        "sec.scanner",
    );

    ModQuarantineSnapshot::builder("survivor.quarantine", 1)
        .policy_epoch(1)
        .quarantine_entry(locked_hold)
        .quarantine_entry(triage_hold)
        .blocklist_entry(permanent_ban)
        .blocklist_entry(temp_digest_warn)
        .protected_rule_id("blk_core_01")
        .build()
        .expect("v1 snapshot should build")
}

fn build_v2_snapshot() -> ModQuarantineSnapshot {
    let locked_hold = ModQuarantineEntry::new(
        "q_sec_01",
        mod_id("rogue.memory_probe"),
        ModQuarantineSeverity::Critical,
        ModQuarantineReasonKind::SandboxViolation,
        "detected out-of-sandbox syscall probe",
        "sec.guard",
    )
    .with_status(ModQuarantineStatus::Active)
    .with_locked(true)
    .with_affected_version("1.0.0")
    .with_tag("sandbox")
    .with_metadata("incident", "INC-2026-01");

    let triage_released = ModQuarantineEntry::new(
        "q_triage_02",
        mod_id("ui.experimental_hud"),
        ModQuarantineSeverity::Low,
        ModQuarantineReasonKind::CrashLoop,
        "fix validated on 0.4.3",
        "qa.bot",
    )
    .with_status(ModQuarantineStatus::Released)
    .with_affected_version("0.4.2")
    .with_tag("ui")
    .with_tag("resolved");

    let new_hold = ModQuarantineEntry::new(
        "q_cap_03",
        mod_id("net.custom_relay"),
        ModQuarantineSeverity::High,
        ModQuarantineReasonKind::CapabilityAbuse,
        "unauthorized outbound socket request",
        "sec.guard",
    )
    .with_status(ModQuarantineStatus::Active)
    .with_affected_version("2.1.0");

    let permanent_ban = ModBlocklistEntry::new(
        "blk_core_01",
        ModBlocklistScope::ModId,
        "evil.stealer",
        ModBlocklistEnforcement::HardRevoke,
        "verified credential exfiltration",
        "sec.council",
    )
    .with_permanent(true)
    .with_tag("malware");

    let pub_revocation = ModBlocklistEntry::new(
        "blk_pub_03",
        ModBlocklistScope::PublisherKey,
        "pub:compromised-2026-q4",
        ModBlocklistEnforcement::BlockLoad,
        "publisher signing key revoked",
        "sec.council",
    )
    .with_tag("revocation");

    ModQuarantineSnapshot::builder("survivor.quarantine", 2)
        .policy_epoch(2)
        .quarantine_entry(locked_hold)
        .quarantine_entry(triage_released)
        .quarantine_entry(new_hold)
        .blocklist_entry(permanent_ban)
        .blocklist_entry(pub_revocation)
        .protected_rule_id("blk_core_01")
        .build()
        .expect("v2 snapshot should build")
}

fn reseal_patch(patch: &mut ModQuarantineDeltaPatch) {
    let mut scratch = Vec::with_capacity(512);
    patch.stats = patch.recompute_stats();
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_patch_digest_blake3_into(&mut scratch);
}

#[test]
fn mod_quarantine_delta_e2e_plan_apply_idempotent_replay_and_rollback() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    assert!(v1.is_mod_quarantined(&mod_id("rogue.memory_probe")));
    assert!(v1.is_mod_blocked(&mod_id("evil.stealer")));
    assert!(!v1.is_mod_blocked(&mod_id("ui.experimental_hud")));

    let (patch_a, rb_a) = plan_mod_quarantine_delta_with_rollback(&v1, &v2).expect("plan a");
    let (patch_b, rb_b) = plan_mod_quarantine_delta_with_rollback(&v1, &v2).expect("plan b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(rb_a, rb_b);
    assert_eq!(
        rb_a,
        build_mod_quarantine_rollback_plan(&v1, &v2).expect("standalone rollback")
    );
    assert_eq!(patch_a.schema_version, MOD_QUARANTINE_DELTA_SCHEMA_VERSION);
    assert!(patch_a.verify_self_digest());
    assert!(rb_a.verify_self_digest());

    let diag = preflight_mod_quarantine_delta(&v1, &patch_a);
    assert!(diag.passed, "diagnostics: {:?}", diag.diagnostics);
    assert_eq!(diag, diagnose_mod_quarantine_delta(&v1, &patch_a));
    let receipt = verify_mod_quarantine_delta(&v1, &patch_a).expect("verify");
    assert!(receipt.verify_self_digest());
    assert_eq!(receipt.audit_summary, v2.audit_summary());
    assert_eq!(receipt.audit_summary.total_quarantine_entries, 3);
    assert_eq!(receipt.audit_summary.active_quarantine_entries, 2);
    assert_eq!(receipt.audit_summary.total_blocklist_rules, 2);
    assert_eq!(receipt.audit_summary.protected_rule_count, 1);

    let cloned_out = apply_mod_quarantine_delta_cloned(&v1, &patch_a).expect("cloned apply");
    assert_eq!(cloned_out.applied_snapshot, v2);
    assert_eq!(cloned_out.rollback_plan, rb_a);
    assert_eq!(cloned_out.verification_report, receipt);

    let mut live = v1.clone();
    let applied = apply_mod_quarantine_delta(&mut live, &patch_a).expect("in-place apply");
    assert_eq!(live, v2);
    assert!(!applied.idempotent_noop);

    let replay_denied = preflight_mod_quarantine_delta(&live, &patch_a);
    assert!(!replay_denied.passed);
    assert!(replay_denied.has_code(ModQuarantineDeltaDiagnosticCode::RevisionDrift));
    assert!(replay_denied.has_code(ModQuarantineDeltaDiagnosticCode::BaseDigestDrift));

    let idempotent_opts = ModQuarantineDeltaPreflightOptions {
        allow_idempotent_replay: true,
        ..ModQuarantineDeltaPreflightOptions::default()
    };
    let replay_diag =
        preflight_mod_quarantine_delta_with_options(&live, &patch_a, &idempotent_opts);
    assert!(replay_diag.passed);
    assert!(replay_diag.idempotent_noop);
    assert!(replay_diag.has_code(ModQuarantineDeltaDiagnosticCode::AlreadyAppliedIdempotent));

    let replay_out = apply_mod_quarantine_delta_with_options(&mut live, &patch_a, &idempotent_opts)
        .expect("idempotent replay succeeds");
    assert!(replay_out.idempotent_noop);
    assert_eq!(live, v2);

    let rb_receipt =
        apply_mod_quarantine_delta_rollback(&mut live, &applied.rollback_plan).expect("rollback");
    assert!(rb_receipt.verify_self_digest());
    assert_eq!(live, v1);
    assert_eq!(live.snapshot_digest_blake3, v1.snapshot_digest_blake3);
}

#[test]
fn mod_quarantine_delta_enforces_locked_permanent_and_protected_guards() {
    let v1 = build_v1_snapshot();

    let mut downgraded_rule = v1
        .blocklist_entries
        .get("blk_core_01")
        .expect("blk_core_01")
        .clone();
    downgraded_rule.enforcement = ModBlocklistEnforcement::WarnOnly;
    downgraded_rule.permanent = false;

    let target = ModQuarantineSnapshot::builder("survivor.quarantine", 2)
        .policy_epoch(2)
        .blocklist_entry(downgraded_rule)
        .build()
        .expect("target without locked quarantine and protected rule");
    let patch = plan_mod_quarantine_delta(&v1, &target).expect("plan");

    let diag = preflight_mod_quarantine_delta(&v1, &patch);
    assert!(!diag.passed);
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::LockedQuarantineMutationDenied));
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::PermanentBlocklistRelaxationDenied));
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::ProtectedRulePolicyMutationDenied));

    let mut live = v1.clone();
    let err = apply_mod_quarantine_delta(&mut live, &patch).expect_err("must reject");
    assert!(matches!(
        err,
        ModQuarantineDeltaError::PreflightFailed { .. }
    ));
    assert_eq!(live, v1);

    let opts = ModQuarantineDeltaPreflightOptions {
        allow_locked_quarantine_mutation: true,
        allow_permanent_blocklist_relaxation: true,
        allow_protected_rule_policy_change: true,
        ..ModQuarantineDeltaPreflightOptions::default()
    };
    let outcome = apply_mod_quarantine_delta_with_options(&mut live, &patch, &opts)
        .expect("approved apply succeeds");
    assert_eq!(live, target);

    apply_mod_quarantine_delta_rollback(&mut live, &outcome.rollback_plan)
        .expect("rollback restores locked and permanent rules");
    assert_eq!(live, v1);
}

#[test]
fn mod_quarantine_delta_detects_concurrent_patch_conflicts_and_disjoint_merges() {
    let v1 = build_v1_snapshot();

    let patch_quarantine_only = {
        let mut builder = ModQuarantineSnapshot::builder("survivor.quarantine", 2).policy_epoch(1);
        for entry in v1.quarantine_entries.values() {
            builder = builder.quarantine_entry(entry.clone());
        }
        builder = builder.quarantine_entry(ModQuarantineEntry::new(
            "q_new_left",
            mod_id("left.mod"),
            ModQuarantineSeverity::Low,
            ModQuarantineReasonKind::ManualHold,
            "manual review hold",
            "sec.left",
        ));
        for rule in v1.blocklist_entries.values() {
            builder = builder.blocklist_entry(rule.clone());
        }
        for p in &v1.protected_rule_ids {
            builder = builder.protected_rule_id(p.clone());
        }
        let target = builder.build().expect("left target");
        plan_mod_quarantine_delta(&v1, &target).expect("left patch")
    };

    let patch_blocklist_only = {
        let mut builder = ModQuarantineSnapshot::builder("survivor.quarantine", 2).policy_epoch(1);
        for entry in v1.quarantine_entries.values() {
            builder = builder.quarantine_entry(entry.clone());
        }
        for rule in v1.blocklist_entries.values() {
            builder = builder.blocklist_entry(rule.clone());
        }
        builder = builder.blocklist_entry(ModBlocklistEntry::new(
            "blk_new_right",
            ModBlocklistScope::ModId,
            "right.bad_mod",
            ModBlocklistEnforcement::BlockLoad,
            "known exploit",
            "sec.right",
        ));
        for p in &v1.protected_rule_ids {
            builder = builder.protected_rule_id(p.clone());
        }
        let target = builder.build().expect("right target");
        plan_mod_quarantine_delta(&v1, &target).expect("right patch")
    };

    let disjoint_report =
        detect_mod_quarantine_patch_conflicts(&patch_quarantine_only, &patch_blocklist_only);
    assert!(disjoint_report.is_conflict_free);
    assert!(disjoint_report.verify_self_digest());

    let patch_v2 = plan_mod_quarantine_delta(&v1, &build_v2_snapshot()).expect("v2 patch");
    let mut conflicting = patch_v2.clone();
    conflicting.target_policy_epoch = 5;
    conflicting.blocklist_deltas.push(ModBlocklistEntryDelta {
        rule_id: "blk_core_01".to_owned(),
        op: ModBlocklistEntryDeltaOp::Remove {
            before: v1
                .blocklist_entries
                .get("blk_core_01")
                .expect("blk_core_01")
                .clone(),
        },
    });
    reseal_patch(&mut conflicting);

    let conflict_report = detect_mod_quarantine_patch_conflicts(&patch_v2, &conflicting);
    assert!(!conflict_report.is_conflict_free);
    assert!(conflict_report.has_conflict_kind(ModQuarantineConflictKind::PolicyEpochConflict));
}

#[test]
fn mod_quarantine_delta_rejects_dangling_protected_unsorted_noop_and_tamper() {
    let v1 = build_v1_snapshot();
    let noop = plan_mod_quarantine_delta(&v1, &v1).expect("noop");

    let strict_opts = ModQuarantineDeltaPreflightOptions {
        allow_noop_patch: false,
        ..ModQuarantineDeltaPreflightOptions::default()
    };
    let noop_diag = preflight_mod_quarantine_delta_with_options(&v1, &noop, &strict_opts);
    assert!(!noop_diag.passed);
    assert!(noop_diag.has_code(ModQuarantineDeltaDiagnosticCode::NoOpPatchDisallowed));

    let mut crafted = noop.clone();
    crafted.target_revision = 2;
    crafted.quarantine_deltas = vec![
        ModQuarantineEntryDelta {
            entry_id: "q_nonexistent".to_owned(),
            op: ModQuarantineEntryDeltaOp::Remove {
                before: ModQuarantineEntry::new(
                    "q_nonexistent",
                    mod_id("ghost.mod"),
                    ModQuarantineSeverity::Low,
                    ModQuarantineReasonKind::ManualHold,
                    "ghost",
                    "bot",
                ),
            },
        },
        ModQuarantineEntryDelta {
            entry_id: "q_sec_01".to_owned(),
            op: ModQuarantineEntryDeltaOp::Add {
                after: v1
                    .quarantine_entries
                    .get("q_sec_01")
                    .expect("q_sec_01")
                    .clone(),
            },
        },
    ];
    crafted.protected_rule_deltas = vec![ModQuarantineProtectedRuleDelta {
        rule_id: "blk_missing".to_owned(),
        op: ModQuarantineProtectedRuleDeltaOp::Add,
    }];
    reseal_patch(&mut crafted);

    let diag = preflight_mod_quarantine_delta(&v1, &crafted);
    assert!(!diag.passed);
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::MissingTargetForRemoval));
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::DuplicateTargetOnAdd));
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::ProtectedRulePolicyMutationDenied));
    assert!(diag.has_code(ModQuarantineDeltaDiagnosticCode::DanglingProtectedRuleReference));
}

#[test]
fn mod_quarantine_delta_ron_json_roundtrip_and_strict_tamper_rejection() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();
    let (patch, rb) = plan_mod_quarantine_delta_with_rollback(&v1, &v2).expect("plan");
    let receipt = verify_mod_quarantine_delta(&v1, &patch).expect("verify");

    let mut buf = String::new();
    patch.to_canonical_ron_into(&mut buf).expect("ron");
    assert!(!buf.contains('\r'));
    assert_eq!(
        ModQuarantineDeltaPatch::from_ron_str(&buf).expect("parse ron"),
        patch
    );

    patch.to_deterministic_json_into(&mut buf);
    assert!(!buf.contains('\r'));
    assert_eq!(
        ModQuarantineDeltaPatch::from_json_str(&buf).expect("parse json"),
        patch
    );

    let with_unknown = buf.replacen(
        "\"workspace_id\":",
        "\"rogue_field\":1,\"workspace_id\":",
        1,
    );
    assert!(ModQuarantineDeltaPatch::from_json_str(&with_unknown).is_err());

    let rb_json = rb.to_deterministic_json();
    assert_eq!(
        ModQuarantineDeltaRollbackPlan::from_json_str(&rb_json).expect("rb parse"),
        rb
    );
    let tampered_rb = rb_json.replacen("\"to_revision\":1", "\"to_revision\":9", 1);
    assert!(matches!(
        ModQuarantineDeltaRollbackPlan::from_json_str(&tampered_rb),
        Err(ModQuarantineDeltaError::DigestMismatch { .. })
    ));

    let receipt_ron = receipt.to_canonical_ron().expect("receipt ron");
    assert_eq!(
        ModQuarantineDeltaVerificationReport::from_ron_str(&receipt_ron).expect("receipt parse"),
        receipt
    );
}

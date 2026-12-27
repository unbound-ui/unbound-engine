use unbound_engine::assets::{
    ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction, ModId,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnosticKind,
    ModSandboxAttestationIssueOptions, ModSandboxQuotaPolicy, ModSandboxRevocationList,
    issue_mod_sandbox_attestation,
};
use unbound_engine::core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine::{
    MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME, ModAttestationRuntimeStatus,
    ModSandboxAttestationAdmissionInput, ModSandboxAttestationAuditEventKind,
    ModSandboxAttestationEnforcementMode, ModSandboxAttestationRuntimeBridge,
    ModSandboxAttestationRuntimeBridgeError, ModSandboxAttestationRuntimePolicy,
    ModSandboxAttestationRuntimeProjection, ModSandboxAttestationRuntimeSnapshot,
};

fn digest_hex(label: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(label.as_bytes());
    hash_to_hex(&hasher.finalize())
}

fn make_clean_input(
    mod_id: &str,
    issuer: &str,
    issued_epoch: u64,
    valid_until_epoch: u64,
    policy: &ModSandboxQuotaPolicy,
) -> ModSandboxAttestationAdmissionInput {
    let pkg = ModAuditPackageInput::full_bundle(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("data/{mod_id}/config.ron"), 1024)
                .with_content_blake3_hex(digest_hex(mod_id)),
        ],
    );
    let opts = ModSandboxAttestationIssueOptions::new(issuer, issued_epoch, valid_until_epoch);
    let bundle = issue_mod_sandbox_attestation(&pkg, policy, &opts).expect("issue clean bundle");
    ModSandboxAttestationAdmissionInput::new(bundle).with_expected_package_input(pkg)
}

fn make_warning_input(
    mod_id: &str,
    issuer: &str,
    issued_epoch: u64,
    valid_until_epoch: u64,
    policy: &ModSandboxQuotaPolicy,
) -> ModSandboxAttestationAdmissionInput {
    let warn_bytes = (policy.max_total_bytes * u64::from(policy.warning_threshold_bps) / 10_000)
        .saturating_add(1)
        .min(policy.max_single_file_bytes.min(policy.max_total_bytes));
    let pkg = ModAuditPackageInput::delta_patch(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("data/{mod_id}/heavy.ron"), warn_bytes)
                .with_delta_action(ModDeltaEntryAction::Modify)
                .with_content_blake3_hex(digest_hex(mod_id)),
        ],
    );
    let opts = ModSandboxAttestationIssueOptions::new(issuer, issued_epoch, valid_until_epoch);
    let bundle = issue_mod_sandbox_attestation(&pkg, policy, &opts).expect("issue warning bundle");
    ModSandboxAttestationAdmissionInput::new(bundle).with_expected_package_input(pkg)
}

#[test]
fn e5_attestation_admission_and_immediate_revocation_enforcement() {
    let quota = ModSandboxQuotaPolicy::standard();
    let policy = ModSandboxAttestationRuntimePolicy::strict()
        .with_expected_quota_policy(Some(quota.clone()));
    let mut bridge = ModSandboxAttestationRuntimeBridge::new(10, policy).expect("create bridge");

    let mod_a = make_clean_input("mod_alpha", "issuer-main", 1, 100, &quota);
    let mod_b = make_clean_input("mod_beta", "issuer-main", 1, 100, &quota);
    let mod_c = make_clean_input("mod_gamma", "issuer-partner", 1, 100, &quota);
    let mod_d = make_clean_input("mod_delta", "issuer-main", 1, 100, &quota);

    let beta_att_digest = mod_b.bundle.attestation_digest_hex();
    let delta_pkg_digest = mod_d.bundle.package_digest_hex();

    for (tick, input) in [(1, mod_a), (2, mod_b), (3, mod_c), (4, mod_d)] {
        let out = bridge.admit_attestation(tick, input);
        assert_eq!(out.status, ModAttestationRuntimeStatus::Active);
        assert_eq!(
            out.verification_report.decision,
            ModSandboxAttestationDecision::Allow
        );
    }
    assert_eq!(bridge.active_mods().len(), 4);

    let rev_mod = bridge.revoke_mod_id(5, ModId::parse("mod_alpha").expect("valid id"));
    assert_eq!(
        rev_mod.newly_revoked_mod_ids,
        vec![String::from("mod_alpha")]
    );
    assert!(!bridge.is_mod_active("mod_alpha"));
    assert!(bridge.is_mod_blocked("mod_alpha"));
    assert!(
        bridge
            .blocked_mod("mod_alpha")
            .expect("blocked record")
            .revoked
    );

    let rev_att = bridge.revoke_attestation_digest(6, beta_att_digest);
    assert_eq!(
        rev_att.newly_revoked_mod_ids,
        vec![String::from("mod_beta")]
    );
    assert!(bridge.is_mod_blocked("mod_beta"));

    let rev_issuer = bridge.revoke_issuer(7, "issuer-partner");
    assert_eq!(
        rev_issuer.newly_revoked_mod_ids,
        vec![String::from("mod_gamma")]
    );
    assert!(bridge.is_mod_blocked("mod_gamma"));

    let rev_pkg = bridge.revoke_package_digest(8, delta_pkg_digest);
    assert_eq!(
        rev_pkg.newly_revoked_mod_ids,
        vec![String::from("mod_delta")]
    );
    assert!(bridge.active_mods().is_empty());
    assert_eq!(bridge.blocked_mods().len(), 4);
    assert_eq!(bridge.stats().runtime_revocations, 4);
    assert!(
        bridge
            .audit_events()
            .iter()
            .any(|ev| ev.kind == ModSandboxAttestationAuditEventKind::ModRevokedAtRuntime)
    );
}

#[test]
fn e5_attestation_degrade_vs_hard_block_and_epoch_expiration() {
    let mut quota = ModSandboxQuotaPolicy::strict();
    quota.max_total_bytes = 4096;
    quota.max_single_file_bytes = 4096;
    quota.warning_threshold_bps = 5_000;

    let policy = ModSandboxAttestationRuntimePolicy::degrade_to_safe_mode()
        .with_allow_warnings(false)
        .with_expected_quota_policy(Some(quota.clone()));
    let mut bridge = ModSandboxAttestationRuntimeBridge::new(10, policy).expect("create bridge");

    let clean = make_clean_input("mod_live", "issuer-a", 1, 20, &quota);
    let out_clean = bridge.admit_attestation(1, clean);
    assert_eq!(out_clean.status, ModAttestationRuntimeStatus::Active);

    let warned = make_warning_input("mod_warned", "issuer-a", 1, 50, &quota);
    let out_warned = bridge.admit_attestation(2, warned);
    assert_eq!(out_warned.status, ModAttestationRuntimeStatus::Degraded);
    assert!(bridge.is_mod_degraded("mod_warned"));

    let mut tampered = make_clean_input("mod_tampered", "issuer-a", 1, 50, &quota);
    tampered.bundle.issuer_id = String::from("evil-issuer");
    let out_tampered = bridge.admit_attestation(3, tampered);
    assert_eq!(out_tampered.status, ModAttestationRuntimeStatus::Blocked);
    assert!(
        out_tampered
            .verification_report
            .has_diagnostic(ModSandboxAttestationDiagnosticKind::SelfDigestTampered)
    );
    assert!(bridge.is_mod_blocked("mod_tampered"));

    let err = bridge
        .advance_epoch(4, 9)
        .expect_err("epoch regression must fail");
    assert!(matches!(
        err,
        ModSandboxAttestationRuntimeBridgeError::EpochRegression {
            current_epoch: 10,
            requested_epoch: 9
        }
    ));

    let advanced = bridge.advance_epoch(5, 25).expect("advance epoch to 25");
    assert!(advanced.active_mod_ids.is_empty());
    assert!(
        advanced
            .degraded_mod_ids
            .contains(&String::from("mod_live"))
    );
    assert!(bridge.is_mod_degraded("mod_live"));
    assert!(
        bridge
            .degraded_mod("mod_live")
            .expect("degraded record")
            .diagnostic_kinds
            .contains(&ModSandboxAttestationDiagnosticKind::ExpiredEpoch)
    );
}

#[test]
fn e5_attestation_circuit_breaker_trip_reject_and_reset() {
    let quota = ModSandboxQuotaPolicy::standard();
    let invalid = ModSandboxAttestationRuntimePolicy::strict()
        .with_enforcement_mode(ModSandboxAttestationEnforcementMode::CircuitBreak);
    assert!(matches!(
        ModSandboxAttestationRuntimeBridge::new(10, invalid),
        Err(ModSandboxAttestationRuntimeBridgeError::InvalidPolicy { .. })
    ));

    let policy = ModSandboxAttestationRuntimePolicy::circuit_break(2)
        .with_expected_quota_policy(Some(quota.clone()))
        .with_max_blocked_mods(2);
    let mut bridge = ModSandboxAttestationRuntimeBridge::new(10, policy).expect("create bridge");

    let mut bad_1 = make_clean_input("bad_one", "issuer", 1, 50, &quota);
    bad_1.bundle.valid_until_epoch = 5;
    let r1 = bridge.admit_attestation(1, bad_1);
    assert_eq!(r1.status, ModAttestationRuntimeStatus::Blocked);
    assert!(!bridge.is_circuit_breaker_tripped());

    let mut bad_2 = make_clean_input("bad_two", "issuer", 1, 50, &quota);
    bad_2.bundle.valid_until_epoch = 5;
    let r2 = bridge.admit_attestation(2, bad_2);
    assert_eq!(r2.status, ModAttestationRuntimeStatus::Blocked);
    assert!(r2.circuit_breaker_tripped);
    assert!(bridge.is_circuit_breaker_tripped());
    assert_eq!(bridge.stats().circuit_breaker_trips, 1);

    let good = make_clean_input("good_blocked_by_cb", "issuer", 1, 50, &quota);
    let r3 = bridge.admit_attestation(3, good.clone());
    assert_eq!(r3.status, ModAttestationRuntimeStatus::Blocked);
    assert!(r3.circuit_breaker_tripped);
    assert_eq!(r3.evicted_blocked_mod_id.as_deref(), Some("bad_one"));
    assert_eq!(bridge.stats().circuit_breaker_rejections, 1);
    assert_eq!(bridge.stats().blocked_evictions, 1);

    assert!(bridge.reset_circuit_breaker(4));
    assert!(!bridge.is_circuit_breaker_tripped());
    assert!(bridge.release_blocked_mod(5, "good_blocked_by_cb"));

    let r4 = bridge.admit_attestation(6, good);
    assert_eq!(r4.status, ModAttestationRuntimeStatus::Active);
    assert!(bridge.is_mod_active("good_blocked_by_cb"));
}

#[test]
fn e5_attestation_hot_reload_order_determinism_and_duplicate_rejection() {
    let quota = ModSandboxQuotaPolicy::standard();
    let policy = ModSandboxAttestationRuntimePolicy::strict()
        .with_expected_quota_policy(Some(quota.clone()));

    let m1 = make_clean_input("mod_01", "issuer", 1, 100, &quota);
    let m2 = make_clean_input("mod_02", "issuer", 1, 100, &quota);
    let mut m3 = make_clean_input("mod_03", "issuer", 1, 100, &quota);
    m3.bundle.valid_until_epoch = 2;
    let m4 = make_clean_input("mod_04", "issuer", 1, 100, &quota);

    let mut b_forward =
        ModSandboxAttestationRuntimeBridge::new(10, policy.clone()).expect("bridge forward");
    let mut b_reverse =
        ModSandboxAttestationRuntimeBridge::new(10, policy.clone()).expect("bridge reverse");
    let mut b_shuffled =
        ModSandboxAttestationRuntimeBridge::new(10, policy).expect("bridge shuffled");

    let out_fwd = b_forward
        .hot_reload_attestations(10, vec![m1.clone(), m2.clone(), m3.clone(), m4.clone()])
        .expect("reload forward");
    let out_rev = b_reverse
        .hot_reload_attestations(10, vec![m4.clone(), m3.clone(), m2.clone(), m1.clone()])
        .expect("reload reverse");
    let out_shuf = b_shuffled
        .hot_reload_attestations(10, vec![m3.clone(), m1.clone(), m4.clone(), m2.clone()])
        .expect("reload shuffled");

    assert_eq!(out_fwd, out_rev);
    assert_eq!(out_fwd, out_shuf);
    assert_eq!(
        b_forward.state_digest_blake3(),
        b_reverse.state_digest_blake3()
    );
    assert_eq!(
        b_forward.state_digest_blake3(),
        b_shuffled.state_digest_blake3()
    );
    assert_eq!(
        b_forward.export_canonical_json(true),
        b_reverse.export_canonical_json(true)
    );
    assert_eq!(
        b_forward.export_canonical_ron(true),
        b_shuffled.export_canonical_ron(true)
    );

    let before_dup = b_forward.state_digest_blake3();
    let dup_err = b_forward
        .hot_reload_attestations(11, vec![m1.clone(), m1])
        .expect_err("duplicate mod id must fail fast");
    assert!(matches!(
        dup_err,
        ModSandboxAttestationRuntimeBridgeError::DuplicateModInReloadBatch { ref mod_id }
            if mod_id == "mod_01"
    ));
    assert_eq!(b_forward.state_digest_blake3(), before_dup);
}

#[test]
fn e5_attestation_pie_isolation_and_full_rollback() {
    let quota = ModSandboxQuotaPolicy::standard();
    let policy = ModSandboxAttestationRuntimePolicy::strict()
        .with_expected_quota_policy(Some(quota.clone()));
    let mut bridge = ModSandboxAttestationRuntimeBridge::new(10, policy).expect("create bridge");

    let base_mod = make_clean_input("base_mod", "issuer-core", 1, 100, &quota);
    let _ = bridge.admit_attestation(1, base_mod);

    assert_eq!(
        bridge.participant_name(),
        MOD_SANDBOX_ATTESTATION_BRIDGE_PARTICIPANT_NAME
    );
    let baseline_hash = bridge.state_hash();
    let baseline_json = bridge.export_canonical_json(true);

    let entered_hash = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(entered_hash, baseline_hash);
    assert!(matches!(
        bridge.enter_pie_session(),
        Err(ModSandboxAttestationRuntimeBridgeError::PieSessionAlreadyActive)
    ));

    let pie_only = make_clean_input("pie_only_mod", "issuer-pie", 1, 100, &quota);
    let _ = bridge.admit_attestation(2, pie_only);
    let _ = bridge.apply_revocation_list(
        3,
        ModSandboxRevocationList::new()
            .revoke_mod_id(ModId::parse("base_mod").expect("valid mod id")),
    );
    let _ = bridge.advance_epoch(4, 99).expect("advance epoch in PIE");
    let _ = bridge
        .switch_policy(5, ModSandboxAttestationRuntimePolicy::circuit_break(1))
        .expect("switch policy in PIE");
    assert_ne!(bridge.state_hash(), baseline_hash);
    assert!(!bridge.is_mod_active("base_mod"));

    bridge.reset_pie_state();
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert!(bridge.is_in_pie_session());

    let _ = bridge.revoke_mod_id(6, ModId::parse("base_mod").expect("valid mod id"));
    assert_ne!(bridge.state_hash(), baseline_hash);

    let restored_hash = bridge.exit_pie_session().expect("exit PIE");
    assert_eq!(restored_hash, baseline_hash);
    assert!(!bridge.is_in_pie_session());
    assert_eq!(bridge.export_canonical_json(true), baseline_json);
    assert!(bridge.is_mod_active("base_mod"));
    assert!(!bridge.is_mod_active("pie_only_mod"));
    assert!(matches!(
        bridge.exit_pie_session(),
        Err(ModSandboxAttestationRuntimeBridgeError::PieSessionNotActive)
    ));
}

#[test]
fn e5_attestation_ron_json_roundtrip_and_tamper_detection() {
    let quota = ModSandboxQuotaPolicy::standard();
    let policy = ModSandboxAttestationRuntimePolicy::degrade_to_safe_mode()
        .with_expected_quota_policy(Some(quota.clone()));
    let mut bridge = ModSandboxAttestationRuntimeBridge::new(15, policy).expect("create bridge");

    let active = make_clean_input("mod_active", "issuer-ok", 1, 100, &quota);
    let expired = make_clean_input("mod_expired", "issuer-ok", 1, 10, &quota);
    let mut tampered = make_clean_input("mod_tampered", "issuer-ok", 1, 100, &quota);
    tampered.bundle.issuer_id = String::from("tampered");

    let out_active = bridge.admit_attestation(1, active);
    let _ = bridge.admit_attestation(2, expired);
    let _ = bridge.admit_attestation(3, tampered);
    let _ = bridge.revoke_issuer(4, "issuer-banned");

    let outcome_json = out_active.to_canonical_json(true);
    let outcome_ron = out_active.to_canonical_ron(true);
    assert!(!outcome_json.contains('\r'));
    assert!(!outcome_ron.contains('\r'));

    let snap = bridge.export_snapshot();
    let proj = bridge.export_projection();

    for pretty in [false, true] {
        let snap_json = snap.to_canonical_json(pretty);
        let snap_ron = snap.to_canonical_ron(pretty);
        let proj_json = proj.to_canonical_json(pretty);
        let proj_ron = proj.to_canonical_ron(pretty);

        assert_eq!(
            ModSandboxAttestationRuntimeSnapshot::from_canonical_json(
                &snap_json.replace('\n', "\r\n")
            )
            .expect("snap json crlf"),
            snap
        );
        assert_eq!(
            ModSandboxAttestationRuntimeSnapshot::from_canonical_ron(
                &snap_ron.replace('\n', "\r\n")
            )
            .expect("snap ron crlf"),
            snap
        );
        assert_eq!(
            ModSandboxAttestationRuntimeProjection::from_canonical_json(
                &proj_json.replace('\n', "\r\n")
            )
            .expect("proj json crlf"),
            proj
        );
        assert_eq!(
            ModSandboxAttestationRuntimeProjection::from_canonical_ron(
                &proj_ron.replace('\n', "\r\n")
            )
            .expect("proj ron crlf"),
            proj
        );
    }

    let mut reusable = String::with_capacity(16_384);
    reusable.push_str("DIRTY");
    let cap_before = reusable.capacity();
    bridge.export_canonical_json_into(&mut reusable, true);
    assert_eq!(reusable, bridge.export_canonical_json(true));
    assert_eq!(reusable.capacity(), cap_before);
    bridge.export_canonical_ron_into(&mut reusable, true);
    assert_eq!(reusable, bridge.export_canonical_ron(true));
    assert_eq!(reusable.capacity(), cap_before);

    let tampered_json = bridge
        .export_canonical_json(true)
        .replace("\"current_epoch\": 15", "\"current_epoch\": 99");
    assert!(matches!(
        ModSandboxAttestationRuntimeSnapshot::from_canonical_json(&tampered_json),
        Err(ModSandboxAttestationRuntimeBridgeError::DigestMismatch { .. })
    ));

    let tampered_proj_ron = bridge
        .export_projection_ron(true)
        .replace("current_epoch: 15", "current_epoch: 99");
    assert!(matches!(
        ModSandboxAttestationRuntimeProjection::from_canonical_ron(&tampered_proj_ron),
        Err(ModSandboxAttestationRuntimeBridgeError::DigestMismatch { .. })
    ));
}

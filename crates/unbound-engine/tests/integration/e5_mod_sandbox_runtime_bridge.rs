use unbound_engine::assets::{
    ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction, ModId, ModSandboxQuotaPolicy,
    ModSandboxViolationKind,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::prelude::{
    MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME, ModSandboxAdmissionDecision,
    ModSandboxDiagnosticEventKind, ModSandboxPolicyTier, ModSandboxRuntimeBridge,
    ModSandboxRuntimeBridgeError, ModSandboxRuntimePolicy, ModSandboxRuntimeProjection,
    ModSandboxRuntimeSnapshot, ModSandboxWarningAdmissionMode,
};

fn valid_hex_digest(seed: u8) -> String {
    let mut out = String::with_capacity(64);
    for idx in 0..32_u8 {
        let byte = seed.wrapping_add(idx);
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn make_strict_clean_bundle(mod_id: &str, bytes: u64) -> ModAuditPackageInput {
    ModAuditPackageInput::full_bundle(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("data/{mod_id}_config.ron"), bytes)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x11)),
        ],
    )
}

fn make_standard_script_bundle(mod_id: &str, bytes: u64) -> ModAuditPackageInput {
    ModAuditPackageInput::full_bundle(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("scripts/{mod_id}.cha"), bytes)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x22)),
        ],
    )
}

fn make_warning_bundle(mod_id: &str, single_file_bytes: u64) -> ModAuditPackageInput {
    ModAuditPackageInput::full_bundle(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("textures/{mod_id}.png"), single_file_bytes)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x33)),
        ],
    )
}

fn make_forbidden_binary_bundle(mod_id: &str) -> ModAuditPackageInput {
    ModAuditPackageInput::full_bundle(
        ModId::parse(mod_id).expect("valid mod id"),
        vec![
            ModAuditAssetEntry::new(format!("bin/{mod_id}.dll"), 4096)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x44)),
        ],
    )
}

#[test]
fn mod_sandbox_multi_tier_admission_warn_block_and_bounded_quarantine_eviction() {
    let mut custom_quota = ModSandboxQuotaPolicy::standard();
    custom_quota.max_total_bytes = 10_000;
    custom_quota.max_single_file_bytes = 10_000;
    custom_quota.warning_threshold_bps = 8_000;

    let policy = ModSandboxRuntimePolicy::custom(custom_quota)
        .with_warning_admission_mode(ModSandboxWarningAdmissionMode::AllowWithWarning)
        .with_max_quarantined_mods(2)
        .with_max_diagnostics_len(16)
        .with_max_total_active_bytes(Some(15_000));

    let mut bridge = ModSandboxRuntimeBridge::new(policy).expect("create custom bridge");

    let clean = bridge
        .admit_package(1, make_strict_clean_bundle("mod_clean", 4_000))
        .expect("admit clean");
    assert_eq!(clean.decision, ModSandboxAdmissionDecision::Admitted);
    assert!(clean.is_admitted());
    assert!(!clean.is_quarantined());

    let warned = bridge
        .admit_package(2, make_warning_bundle("mod_warn", 8_500))
        .expect("admit with warning");
    assert_eq!(
        warned.decision,
        ModSandboxAdmissionDecision::AdmittedWithWarnings
    );
    assert!(warned.is_admitted());
    assert_eq!(bridge.active_ledger().total_active_mods, 2);
    assert_eq!(bridge.active_ledger().total_active_bytes, 12_500);
    assert!(bridge.active_ledger().total_active_warnings > 0);

    let budget_overflow = bridge
        .admit_package(3, make_strict_clean_bundle("mod_overflow", 4_000))
        .expect("quarantine on aggregate budget");
    assert_eq!(
        budget_overflow.decision,
        ModSandboxAdmissionDecision::Quarantined
    );
    assert!(budget_overflow.aggregate_budget_exceeded);
    assert!(bridge.is_mod_quarantined("mod_overflow"));

    let blocked_a = bridge
        .admit_package(4, make_forbidden_binary_bundle("mod_bad_a"))
        .expect("quarantine bad_a");
    assert!(blocked_a.is_quarantined());
    assert_eq!(bridge.quarantined_mods().len(), 2);

    let blocked_b = bridge
        .admit_package(5, make_forbidden_binary_bundle("mod_bad_b"))
        .expect("quarantine bad_b with eviction");
    assert!(blocked_b.is_quarantined());
    assert_eq!(
        blocked_b.evicted_quarantine_mod_id.as_deref(),
        Some("mod_overflow")
    );
    assert_eq!(bridge.quarantined_mods().len(), 2);
    assert!(!bridge.is_mod_quarantined("mod_overflow"));
    assert!(bridge.is_mod_quarantined("mod_bad_a"));
    assert!(bridge.is_mod_quarantined("mod_bad_b"));
    assert_eq!(bridge.stats().quarantine_eviction_count, 1);

    let quarantine_on_warn_policy = bridge
        .policy()
        .clone()
        .with_warning_admission_mode(ModSandboxWarningAdmissionMode::QuarantineOnWarning);
    let switched = bridge
        .switch_policy(6, quarantine_on_warn_policy)
        .expect("switch to quarantine_on_warning");
    assert!(
        switched
            .quarantined_mod_ids
            .contains(&String::from("mod_warn"))
    );
    assert!(!bridge.is_mod_active("mod_warn"));
    assert!(bridge.is_mod_quarantined("mod_warn"));
}

#[test]
fn mod_sandbox_tier_switch_and_hot_reload_are_atomic_with_zero_partial_state() {
    let mut bridge = ModSandboxRuntimeBridge::with_tier(ModSandboxPolicyTier::Standard)
        .expect("create standard bridge");

    let _ = bridge
        .admit_package(10, make_strict_clean_bundle("mod_data", 2_048))
        .expect("admit data");
    let _ = bridge
        .admit_package(11, make_standard_script_bundle("mod_script", 1_024))
        .expect("admit script under standard");
    assert!(bridge.is_mod_active("mod_data"));
    assert!(bridge.is_mod_active("mod_script"));
    assert_eq!(bridge.quarantined_mods().len(), 0);

    let strict_recompute = bridge
        .switch_policy_tier(12, ModSandboxPolicyTier::Strict)
        .expect("switch to strict");
    assert_eq!(
        strict_recompute.policy_tier_after,
        ModSandboxPolicyTier::Strict
    );
    assert!(bridge.is_mod_active("mod_data"));
    assert!(!bridge.is_mod_active("mod_script"));
    assert!(bridge.is_mod_quarantined("mod_script"));
    assert_eq!(bridge.active_ledger().total_active_mods, 1);
    assert_eq!(bridge.active_ledger().total_active_bytes, 2_048);

    let dev_recompute = bridge
        .switch_policy_tier(13, ModSandboxPolicyTier::Development)
        .expect("switch to development");
    assert_eq!(
        dev_recompute.policy_tier_after,
        ModSandboxPolicyTier::Development
    );
    assert!(bridge.is_mod_active("mod_data"));
    assert!(bridge.is_mod_active("mod_script"));
    assert!(bridge.quarantined_mods().is_empty());

    let digest_before_error = bridge.state_digest_blake3();
    let gen_before_error = bridge.runtime_generation();

    let mut invalid_quota = ModSandboxQuotaPolicy::standard();
    invalid_quota.max_file_count = 0;
    let invalid_policy = ModSandboxRuntimePolicy::custom(invalid_quota);
    let err = bridge
        .switch_policy(14, invalid_policy)
        .expect_err("invalid policy must fail atomically");
    assert!(matches!(
        err,
        ModSandboxRuntimeBridgeError::QuotaError { .. }
    ));
    assert_eq!(bridge.state_digest_blake3(), digest_before_error);
    assert_eq!(bridge.runtime_generation(), gen_before_error);

    let dup_reload_err = bridge
        .reload_mod_stack(
            15,
            vec![
                make_strict_clean_bundle("dup_mod", 512),
                make_strict_clean_bundle("dup_mod", 1024),
            ],
        )
        .expect_err("duplicate mod id in reload batch must fail atomically");
    assert!(matches!(
        dup_reload_err,
        ModSandboxRuntimeBridgeError::DuplicateModInReloadBatch { .. }
    ));
    assert_eq!(bridge.state_digest_blake3(), digest_before_error);
    assert_eq!(bridge.runtime_generation(), gen_before_error);
}

#[test]
fn mod_sandbox_pie_session_and_participant_full_rollback_zero_residue() {
    let mut bridge = ModSandboxRuntimeBridge::with_tier(ModSandboxPolicyTier::Standard)
        .expect("create standard bridge");
    let _ = bridge
        .admit_package(1, make_strict_clean_bundle("base_pack", 4_096))
        .expect("admit base");
    let _ = bridge
        .admit_package(2, make_standard_script_bundle("script_pack", 2_048))
        .expect("admit script");

    assert_eq!(
        bridge.participant_name(),
        MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME
    );
    let pre_pie_digest = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(pre_pie_digest, bridge.state_hash());
    assert!(bridge.is_in_pie_session());
    assert_eq!(
        bridge.enter_pie_session(),
        Err(ModSandboxRuntimeBridgeError::PieSessionAlreadyActive)
    );

    let _ = bridge
        .switch_policy_tier(3, ModSandboxPolicyTier::Strict)
        .expect("strict tier in PIE");
    assert!(bridge.is_mod_quarantined("script_pack"));

    let delta_ok = ModAuditPackageInput::delta_patch(
        ModId::parse("base_pack").expect("valid id"),
        vec![
            ModAuditAssetEntry::new("data/base_patch.ron", 512)
                .with_mount_domain("mod_patch")
                .with_content_blake3_hex(valid_hex_digest(0x55))
                .with_delta_action(ModDeltaEntryAction::Modify),
        ],
    );
    let delta_res = bridge
        .apply_delta_patch(4, delta_ok)
        .expect("apply delta patch in PIE");
    assert_eq!(delta_res.decision, ModSandboxAdmissionDecision::Admitted);
    assert_eq!(
        bridge
            .active_mod("base_pack")
            .expect("base_pack active")
            .patch_count,
        1
    );

    let delta_bad = ModAuditPackageInput::delta_patch(
        ModId::parse("evil_delta").expect("valid id"),
        vec![
            ModAuditAssetEntry::new("engine/internal/secret.ron", 128)
                .with_mount_domain("mod_patch")
                .with_content_blake3_hex(valid_hex_digest(0x66))
                .with_delta_action(ModDeltaEntryAction::Add),
        ],
    );
    let bad_res = bridge
        .apply_delta_patch(5, delta_bad)
        .expect("quarantine evil delta in PIE");
    assert!(bad_res.is_quarantined());
    assert!(
        bridge
            .quarantined_mods()
            .get("evil_delta")
            .expect("evil_delta quarantined")
            .violation_kinds
            .contains(&ModSandboxViolationKind::PathTraversalOrReserved)
    );
    assert_ne!(bridge.state_digest_blake3(), pre_pie_digest);

    let restored = bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_in_pie_session());
    assert_eq!(restored, pre_pie_digest);
    assert_eq!(bridge.state_hash(), pre_pie_digest);
    assert_eq!(bridge.policy_tier(), ModSandboxPolicyTier::Standard);
    assert!(bridge.is_mod_active("base_pack"));
    assert!(bridge.is_mod_active("script_pack"));
    assert_eq!(
        bridge
            .active_mod("base_pack")
            .expect("base_pack active")
            .patch_count,
        0
    );
    assert!(bridge.quarantined_mods().is_empty());
    assert_eq!(
        bridge.exit_pie_session(),
        Err(ModSandboxRuntimeBridgeError::PieSessionNotActive)
    );
}

#[test]
fn mod_sandbox_cross_input_order_determinism_and_ron_json_roundtrip_into_consistency() {
    let pkg_a = ModAuditPackageInput::full_bundle(
        ModId::parse("alpha_mod").expect("valid id"),
        vec![
            ModAuditAssetEntry::new("data/z.ron", 300)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x01)),
            ModAuditAssetEntry::new("data/a.ron", 700)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x02)),
        ],
    );
    let pkg_a_rev = ModAuditPackageInput::full_bundle(
        ModId::parse("alpha_mod").expect("valid id"),
        vec![
            ModAuditAssetEntry::new("data/a.ron", 700)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x02)),
            ModAuditAssetEntry::new("data/z.ron", 300)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest(0x01)),
        ],
    );
    let pkg_b = make_standard_script_bundle("beta_script", 1_500);
    let pkg_c = make_forbidden_binary_bundle("gamma_blocked");

    let mut bridge_a =
        ModSandboxRuntimeBridge::with_tier(ModSandboxPolicyTier::Standard).expect("bridge a");
    let mut bridge_b =
        ModSandboxRuntimeBridge::with_tier(ModSandboxPolicyTier::Standard).expect("bridge b");

    let _ = bridge_a
        .reload_mod_stack(100, vec![pkg_a, pkg_b.clone(), pkg_c.clone()])
        .expect("reload order A");
    let _ = bridge_b
        .reload_mod_stack(100, vec![pkg_c, pkg_b, pkg_a_rev])
        .expect("reload order B");

    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );
    assert_eq!(bridge_a.export_projection(), bridge_b.export_projection());
    assert_eq!(bridge_a.export_snapshot(), bridge_b.export_snapshot());
    assert_eq!(
        bridge_a.export_canonical_json(true),
        bridge_b.export_canonical_json(true)
    );
    assert_eq!(
        bridge_a.export_canonical_ron(true),
        bridge_b.export_canonical_ron(true)
    );
    assert!(
        bridge_a
            .diagnostics()
            .iter()
            .any(|ev| ev.kind == ModSandboxDiagnosticEventKind::ModStackReloaded)
    );

    let snap = bridge_a.export_snapshot();
    let proj = bridge_a.export_projection();

    for pretty in [false, true] {
        let snap_json = snap.to_canonical_json(pretty);
        let snap_ron = snap.to_canonical_ron(pretty);
        let proj_json = proj.to_canonical_json(pretty);
        let proj_ron = proj.to_canonical_ron(pretty);

        assert!(!snap_json.contains('\r') && snap_json.ends_with('\n'));
        assert!(!snap_ron.contains('\r') && snap_ron.ends_with('\n'));
        assert!(!proj_json.contains('\r') && proj_json.ends_with('\n'));
        assert!(!proj_ron.contains('\r') && proj_ron.ends_with('\n'));

        let rt_snap_json =
            ModSandboxRuntimeSnapshot::from_canonical_json(&snap_json.replace('\n', "\r\n"))
                .expect("snapshot json crlf roundtrip");
        let rt_snap_ron =
            ModSandboxRuntimeSnapshot::from_canonical_ron(&snap_ron.replace('\n', "\r\n"))
                .expect("snapshot ron crlf roundtrip");
        assert_eq!(rt_snap_json, snap);
        assert_eq!(rt_snap_ron, snap);
        assert_eq!(rt_snap_json.to_canonical_json(pretty), snap_json);
        assert_eq!(rt_snap_ron.to_canonical_ron(pretty), snap_ron);

        let rt_proj_json =
            ModSandboxRuntimeProjection::from_canonical_json(&proj_json.replace('\n', "\r\n"))
                .expect("projection json crlf roundtrip");
        let rt_proj_ron =
            ModSandboxRuntimeProjection::from_canonical_ron(&proj_ron.replace('\n', "\r\n"))
                .expect("projection ron crlf roundtrip");
        assert_eq!(rt_proj_json, proj);
        assert_eq!(rt_proj_ron, proj);

        let mut reuse_buf = String::with_capacity(16_384);
        reuse_buf.push_str("PREEXISTING_GARBAGE_BYTES");
        let cap = reuse_buf.capacity();

        bridge_a.export_canonical_json_into(&mut reuse_buf, pretty);
        assert_eq!(reuse_buf, snap_json);
        assert_eq!(reuse_buf.capacity(), cap);

        bridge_a.export_canonical_ron_into(&mut reuse_buf, pretty);
        assert_eq!(reuse_buf, snap_ron);
        assert_eq!(reuse_buf.capacity(), cap);

        bridge_a.export_projection_json_into(&mut reuse_buf, pretty);
        assert_eq!(reuse_buf, proj_json);
        assert_eq!(reuse_buf.capacity(), cap);

        bridge_a.export_projection_ron_into(&mut reuse_buf, pretty);
        assert_eq!(reuse_buf, proj_ron);
        assert_eq!(reuse_buf.capacity(), cap);
    }

    let tampered_json = snap
        .to_canonical_json(true)
        .replace("alpha_mod", "alpha_tampered");
    let tamper_err = ModSandboxRuntimeSnapshot::from_canonical_json(&tampered_json)
        .expect_err("tampered snapshot must fail integrity check");
    assert!(matches!(
        tamper_err,
        ModSandboxRuntimeBridgeError::DigestMismatch { .. }
    ));
}

use std::collections::BTreeSet;

use unbound_engine_assets::{
    AssetError, AssetOverlayOwnership, AssetShadowConflict, AssetShadowKind,
    MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MemoryMount, ModId, ModOverlayConflictPolicy, ModOverlayDiffApplyOptions,
    ModOverlayDiffApplyStatus, ModOverlayDiffConflictKind, ModOverlayDiffDeltaPatch,
    ModOverlayDiffDeltaPatchError, ModOverlayDiffIssueCode, ModOverlayDiffPreflightStatus,
    ModOverlayDiffRollbackPlan, ModOverlayDiffSnapshot, ModOverlayDiffSnapshotBuilder, ModSemVer,
    MountLayerTier, OverlayLayerKind, OverlayLayerRef, VirtualMountStack,
    apply_mod_overlay_diff_delta, apply_mod_overlay_diff_delta_cloned,
    apply_mod_overlay_diff_delta_rollback, apply_mod_overlay_diff_delta_rollback_cloned,
    apply_mod_overlay_diff_delta_rollback_with_options, apply_mod_overlay_diff_delta_with_options,
    audit_virtual_mount_stack, build_mod_overlay_diff_rollback_plan,
    detect_mod_overlay_diff_patch_conflicts, diagnose_mod_overlay_diff_delta,
    diagnose_mod_overlay_diff_delta_with_options, plan_mod_overlay_diff_delta,
    plan_mod_overlay_diff_delta_with_rollback, preflight_mod_overlay_diff_delta,
    preflight_mod_overlay_diff_delta_with_options, verify_mod_overlay_diff_delta,
};

fn hex_blake3(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = blake3::hash(data);
    let mut out = String::with_capacity(64);
    for &b in digest.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn make_layer(mount_id: &str, tier: MountLayerTier, priority: i32) -> OverlayLayerRef {
    let kind = OverlayLayerKind::from_tier(tier);
    let mod_id = if kind == OverlayLayerKind::Mod {
        mount_id
            .strip_prefix("mod:")
            .and_then(|raw| ModId::parse(raw).ok())
    } else {
        None
    };
    let version = if mod_id.is_some() {
        Some(ModSemVer::new(1, 0, 0))
    } else {
        None
    };
    OverlayLayerRef {
        mount_id: mount_id.to_owned(),
        kind,
        tier,
        priority,
        mod_id,
        version,
    }
}

fn build_base_snapshot() -> ModOverlayDiffSnapshot {
    let base_layer = make_layer("base", MountLayerTier::Base, MOUNT_PRIORITY_BASE);
    let alpha_layer = make_layer("mod:alpha", MountLayerTier::Mod(0), MOUNT_PRIORITY_MOD);

    ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(1)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base_layer.clone())
        .insert_layer(alpha_layer.clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("core/boot.ron"),
            winner: base_layer.clone(),
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"core-boot-v1"),
            winning_byte_len: 12,
        })
        .insert_asset(AssetOverlayOwnership {
            path: String::from("textures/hero.png"),
            winner: alpha_layer,
            shadowed: vec![base_layer],
            kind: AssetShadowKind::ModOverridesBase,
            winning_content_blake3: hex_blake3(b"hero-alpha-v1"),
            winning_byte_len: 13,
        })
        .build()
        .expect("build base snapshot")
}

#[test]
fn bridge_from_virtual_mount_stack_audit_snapshot_is_deterministic() {
    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("core/boot.ron", b"boot-core".to_vec())
        .expect("insert boot");
    base.insert("textures/sky.png", b"sky-base".to_vec())
        .expect("insert sky");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut mod_a = MemoryMount::new();
    mod_a
        .insert("textures/sky.png", b"sky-alpha".to_vec())
        .expect("insert alpha sky");
    stack
        .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_a)
        .expect("mount alpha");

    let mut mod_b = MemoryMount::new();
    mod_b
        .insert("textures/sky.png", b"sky-beta".to_vec())
        .expect("insert beta sky");
    stack
        .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 1, mod_b)
        .expect("mount beta");

    let overlay = audit_virtual_mount_stack(&stack).expect("audit stack");
    let mut protected = BTreeSet::new();
    protected.insert(String::from("core/"));
    let mut locked = BTreeSet::new();
    locked.insert(String::from("base"));

    let snap_a = ModOverlayDiffSnapshot::from_mod_overlay_snapshot(
        "ws_bridge_test",
        1,
        &overlay,
        protected.clone(),
        locked.clone(),
        ModOverlayConflictPolicy::default(),
    )
    .expect("bridge a");
    let snap_b = ModOverlayDiffSnapshot::from_mod_overlay_snapshot(
        "ws_bridge_test",
        1,
        &overlay,
        protected,
        locked,
        ModOverlayConflictPolicy::default(),
    )
    .expect("bridge b");

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.schema_version, MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION);
    assert_eq!(
        snap_a.source_audit_digest_blake3,
        Some(overlay.audit_digest_blake3)
    );
    assert_eq!(snap_a.layers.len(), 3);
    assert_eq!(snap_a.assets.len(), 2);
    assert_eq!(snap_a.conflicts.len(), 1);
    assert!(snap_a.conflicts.contains_key("textures/sky.png"));
}

#[test]
fn plan_preflight_verify_apply_idempotent_replay_and_rollback_e2e() {
    let base = build_base_snapshot();
    let beta_layer = make_layer("mod:beta", MountLayerTier::Mod(1), MOUNT_PRIORITY_MOD + 1);

    let mut target_builder = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_layer(beta_layer.clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("textures/hero.png"),
            winner: beta_layer.clone(),
            shadowed: vec![
                base.layers["mod:alpha"].clone(),
                base.layers["base"].clone(),
            ],
            kind: AssetShadowKind::ModVsModConflict,
            winning_content_blake3: hex_blake3(b"hero-beta-v2"),
            winning_byte_len: 12,
        })
        .insert_asset(AssetOverlayOwnership {
            path: String::from("textures/cape.png"),
            winner: beta_layer.clone(),
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"cape-beta-v2"),
            winning_byte_len: 12,
        })
        .insert_conflict(AssetShadowConflict {
            path: String::from("textures/hero.png"),
            kind: AssetShadowKind::ModVsModConflict,
            winner: beta_layer.clone(),
            contending_mods: vec![beta_layer, base.layers["mod:alpha"].clone()],
            same_priority_contenders: Vec::new(),
            shadowed_by_patch: false,
        });
    target_builder = target_builder.with_conflict_policy(ModOverlayConflictPolicy::default());
    let target = target_builder.build().expect("build target");

    let (patch, rollback) =
        plan_mod_overlay_diff_delta_with_rollback("patch_overlay_001", &base, &target)
            .expect("plan with rollback");
    assert_eq!(patch.stats.added_layers, 1);
    assert_eq!(patch.stats.added_assets, 1);
    assert_eq!(patch.stats.updated_assets, 1);
    assert_eq!(patch.stats.added_conflicts, 1);

    let explicit_rollback =
        build_mod_overlay_diff_rollback_plan(&base, &target, &patch).expect("explicit rollback");
    assert_eq!(rollback, explicit_rollback);

    let preflight = preflight_mod_overlay_diff_delta(&base, &patch);
    assert_eq!(preflight.status, ModOverlayDiffPreflightStatus::Ready);
    assert!(preflight.issues.is_empty());

    let diag = diagnose_mod_overlay_diff_delta(&base, &patch);
    assert!(diag.applicable);
    assert!(!diag.idempotent_replay);
    assert!(diag.issues.is_empty());

    let verify = verify_mod_overlay_diff_delta(&base, &patch).expect("verify");
    assert!(verify.verified);
    assert_eq!(
        verify.computed_target_digest_blake3,
        target.snapshot_digest_blake3
    );

    let (cloned_after, cloned_outcome) =
        apply_mod_overlay_diff_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(cloned_outcome.status, ModOverlayDiffApplyStatus::Applied);
    assert_eq!(cloned_after, target);

    let mut live = base.clone();
    let outcome = apply_mod_overlay_diff_delta(&mut live, &patch).expect("apply in-place");
    assert_eq!(outcome.applied_revision, 2);
    assert_eq!(live, target);

    let preflight_replay = preflight_mod_overlay_diff_delta(&live, &patch);
    assert_eq!(
        preflight_replay.status,
        ModOverlayDiffPreflightStatus::IdempotentReplay
    );
    let replay_outcome = apply_mod_overlay_diff_delta(&mut live, &patch).expect("replay ok");
    assert_eq!(
        replay_outcome.status,
        ModOverlayDiffApplyStatus::IdempotentReplay
    );

    let disallow_opts = ModOverlayDiffApplyOptions {
        allow_idempotent_replay: false,
        ..ModOverlayDiffApplyOptions::default()
    };
    let before_rejected_replay = live.clone();
    let replay_err = apply_mod_overlay_diff_delta_with_options(&mut live, &patch, &disallow_opts)
        .expect_err("replay disabled must reject");
    assert!(matches!(
        replay_err,
        ModOverlayDiffDeltaPatchError::IdempotentReplayRejected { .. }
    ));
    assert_eq!(live, before_rejected_replay);

    let (rolled_back_clone, rb_outcome) =
        apply_mod_overlay_diff_delta_rollback_cloned(&live, &rollback).expect("rollback cloned");
    assert_eq!(rb_outcome.status, ModOverlayDiffApplyStatus::Applied);
    assert_eq!(rolled_back_clone, base);

    apply_mod_overlay_diff_delta_rollback(&mut live, &rollback).expect("rollback in-place");
    assert_eq!(live, base);
}

#[test]
fn safety_gates_block_protected_paths_locked_mounts_and_high_risk_conflicts_with_zero_side_effects()
{
    let base = build_base_snapshot();
    let rogue_mod = make_layer("mod:rogue", MountLayerTier::Mod(5), MOUNT_PRIORITY_MOD + 5);

    let protected_target = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_layer(rogue_mod.clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("core/boot.ron"),
            winner: rogue_mod.clone(),
            shadowed: vec![base.layers["base"].clone()],
            kind: AssetShadowKind::ModOverridesBase,
            winning_content_blake3: hex_blake3(b"hijacked-boot"),
            winning_byte_len: 13,
        })
        .insert_asset(base.assets["textures/hero.png"].clone())
        .build()
        .expect("build protected target");

    let (protected_patch, protected_rollback) =
        plan_mod_overlay_diff_delta_with_rollback("patch_protected", &base, &protected_target)
            .expect("plan protected");

    let diag = diagnose_mod_overlay_diff_delta(&base, &protected_patch);
    assert!(!diag.applicable);
    assert!(
        diag.issues
            .iter()
            .any(|i| i.code == ModOverlayDiffIssueCode::ProtectedPathMutationBlocked)
    );
    assert!(
        diag.issues
            .iter()
            .any(|i| i.code == ModOverlayDiffIssueCode::LockedMountMutationBlocked)
    );

    let mut live = base.clone();
    let blocked_err = apply_mod_overlay_diff_delta(&mut live, &protected_patch)
        .expect_err("must block protected path & locked mount");
    assert!(matches!(
        blocked_err,
        ModOverlayDiffDeltaPatchError::SafetyGateBlocked { .. }
    ));
    assert_eq!(live, base);

    let bad_token_opts =
        ModOverlayDiffApplyOptions::with_approval("bad token !!", true, true, true);
    let bad_token_diag =
        diagnose_mod_overlay_diff_delta_with_options(&base, &protected_patch, &bad_token_opts);
    assert!(!bad_token_diag.applicable);
    assert!(
        bad_token_diag
            .issues
            .iter()
            .any(|i| i.code == ModOverlayDiffIssueCode::InvalidApprovalToken)
    );

    let approved_opts =
        ModOverlayDiffApplyOptions::with_approval("APPROVAL-SEC-2026-01", true, true, false);
    apply_mod_overlay_diff_delta_with_options(&mut live, &protected_patch, &approved_opts)
        .expect("approved protected/locked mutation should succeed");
    assert_eq!(live, protected_target);

    apply_mod_overlay_diff_delta_rollback_with_options(
        &mut live,
        &protected_rollback,
        &approved_opts,
    )
    .expect("approved rollback should succeed");
    assert_eq!(live, base);

    let tie_layer = make_layer("mod:tie", MountLayerTier::Mod(0), MOUNT_PRIORITY_MOD);
    let high_risk_target = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_layer(tie_layer.clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("textures/hero.png"),
            winner: tie_layer.clone(),
            shadowed: vec![
                base.layers["mod:alpha"].clone(),
                base.layers["base"].clone(),
            ],
            kind: AssetShadowKind::SamePriorityModConflict,
            winning_content_blake3: hex_blake3(b"hero-tie"),
            winning_byte_len: 8,
        })
        .insert_conflict(AssetShadowConflict {
            path: String::from("textures/hero.png"),
            kind: AssetShadowKind::SamePriorityModConflict,
            winner: tie_layer.clone(),
            contending_mods: vec![tie_layer, base.layers["mod:alpha"].clone()],
            same_priority_contenders: vec![String::from("mod:tie"), String::from("mod:alpha")],
            shadowed_by_patch: false,
        })
        .build()
        .expect("build high risk target");

    let high_risk_patch = plan_mod_overlay_diff_delta("patch_same_prio", &base, &high_risk_target)
        .expect("plan high risk");
    let preflight_blocked = preflight_mod_overlay_diff_delta(&base, &high_risk_patch);
    assert_eq!(
        preflight_blocked.status,
        ModOverlayDiffPreflightStatus::Blocked
    );
    assert!(
        preflight_blocked
            .issues
            .iter()
            .any(|i| i.code == ModOverlayDiffIssueCode::HighRiskConflictViolation)
    );

    let mut live_hr = base.clone();
    let hr_err = apply_mod_overlay_diff_delta(&mut live_hr, &high_risk_patch)
        .expect_err("same priority tie must be blocked by default policy");
    assert!(matches!(
        hr_err,
        ModOverlayDiffDeltaPatchError::SafetyGateBlocked {
            code: ModOverlayDiffIssueCode::HighRiskConflictViolation,
            ..
        }
    ));
    assert_eq!(live_hr, base);

    let override_opts =
        ModOverlayDiffApplyOptions::with_approval("APPROVAL-CONFLICT-01", false, false, true);
    let preflight_override =
        preflight_mod_overlay_diff_delta_with_options(&base, &high_risk_patch, &override_opts);
    assert_eq!(
        preflight_override.status,
        ModOverlayDiffPreflightStatus::Ready
    );
    apply_mod_overlay_diff_delta_with_options(&mut live_hr, &high_risk_patch, &override_opts)
        .expect("approved high-risk conflict override should succeed");
    assert_eq!(live_hr, high_risk_target);
}

#[test]
fn detects_tampering_baseline_drift_revision_conflict_and_concurrent_patch_conflicts() {
    let base = build_base_snapshot();
    let patch_layer = make_layer(
        "patch:balance",
        MountLayerTier::Patch(1),
        MOUNT_PRIORITY_PATCH + 1,
    );

    let target_a = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_layer(patch_layer.clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(base.assets["textures/hero.png"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("config/balance.ron"),
            winner: patch_layer.clone(),
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"balance-a"),
            winning_byte_len: 9,
        })
        .build()
        .expect("build target a");

    let target_b = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_layer(patch_layer.clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(base.assets["textures/hero.png"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("config/balance.ron"),
            winner: patch_layer,
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"balance-b"),
            winning_byte_len: 9,
        })
        .build()
        .expect("build target b");

    let target_c = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(base.assets["textures/hero.png"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("audio/ui.ogg"),
            winner: base.layers["mod:alpha"].clone(),
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"ui-ogg"),
            winning_byte_len: 6,
        })
        .build()
        .expect("build target c");

    let patch_a = plan_mod_overlay_diff_delta("patch_a", &base, &target_a).expect("plan a");
    let patch_b = plan_mod_overlay_diff_delta("patch_b", &base, &target_b).expect("plan b");
    let patch_c = plan_mod_overlay_diff_delta("patch_c", &base, &target_c).expect("plan c");

    let clean_report =
        detect_mod_overlay_diff_patch_conflicts(&patch_a, &patch_c).expect("disjoint check");
    assert!(!clean_report.has_conflicts);
    assert!(clean_report.conflicts.is_empty());

    let conflict_report =
        detect_mod_overlay_diff_patch_conflicts(&patch_a, &patch_b).expect("conflict check");
    assert!(conflict_report.has_conflicts);
    assert!(conflict_report.conflicts.iter().any(|c| {
        c.kind == ModOverlayDiffConflictKind::AssetOwnershipConflict
            && c.subject == "config/balance.ron"
    }));

    let mut tampered_payload_digest = patch_a.clone();
    tampered_payload_digest.payload_digest_blake3[0] ^= 0xff;
    let mut live = base.clone();
    assert!(matches!(
        apply_mod_overlay_diff_delta(&mut live, &tampered_payload_digest),
        Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
            kind: "delta_payload",
            ..
        })
    ));
    assert_eq!(live, base);

    let mut tampered_patch_digest = patch_a.clone();
    tampered_patch_digest.patch_digest_blake3[31] ^= 0x01;
    assert!(matches!(
        apply_mod_overlay_diff_delta(&mut live, &tampered_patch_digest),
        Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
            kind: "delta_patch",
            ..
        })
    ));
    assert_eq!(live, base);

    let drifted_base = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(1)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .build()
        .expect("build drifted base");
    let mut drifted_live = drifted_base.clone();
    assert!(matches!(
        apply_mod_overlay_diff_delta(&mut drifted_live, &patch_a),
        Err(ModOverlayDiffDeltaPatchError::BaselineDrift { .. })
    ));
    assert_eq!(drifted_live, drifted_base);

    let mut rev_mismatch = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(9)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(base.assets["textures/hero.png"].clone())
        .build()
        .expect("build rev 9");
    let rev_before = rev_mismatch.clone();
    assert!(matches!(
        apply_mod_overlay_diff_delta(&mut rev_mismatch, &patch_a),
        Err(ModOverlayDiffDeltaPatchError::RevisionConflict { .. })
    ));
    assert_eq!(rev_mismatch, rev_before);

    let err_converted: AssetError = ModOverlayDiffDeltaPatchError::PayloadTooLarge {
        bytes: 100,
        limit: 50,
    }
    .into();
    assert!(matches!(err_converted, AssetError::Deserialize { .. }));
}

#[test]
fn canonical_ron_and_strict_json_roundtrip_and_buffer_reuse_for_patch_and_rollback() {
    let base = build_base_snapshot();
    let target = ModOverlayDiffSnapshotBuilder::new("ws_overlay_main")
        .with_revision(2)
        .protect_path_prefix("core/")
        .lock_mount_id("base")
        .insert_layer(base.layers["base"].clone())
        .insert_layer(base.layers["mod:alpha"].clone())
        .insert_asset(base.assets["core/boot.ron"].clone())
        .insert_asset(base.assets["textures/hero.png"].clone())
        .insert_asset(AssetOverlayOwnership {
            path: String::from("textures/icon.png"),
            winner: base.layers["mod:alpha"].clone(),
            shadowed: Vec::new(),
            kind: AssetShadowKind::Uncontested,
            winning_content_blake3: hex_blake3(b"icon-v2"),
            winning_byte_len: 7,
        })
        .build()
        .expect("build target");

    let (patch, rollback) =
        plan_mod_overlay_diff_delta_with_rollback("patch_codec", &base, &target).expect("plan");

    let mut ron_buf = String::from("stale");
    patch
        .to_ron_canonical_into(&mut ron_buf)
        .expect("patch ron");
    assert!(!ron_buf.contains("\r\n"));
    assert!(ron_buf.ends_with('\n'));
    assert_eq!(
        ModOverlayDiffDeltaPatch::from_ron_str(&ron_buf).expect("decode patch ron"),
        patch
    );

    let mut json_buf = String::from("stale");
    patch
        .to_json_canonical_into(&mut json_buf)
        .expect("patch json");
    assert!(!json_buf.contains("\r\n"));
    assert!(json_buf.ends_with('\n'));
    assert_eq!(
        ModOverlayDiffDeltaPatch::from_json_str(&json_buf).expect("decode patch json"),
        patch
    );

    let rb_ron = rollback.to_ron_canonical().expect("rb ron");
    assert_eq!(
        ModOverlayDiffRollbackPlan::from_ron_str(&rb_ron).expect("decode rb ron"),
        rollback
    );

    let mut rb_json = String::from("stale");
    rollback
        .to_json_canonical_into(&mut rb_json)
        .expect("rb json");
    assert_eq!(
        ModOverlayDiffRollbackPlan::from_json_str(&rb_json).expect("decode rb json"),
        rollback
    );

    let bad_float = json_buf.replacen("\"base_revision\":1", "\"base_revision\":1.0", 1);
    assert!(matches!(
        ModOverlayDiffDeltaPatch::from_json_str(&bad_float),
        Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
    ));

    let bad_unknown = json_buf.replacen(
        "\"patch_id\":\"patch_codec\"",
        "\"patch_id\":\"patch_codec\",\"extra_key\":true",
        1,
    );
    assert!(matches!(
        ModOverlayDiffDeltaPatch::from_json_str(&bad_unknown),
        Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
    ));

    let bad_dup = json_buf.replacen(
        "\"base_revision\":1",
        "\"base_revision\":1,\"base_revision\":1",
        1,
    );
    assert!(matches!(
        ModOverlayDiffDeltaPatch::from_json_str(&bad_dup),
        Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
    ));

    let preflight_json = preflight_mod_overlay_diff_delta(&base, &patch)
        .to_json_canonical()
        .expect("preflight json");
    assert!(preflight_json.contains("\"status\":\"ready\""));
    let diag_json = diagnose_mod_overlay_diff_delta(&base, &patch)
        .to_json_canonical()
        .expect("diag json");
    assert!(diag_json.contains("\"applicable\":true"));
    let verify_json = verify_mod_overlay_diff_delta(&base, &patch)
        .expect("verify")
        .to_json_canonical()
        .expect("verify json");
    assert!(verify_json.contains("\"verified\":true"));
    let conflict_json = detect_mod_overlay_diff_patch_conflicts(&patch, &patch)
        .expect("conflict")
        .to_json_canonical()
        .expect("conflict json");
    assert!(conflict_json.contains("\"has_conflicts\":false"));
}

use std::collections::BTreeSet;

use unbound_engine_assets::{
    BaseI18nCatalog, I18nLayerOrigin, I18nMergeOptions, MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
    ModI18nEntryDelta, ModI18nLayerDelta, ModI18nOverlay, ModI18nOverlayDeltaDiagnosticCode,
    ModI18nOverlayDeltaError, ModI18nOverlayDeltaOpKind, ModI18nOverlayDeltaPatch,
    ModI18nOverlayDeltaPreflightOptions, ModI18nOverlayDeltaRollbackPlan, ModI18nOverlayLayer,
    ModI18nOverlayManifest, ModId, apply_mod_i18n_overlay_delta,
    apply_mod_i18n_overlay_delta_cloned_with_options, apply_mod_i18n_overlay_delta_rollback,
    apply_mod_i18n_overlay_delta_with_options, diagnose_mod_i18n_overlay_delta,
    diagnose_mod_i18n_overlay_delta_with_options, merge_mod_i18n_overlays,
    plan_mod_i18n_overlay_delta, verify_mod_i18n_overlay_delta,
    verify_mod_i18n_overlay_delta_with_options,
};

fn build_layer(
    mod_name: &str,
    priority: i32,
    entries: &[(&str, &str, &str)],
) -> ModI18nOverlayLayer {
    let mut raw = ModI18nOverlay::new(ModId::parse(mod_name).expect("mod_id"), priority);
    for &(locale, key, val) in entries {
        raw.insert_entry(locale, key, val);
    }
    ModI18nOverlayLayer::from_overlay(&raw).expect("canonical layer")
}

fn build_base_manifest() -> ModI18nOverlayManifest {
    ModI18nOverlayManifest::builder()
        .with_manifest_id("survivor-i18n-v1")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_alpha",
            10,
            &[
                ("zh_cn", "hud.hp", "生命值：{current}/{max}"),
                ("en-us", "menu.play", "Play Alpha"),
                ("en-us", "menu.legacy", "Old Button"),
            ],
        ))
        .add_layer(build_layer("mod_old", 5, &[("ja_jp", "menu.quit", "終了")]))
        .add_locked_namespace("system.")
        .add_locked_key("legal.eula")
        .add_protected_base_key("hud.hp", ["current", "max"])
        .build()
        .expect("base manifest")
}

fn build_target_manifest() -> ModI18nOverlayManifest {
    ModI18nOverlayManifest::builder()
        .with_manifest_id("survivor-i18n-v2")
        .with_default_locale("en-US")
        .add_layer(build_layer(
            "mod_alpha",
            25,
            &[
                ("zh-CN", "hud.hp", "血量：{current}/{max}"),
                ("en-US", "menu.play", "Play Alpha v2"),
                ("zh-Hans-CN", "menu.options", "选项设置"),
            ],
        ))
        .add_layer(build_layer(
            "mod_gamma",
            40,
            &[("en-US", "menu.play", "Play Gamma Priority")],
        ))
        .add_locked_namespace("system.")
        .add_locked_namespace("engine.")
        .add_locked_key("legal.eula")
        .add_protected_base_key("hud.hp", ["current", "max"])
        .add_protected_base_key("hud.score", ["score"])
        .build()
        .expect("target manifest")
}

#[test]
fn e5_end_to_end_plan_preflight_apply_rollback_and_overlay_merge_bridge() {
    let base = build_base_manifest();
    let target = build_target_manifest();

    // 1. 无变更空补丁
    let noop = plan_mod_i18n_overlay_delta(&base, &base, 1).expect("noop");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_mod_i18n_overlay_delta(&base, &noop).expect("verify noop");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.layer_ops_verified, 0);
    assert_eq!(noop_ver.entry_ops_verified, 0);
    assert_eq!(noop_ver.protection_ops_verified, 0);

    // 2. 完整增量补丁规划（仅新增保护策略，不放宽已有保护策略，默认严格门禁应放行）
    let patch = plan_mod_i18n_overlay_delta(&base, &target, 2).expect("plan");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.stats.layers_added, 1);
    assert_eq!(patch.stats.layers_modified, 1);
    assert_eq!(patch.stats.layers_removed, 1);
    assert_eq!(patch.stats.entries_added, 2);
    assert_eq!(patch.stats.entries_modified, 2);
    assert_eq!(patch.stats.entries_removed, 2);
    assert_eq!(patch.stats.protections_added, 2);
    assert_eq!(patch.stats.protections_modified, 0);
    assert_eq!(patch.stats.protections_removed, 0);
    assert!(patch.stats.manifest_id_changed);
    assert!(patch.stats.default_locale_changed);

    // 3. 离线诊断零错误、离线预检通过
    let diag = diagnose_mod_i18n_overlay_delta(&base, &patch);
    assert!(!diag.has_errors());
    assert!(diag.diagnostics.is_empty());
    assert!(diag.verify_self_digest());

    let ver = verify_mod_i18n_overlay_delta(&base, &patch).expect("verify");
    assert!(ver.verify_self_digest());
    assert_eq!(
        ver.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    // 4. 原地原子应用并桥接至 mod_i18n_overlay 运行时合并
    let mut working = base.clone();
    let outcome = apply_mod_i18n_overlay_delta(&mut working, &patch).expect("apply");
    assert_eq!(working, target);
    assert_eq!(outcome.verification, ver);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    let mut base_catalog = BaseI18nCatalog::new("en-US");
    base_catalog.insert_entry("en-US", "hud.hp", "HP: {current}/{max}");
    base_catalog.insert_entry("en-US", "menu.play", "Play");
    let merged = merge_mod_i18n_overlays(
        &base_catalog,
        &working.to_mod_i18n_overlays(),
        &I18nMergeOptions::default(),
    )
    .expect("merge overlays");
    assert!(!merged.has_errors());
    let resolved_play = merged
        .resolve("en-US", "menu.play")
        .expect("resolve")
        .expect("found");
    assert_eq!(resolved_play.value, "Play Gamma Priority");
    assert_eq!(
        resolved_play.owner,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("mod_gamma").expect("id"),
            priority: 40,
        }
    );

    // 5. 单步逆向回滚精确还原至基线与一致摘要
    let rb_ver =
        apply_mod_i18n_overlay_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
    assert_eq!(working, base);
    assert_eq!(working.manifest_digest_blake3, base.manifest_digest_blake3);
    assert!(rb_ver.verify_self_digest());
    assert_eq!(
        rb_ver.simulated_target_digest_blake3,
        base.manifest_digest_blake3
    );
}

#[test]
fn e5_plan_determinism_across_reordered_inputs() {
    let base_a = ModI18nOverlayManifest::builder()
        .with_manifest_id("det-base")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_a",
            10,
            &[("en", "k1", "v1"), ("zh-CN", "k2", "v2")],
        ))
        .add_layer(build_layer("mod_b", 20, &[("ja-JP", "k3", "v3")]))
        .add_locked_namespace("system.")
        .add_locked_namespace("legal.")
        .add_locked_key("core.version")
        .add_protected_base_key("hud.hp", ["current", "max"])
        .build()
        .expect("base_a");

    let base_b = ModI18nOverlayManifest::builder()
        .with_manifest_id("det-base")
        .with_default_locale("en")
        .add_layer(build_layer("mod_b", 20, &[("ja_jp", "k3", "v3")]))
        .add_layer(build_layer(
            "mod_a",
            10,
            &[("zh_cn", "k2", "v2"), ("EN", "k1", "v1")],
        ))
        .add_locked_key("core.version")
        .add_locked_namespace("legal.")
        .add_locked_namespace("system.")
        .add_protected_base_key("hud.hp", ["max", "current"])
        .build()
        .expect("base_b");

    let target_a = ModI18nOverlayManifest::builder()
        .with_manifest_id("det-target")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_a",
            15,
            &[("en", "k1", "v1_next"), ("zh-CN", "k4", "v4")],
        ))
        .add_layer(build_layer("mod_c", 30, &[("fr-FR", "k5", "v5")]))
        .add_locked_namespace("system.")
        .add_locked_namespace("legal.")
        .add_locked_key("core.version")
        .add_protected_base_key("hud.hp", ["current", "max"])
        .build()
        .expect("target_a");

    let target_b = ModI18nOverlayManifest::builder()
        .with_manifest_id("det-target")
        .with_default_locale("en")
        .add_layer(build_layer("mod_c", 30, &[("fr_fr", "k5", "v5")]))
        .add_layer(build_layer(
            "mod_a",
            15,
            &[("zh_cn", "k4", "v4"), ("en", "k1", "v1_next")],
        ))
        .add_protected_base_key("hud.hp", ["max", "current"])
        .add_locked_key("core.version")
        .add_locked_namespace("legal.")
        .add_locked_namespace("system.")
        .build()
        .expect("target_b");

    let patch_a = plan_mod_i18n_overlay_delta(&base_a, &target_a, 7).expect("patch_a");
    let patch_b = plan_mod_i18n_overlay_delta(&base_b, &target_b, 7).expect("patch_b");

    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.payload_digest_blake3, patch_b.payload_digest_blake3);
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("ron_a"),
        patch_b.to_canonical_ron().expect("ron_b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(true),
        patch_b.to_deterministic_json(true)
    );
}

#[test]
fn e5_locked_namespace_locked_key_and_placeholder_contract_guards() {
    let base = build_base_manifest();

    // 1. 尝试放宽保护策略（移除 locked_namespace / locked_key / protected_base_key）+ 覆写锁定命名空间与键
    let target_relaxed = ModI18nOverlayManifest::builder()
        .with_manifest_id("survivor-i18n-v1")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_alpha",
            10,
            &[
                ("zh-CN", "hud.hp", "生命值：{current}/{max}"),
                ("en-US", "menu.play", "Play Alpha"),
                ("en-US", "menu.legacy", "Old Button"),
                ("en-US", "system.banner", "Override System"),
                ("en-US", "legal.eula", "Override EULA"),
            ],
        ))
        .add_layer(build_layer("mod_old", 5, &[("ja-JP", "menu.quit", "終了")]))
        .build()
        .expect("target relaxed");

    let relax_patch = plan_mod_i18n_overlay_delta(&base, &target_relaxed, 3).expect("plan relax");
    assert_eq!(relax_patch.stats.protections_removed, 3);

    let diag_blocked = diagnose_mod_i18n_overlay_delta(&base, &relax_patch);
    assert!(diag_blocked.has_errors());
    assert!(diag_blocked.diagnostics.iter().any(|d| {
        d.code == ModI18nOverlayDeltaDiagnosticCode::ProtectedPolicyRelaxationUnapproved
    }));
    assert!(
        diag_blocked
            .diagnostics
            .iter()
            .any(|d| d.code == ModI18nOverlayDeltaDiagnosticCode::LockedOverrideUnapproved)
    );

    let mut working = base.clone();
    assert!(matches!(
        apply_mod_i18n_overlay_delta(&mut working, &relax_patch),
        Err(ModI18nOverlayDeltaError::ProtectedPolicyRelaxationUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 仅批准策略放宽但额外运行时锁定 `system.` 命名空间 -> 仍拦截
    let mut extra_locked_opts = ModI18nOverlayDeltaPreflightOptions {
        allow_protected_policy_relaxation: true,
        extra_locked_namespaces: [String::from("system.")].into_iter().collect(),
        ..ModI18nOverlayDeltaPreflightOptions::default()
    };
    assert!(matches!(
        apply_mod_i18n_overlay_delta_with_options(&mut working, &relax_patch, &extra_locked_opts),
        Err(ModI18nOverlayDeltaError::LockedOverrideUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 精准审批 `system.` 命名空间后通过并可完整回滚
    extra_locked_opts
        .approved_locked_namespaces
        .insert(String::from("system."));
    let outcome =
        apply_mod_i18n_overlay_delta_with_options(&mut working, &relax_patch, &extra_locked_opts)
            .expect("apply approved");
    assert_eq!(working, target_relaxed);
    assert_eq!(outcome.verification.approved_policy_relaxations, 3);
    assert_eq!(outcome.verification.approved_locked_overrides, 1);

    apply_mod_i18n_overlay_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
    assert_eq!(working, base);

    // 2. 破坏受保护基线键占位符契约（缺少 {max}，引入多余 {hp}）
    let target_broken_ph = ModI18nOverlayManifest::builder()
        .with_manifest_id("survivor-i18n-v1")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_alpha",
            10,
            &[
                ("zh-CN", "hud.hp", "血量：{current}/{hp}"),
                ("en-US", "menu.play", "Play Alpha"),
                ("en-US", "menu.legacy", "Old Button"),
            ],
        ))
        .add_layer(build_layer("mod_old", 5, &[("ja-JP", "menu.quit", "終了")]))
        .add_locked_namespace("system.")
        .add_locked_key("legal.eula")
        .add_protected_base_key("hud.hp", ["current", "max"])
        .build()
        .expect("broken ph target");

    let broken_ph_patch =
        plan_mod_i18n_overlay_delta(&base, &target_broken_ph, 4).expect("plan broken ph");
    let diag_ph = diagnose_mod_i18n_overlay_delta(&base, &broken_ph_patch);
    assert!(diag_ph.has_errors());
    assert!(
        diag_ph
            .diagnostics
            .iter()
            .any(|d| { d.code == ModI18nOverlayDeltaDiagnosticCode::PlaceholderContractViolation })
    );
    assert!(matches!(
        apply_mod_i18n_overlay_delta(&mut working, &broken_ph_patch),
        Err(ModI18nOverlayDeltaError::PlaceholderContractViolation { .. })
    ));
    assert_eq!(working, base);
}

#[test]
fn e5_fault_injection_tamper_drift_duplicates_unknown_targets_zero_side_effects() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_mod_i18n_overlay_delta(&base, &target, 5).expect("patch");

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_mod_i18n_overlay_delta(&base, &target, 0),
        Err(ModI18nOverlayDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 载荷摘要位级篡改被拒绝且零副作用
    let mut bad_payload = patch.clone();
    bad_payload.payload_digest_blake3[0] ^= 0x80;
    let mut working = base.clone();
    assert!(matches!(
        apply_mod_i18n_overlay_delta(&mut working, &bad_payload),
        Err(ModI18nOverlayDeltaError::PayloadDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let diag_payload = diagnose_mod_i18n_overlay_delta(&base, &bad_payload);
    assert!(
        diag_payload
            .diagnostics
            .iter()
            .any(|d| { d.code == ModI18nOverlayDeltaDiagnosticCode::PayloadDigestMismatch })
    );

    // 3. 信封自摘要位级篡改被拒绝且零副作用
    let mut bad_envelope = patch.clone();
    bad_envelope.patch_digest_blake3[15] ^= 0x0f;
    assert!(matches!(
        apply_mod_i18n_overlay_delta(&mut working, &bad_envelope),
        Err(ModI18nOverlayDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let diag_env = diagnose_mod_i18n_overlay_delta(&base, &bad_envelope);
    assert!(
        diag_env
            .diagnostics
            .iter()
            .any(|d| d.code == ModI18nOverlayDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 4. 基线摘要失配被拒绝且零副作用
    let drifted = ModI18nOverlayManifest::builder()
        .with_manifest_id("survivor-i18n-v1")
        .with_default_locale("en")
        .add_layer(build_layer(
            "mod_alpha",
            99,
            &[("en-US", "menu.play", "Drifted")],
        ))
        .build()
        .expect("drifted");
    let mut working_drifted = drifted.clone();
    assert!(matches!(
        apply_mod_i18n_overlay_delta(&mut working_drifted, &patch),
        Err(ModI18nOverlayDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted);

    // 5. 非法 BCP-47 语言标签、空键名、重复操作、非规范排序与未知删除目标
    let mut bad_locale = patch.clone();
    bad_locale.entry_deltas[0].locale = String::from("zh--BAD!!");
    assert!(matches!(
        bad_locale.validate_integrity(),
        Err(ModI18nOverlayDeltaError::InvalidLocale { .. })
    ));

    let mut empty_key = patch.clone();
    empty_key.entry_deltas[0].key = String::new();
    assert!(matches!(
        empty_key.validate_integrity(),
        Err(ModI18nOverlayDeltaError::InvalidKey { .. })
    ));

    let mut dup_layer = patch.clone();
    dup_layer.layer_deltas = vec![
        ModI18nLayerDelta {
            mod_id: ModId::parse("mod_alpha").expect("id"),
            op: ModI18nOverlayDeltaOpKind::Modify,
            base_priority: Some(10),
            target_priority: Some(20),
        },
        ModI18nLayerDelta {
            mod_id: ModId::parse("mod_alpha").expect("id"),
            op: ModI18nOverlayDeltaOpKind::Modify,
            base_priority: Some(10),
            target_priority: Some(20),
        },
    ];
    assert!(matches!(
        dup_layer.validate_integrity(),
        Err(ModI18nOverlayDeltaError::DuplicateOperation { .. })
    ));

    let mut bad_order = patch.clone();
    bad_order.entry_deltas.reverse();
    assert!(matches!(
        bad_order.validate_integrity(),
        Err(ModI18nOverlayDeltaError::NonCanonicalOrder { .. })
    ));

    let mut unknown_remove = patch.clone();
    unknown_remove.entry_deltas = vec![ModI18nEntryDelta {
        mod_id: ModId::parse("mod_alpha").expect("id"),
        locale: String::from("en-US"),
        key: String::from("menu.nonexistent"),
        op: ModI18nOverlayDeltaOpKind::Remove,
        base_value: Some(String::from("Ghost")),
        target_value: None,
    }];
    let diag_unknown = diagnose_mod_i18n_overlay_delta(&base, &unknown_remove);
    assert!(
        diag_unknown
            .diagnostics
            .iter()
            .any(|d| d.code == ModI18nOverlayDeltaDiagnosticCode::UnknownTarget)
    );

    // 6. 回滚计划篡改与回滚基线失配零副作用拒绝
    let mut applied = base.clone();
    let outcome = apply_mod_i18n_overlay_delta(&mut applied, &patch).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0x5a;
    assert!(matches!(
        apply_mod_i18n_overlay_delta_rollback(&mut applied, &tampered_rb),
        Err(ModI18nOverlayDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_base = base.clone();
    assert!(matches!(
        apply_mod_i18n_overlay_delta_rollback(&mut wrong_base, &outcome.rollback),
        Err(ModI18nOverlayDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_base, base);

    // 7. 不支持的 schema 版本被拒绝
    let mut bad_schema = patch;
    bad_schema.schema_version = MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION + 9;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(ModI18nOverlayDeltaError::UnsupportedSchemaVersion { .. })
    ));
}

#[test]
fn e5_canonical_ron_json_roundtrip_crlf_strict_reject_and_buffer_reuse() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_mod_i18n_overlay_delta(&base, &target, 6).expect("patch");
    let opts = ModI18nOverlayDeltaPreflightOptions::default();
    let (_, outcome) =
        apply_mod_i18n_overlay_delta_cloned_with_options(&base, &patch, &opts).expect("apply");
    let diag = diagnose_mod_i18n_overlay_delta_with_options(&base, &patch, &opts);
    let _ver_check =
        verify_mod_i18n_overlay_delta_with_options(&base, &patch, &opts).expect("verify with opts");

    // 1. Manifest RON & JSON LF 规范与 CRLF 兼容往返
    let manifest_ron = base.to_canonical_ron().expect("manifest ron");
    assert!(manifest_ron.ends_with('\n') && !manifest_ron.contains('\r'));
    assert_eq!(
        ModI18nOverlayManifest::from_ron_str(&manifest_ron.replace('\n', "\r\n"))
            .expect("manifest ron crlf"),
        base
    );
    let manifest_json = base.to_deterministic_json(true);
    assert!(manifest_json.ends_with('\n') && !manifest_json.contains('\r'));
    assert_eq!(
        ModI18nOverlayManifest::from_json_str(&manifest_json.replace('\n', "\r\n"))
            .expect("manifest json crlf"),
        base
    );

    // 2. Patch RON & JSON 往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron = ModI18nOverlayDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n"))
        .expect("patch ron crlf");
    assert_eq!(parsed_patch_ron, patch);
    assert_eq!(
        parsed_patch_ron.to_canonical_ron().expect("re-ron"),
        patch_ron
    );

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        ModI18nOverlayDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("patch json crlf");
    assert_eq!(parsed_patch_json, patch);
    assert_eq!(parsed_patch_json.to_deterministic_json(true), patch_json);

    // 3. RollbackPlan RON & JSON 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    assert_eq!(
        ModI18nOverlayDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n"))
            .expect("rb ron crlf"),
        outcome.rollback
    );
    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    assert_eq!(
        ModI18nOverlayDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json crlf"),
        outcome.rollback
    );

    // 4. *_into(&mut String) 脏缓冲复用逐字节一致
    let mut reuse_buf = String::from("DIRTY_STALE_PREFIX");
    base.to_canonical_ron_into(&mut reuse_buf)
        .expect("manifest ron into");
    assert_eq!(reuse_buf, manifest_ron);
    base.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, manifest_json);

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
        ModI18nOverlayDeltaPatch::from_ron_str(&ron_unknown),
        Err(ModI18nOverlayDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        ModI18nOverlayDeltaPatch::from_json_str(&json_unknown),
        Err(ModI18nOverlayDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        ModI18nOverlayDeltaPatch::from_json_str(&json_dup_key),
        Err(ModI18nOverlayDeltaError::Deserialize { format: "JSON", .. })
    ));

    // 确认 BTreeSet 辅助断言
    let expected_ns: BTreeSet<String> = [String::from("engine."), String::from("system.")]
        .into_iter()
        .collect();
    assert_eq!(target.locked_namespaces, expected_ns);
}

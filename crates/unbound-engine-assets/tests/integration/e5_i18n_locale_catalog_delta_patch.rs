use std::collections::BTreeMap;

use unbound_engine_assets::{
    I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION, LocaleCatalogDeltaDiagnosticCode,
    LocaleCatalogDeltaError, LocaleCatalogDeltaOpKind, LocaleCatalogDeltaPatch,
    LocaleCatalogDeltaPreflightOptions, LocaleCatalogDeltaRollbackPlan, LocaleCatalogManifest,
    LocaleMessageEntry, LocaleMessageProtectionPolicy, LocaleMessageStatus, LocalePlaceholderType,
    LocalePluralCategory, apply_i18n_locale_catalog_delta,
    apply_i18n_locale_catalog_delta_cloned_with_options, apply_i18n_locale_catalog_delta_rollback,
    apply_i18n_locale_catalog_delta_with_options, diagnose_i18n_locale_catalog_delta,
    diagnose_i18n_locale_catalog_delta_with_options, plan_i18n_locale_catalog_delta,
    verify_i18n_locale_catalog_delta, verify_i18n_locale_catalog_delta_with_options,
};

#[allow(clippy::too_many_arguments)]
fn make_entry(
    message_key: &str,
    default_text: &str,
    plurals: &[(LocalePluralCategory, &str)],
    placeholders: &[(&str, LocalePlaceholderType)],
    max_char_width: Option<u32>,
    status: LocaleMessageStatus,
    protection_policy: LocaleMessageProtectionPolicy,
    notes: &str,
) -> LocaleMessageEntry {
    LocaleMessageEntry::new(
        message_key,
        default_text,
        plurals
            .iter()
            .map(|&(cat, text)| (cat, text.to_owned()))
            .collect(),
        placeholders
            .iter()
            .map(|&(name, ty)| (name.to_owned(), ty))
            .collect(),
        max_char_width,
        status,
        protection_policy,
        notes,
    )
    .expect("valid locale message entry")
}

fn build_base_manifest() -> LocaleCatalogManifest {
    LocaleCatalogManifest::builder()
        .with_catalog_id("survivor-ui-v1")
        .with_locale("en-US")
        .with_fallback_locale("en")
        .add_entry(make_entry(
            "combat.kill_counter",
            "{count} enemies defeated",
            &[
                (LocalePluralCategory::Zero, "{count} enemies defeated"),
                (LocalePluralCategory::One, "{count} enemy defeated"),
                (LocalePluralCategory::Other, "{count} enemies defeated"),
            ],
            &[("count", LocalePlaceholderType::Integer)],
            Some(40),
            LocaleMessageStatus::Locked,
            LocaleMessageProtectionPolicy::LockContent,
            "HUD kill counter locked after LQA",
        ))
        .add_entry(make_entry(
            "combat.crit_rate",
            "Crit Rate: {rate}%",
            &[],
            &[("rate", LocalePlaceholderType::FixedDecimal)],
            Some(32),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "Character stats panel",
        ))
        .add_entry(make_entry(
            "ui.keybind_prompt",
            "Press {key_id} to interact with {target}",
            &[],
            &[
                ("key_id", LocalePlaceholderType::Identifier),
                ("target", LocalePlaceholderType::String),
            ],
            Some(64),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "World interaction prompt",
        ))
        .add_entry(make_entry(
            "ui.legacy_banner",
            "Beta Build Notice",
            &[],
            &[],
            Some(32),
            LocaleMessageStatus::Deprecated,
            LocaleMessageProtectionPolicy::Standard,
            "Deprecated banner pending cleanup",
        ))
        .build()
        .expect("build base manifest")
}

fn build_target_manifest() -> LocaleCatalogManifest {
    LocaleCatalogManifest::builder()
        .with_catalog_id("survivor-ui-v2")
        .with_locale("en-US")
        .with_fallback_locale("en")
        .add_entry(make_entry(
            "combat.kill_counter",
            "{count} foes vanquished",
            &[
                (LocalePluralCategory::Zero, "{count} foes vanquished"),
                (LocalePluralCategory::One, "{count} foe vanquished"),
                (LocalePluralCategory::Other, "{count} foes vanquished"),
            ],
            &[("count", LocalePlaceholderType::Integer)],
            Some(40),
            LocaleMessageStatus::Locked,
            LocaleMessageProtectionPolicy::LockContent,
            "Updated HUD kill counter after LQA v2",
        ))
        .add_entry(make_entry(
            "combat.crit_rate",
            "Crit Chance: {rate}%",
            &[],
            &[("rate", LocalePlaceholderType::String)],
            Some(32),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "Formatted pre-rendered percent string",
        ))
        .add_entry(make_entry(
            "ui.keybind_prompt",
            "Press {key_id} to interact with {target}",
            &[],
            &[
                ("key_id", LocalePlaceholderType::Identifier),
                ("target", LocalePlaceholderType::String),
            ],
            Some(64),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "World interaction prompt",
        ))
        .add_entry(make_entry(
            "inventory.gem_count",
            "{count} gems",
            &[
                (LocalePluralCategory::One, "{count} gem"),
                (LocalePluralCategory::Few, "{count} gems"),
                (LocalePluralCategory::Many, "{count} gems"),
                (LocalePluralCategory::Other, "{count} gems"),
            ],
            &[("count", LocalePlaceholderType::Integer)],
            Some(24),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "Added gem counter with CLDR plural branches",
        ))
        .build()
        .expect("build target manifest")
}

#[test]
fn e5_end_to_end_plan_preflight_apply_and_rollback_lifecycle() {
    let base = build_base_manifest();
    let target = build_target_manifest();

    // 1. 规划无变更空补丁
    let noop = plan_i18n_locale_catalog_delta(&base, &base, 1).expect("noop plan");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_i18n_locale_catalog_delta(&base, &noop).expect("noop verify");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.message_ops_verified, 0);

    // 2. 规划完整增量补丁
    let patch = plan_i18n_locale_catalog_delta(&base, &target, 2).expect("plan patch");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.stats.messages_added, 1);
    assert_eq!(patch.stats.messages_modified, 2);
    assert_eq!(patch.stats.messages_removed, 1);
    assert_eq!(patch.stats.messages_unchanged, 1);
    assert_eq!(patch.stats.locked_messages_modified, 1);
    assert_eq!(patch.stats.locked_messages_removed, 0);
    assert_eq!(patch.stats.placeholder_type_drifts, 1);
    assert!(patch.stats.catalog_id_changed);
    assert!(!patch.stats.locale_changed);
    assert!(!patch.stats.fallback_locale_changed);
    assert_eq!(patch.stats.base_total_plural_forms, 3);
    assert_eq!(patch.stats.target_total_plural_forms, 7);
    assert_eq!(patch.stats.net_plural_forms_delta, 4);

    // 3. 默认严格门禁同时诊断出锁定文案未审批与占位符类型漂移，应用零副作用拒绝
    let diag_unapproved = diagnose_i18n_locale_catalog_delta(&base, &patch);
    assert!(diag_unapproved.has_errors());
    assert!(diag_unapproved.verify_self_digest());
    assert!(diag_unapproved.diagnostics.iter().any(|d| {
        d.code == LocaleCatalogDeltaDiagnosticCode::LockedMessageMutationUnapproved
            && d.subject == "combat.kill_counter"
    }));
    assert!(diag_unapproved.diagnostics.iter().any(|d| {
        d.code == LocaleCatalogDeltaDiagnosticCode::PlaceholderTypeDrift
            && d.subject == "combat.crit_rate"
    }));

    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_locale_catalog_delta(&mut working, &patch),
        Err(LocaleCatalogDeltaError::PlaceholderTypeDrift { .. })
            | Err(LocaleCatalogDeltaError::LockedMessageMutationUnapproved { .. })
    ));
    assert_eq!(working, base);

    // 4. 仅审批锁定文案，仍拦截占位符类型漂移
    let lock_only =
        LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages(["combat.kill_counter"]);
    assert!(matches!(
        apply_i18n_locale_catalog_delta_with_options(&mut working, &patch, &lock_only),
        Err(LocaleCatalogDeltaError::PlaceholderTypeDrift {
            message_key,
            placeholder,
            base_type: LocalePlaceholderType::FixedDecimal,
            target_type: LocalePlaceholderType::String,
        }) if message_key == "combat.crit_rate" && placeholder == "rate"
    ));
    assert_eq!(working, base);

    // 5. 同时传入锁定文案与占位符类型漂移审批白名单：诊断清零、预检通过、原子应用并生成可执行单步回滚计划
    let mut approved_opts =
        LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages(["combat.kill_counter"]);
    approved_opts
        .approved_placeholder_drift_keys
        .insert(String::from("combat.crit_rate"));

    let diag_ok = diagnose_i18n_locale_catalog_delta_with_options(&base, &patch, &approved_opts);
    assert!(!diag_ok.has_errors());
    assert!(diag_ok.diagnostics.is_empty());
    assert!(diag_ok.verify_self_digest());

    let preflight = verify_i18n_locale_catalog_delta_with_options(&base, &patch, &approved_opts)
        .expect("verify");
    assert!(preflight.verify_self_digest());
    assert_eq!(preflight.approved_locked_mutations, 1);
    assert_eq!(preflight.approved_placeholder_type_drifts, 1);
    assert_eq!(
        preflight.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_target, cloned_outcome) =
        apply_i18n_locale_catalog_delta_cloned_with_options(&base, &patch, &approved_opts)
            .expect("apply cloned");
    assert_eq!(cloned_target, target);
    assert_eq!(cloned_outcome.verification, preflight);

    let outcome =
        apply_i18n_locale_catalog_delta_with_options(&mut working, &patch, &approved_opts)
            .expect("apply in place");
    assert_eq!(working, target);
    assert_eq!(outcome, cloned_outcome);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    // 6. 执行单步逆向回滚：精确还原至应用前基线
    let rb_report = apply_i18n_locale_catalog_delta_rollback(&mut working, &outcome.rollback)
        .expect("rollback");
    assert_eq!(working, base);
    assert!(rb_report.verify_self_digest());
    assert_eq!(
        rb_report.simulated_target_digest_blake3,
        base.manifest_digest_blake3
    );
}

#[test]
fn e5_cross_input_order_determinism_is_byte_identical() {
    let base_a = build_base_manifest();
    let target_a = build_target_manifest();

    // 以完全乱序且非规范大小写/下划线语种标签、含 CRLF 文本重建等价基线清单
    let base_b = LocaleCatalogManifest::builder()
        .with_catalog_id("survivor-ui-v1")
        .with_locale("EN_us")
        .with_fallback_locale("EN")
        .add_entry(make_entry(
            "ui.legacy_banner",
            "  Beta Build Notice  ",
            &[],
            &[],
            Some(32),
            LocaleMessageStatus::Deprecated,
            LocaleMessageProtectionPolicy::Standard,
            "Deprecated banner pending cleanup\r\n",
        ))
        .add_entry(make_entry(
            "ui.keybind_prompt",
            "Press {key_id} to interact with {target}",
            &[],
            &[
                ("target", LocalePlaceholderType::String),
                ("key_id", LocalePlaceholderType::Identifier),
            ],
            Some(64),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "World interaction prompt",
        ))
        .add_entry(make_entry(
            "combat.crit_rate",
            "Crit Rate: {rate}%",
            &[],
            &[("rate", LocalePlaceholderType::FixedDecimal)],
            Some(32),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
            "Character stats panel",
        ))
        .add_entry(make_entry(
            "combat.kill_counter",
            "{count} enemies defeated",
            &[
                (LocalePluralCategory::Other, "{count} enemies defeated"),
                (LocalePluralCategory::One, "{count} enemy defeated"),
                (LocalePluralCategory::Zero, "{count} enemies defeated"),
            ],
            &[("count", LocalePlaceholderType::Integer)],
            Some(40),
            LocaleMessageStatus::Locked,
            LocaleMessageProtectionPolicy::LockContent,
            "HUD kill counter locked after LQA",
        ))
        .build()
        .expect("build base_b");

    assert_eq!(base_a, base_b);
    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let patch_a = plan_i18n_locale_catalog_delta(&base_a, &target_a, 9).expect("patch a");
    let patch_b = plan_i18n_locale_catalog_delta(&base_b, &target_a, 9).expect("patch b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(true),
        patch_b.to_deterministic_json(true)
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );
}

#[test]
fn e5_strict_lf_ron_json_roundtrip_crlf_and_buffer_reuse() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_i18n_locale_catalog_delta(&base, &target, 3).expect("patch");
    let mut opts =
        LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages(["combat.kill_counter"]);
    opts.approved_placeholder_drift_keys
        .insert(String::from("combat.crit_rate"));
    let (_, outcome) =
        apply_i18n_locale_catalog_delta_cloned_with_options(&base, &patch, &opts).expect("apply");
    let diag = diagnose_i18n_locale_catalog_delta(&base, &patch);

    // 规范 LF 检查 + CRLF 往返一致性：Manifest
    let manifest_ron = base.to_canonical_ron().expect("manifest ron");
    assert!(manifest_ron.ends_with('\n') && !manifest_ron.contains('\r'));
    let parsed_manifest_ron =
        LocaleCatalogManifest::from_ron_str(&manifest_ron.replace('\n', "\r\n"))
            .expect("parse manifest ron crlf");
    assert_eq!(parsed_manifest_ron, base);
    assert_eq!(
        parsed_manifest_ron.to_canonical_ron().expect("re-ron"),
        manifest_ron
    );

    let manifest_json = base.to_deterministic_json(true);
    assert!(manifest_json.ends_with('\n') && !manifest_json.contains('\r'));
    let parsed_manifest_json =
        LocaleCatalogManifest::from_json_str(&manifest_json.replace('\n', "\r\n"))
            .expect("parse manifest json crlf");
    assert_eq!(parsed_manifest_json, base);
    assert_eq!(
        parsed_manifest_json.to_deterministic_json(true),
        manifest_json
    );

    // Patch RON & JSON CRLF 往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron =
        LocaleCatalogDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n")).expect("patch ron");
    assert_eq!(parsed_patch_ron, patch);

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        LocaleCatalogDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("patch json");
    assert_eq!(parsed_patch_json, patch);

    // RollbackPlan RON & JSON CRLF 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    let parsed_rb_ron = LocaleCatalogDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n"))
        .expect("rb ron");
    assert_eq!(parsed_rb_ron, outcome.rollback);

    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    let parsed_rb_json =
        LocaleCatalogDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json");
    assert_eq!(parsed_rb_json, outcome.rollback);

    // *_into(&mut String) 脏缓冲复用逐字节一致
    let mut reuse_buf = String::from("DIRTY_PREFIX_SHOULD_BE_CLEARED");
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

    // 严格拒绝未知字段（RON 与 JSON）与 JSON 重复键
    let ron_unknown = patch_ron.replacen("schema_version:", "rogue_field: 1, schema_version:", 1);
    assert!(matches!(
        LocaleCatalogDeltaPatch::from_ron_str(&ron_unknown),
        Err(LocaleCatalogDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        LocaleCatalogDeltaPatch::from_json_str(&json_unknown),
        Err(LocaleCatalogDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        LocaleCatalogDeltaPatch::from_json_str(&json_dup_key),
        Err(LocaleCatalogDeltaError::Deserialize { format: "JSON", .. })
    ));
}

#[test]
fn e5_fault_injection_rejects_with_zero_side_effects() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_i18n_locale_catalog_delta(&base, &target, 4).expect("patch");
    let mut opts =
        LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages(["combat.kill_counter"]);
    opts.approved_placeholder_drift_keys
        .insert(String::from("combat.crit_rate"));

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_i18n_locale_catalog_delta(&base, &target, 0),
        Err(LocaleCatalogDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 自摘要篡改被拒绝，且原清单零副作用
    let mut tampered_patch = patch.clone();
    tampered_patch.patch_digest_blake3[0] ^= 0xff;
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_locale_catalog_delta_with_options(&mut working, &tampered_patch, &opts),
        Err(LocaleCatalogDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let tamper_diag =
        diagnose_i18n_locale_catalog_delta_with_options(&base, &tampered_patch, &opts);
    assert!(tamper_diag.has_errors());
    assert!(
        tamper_diag
            .diagnostics
            .iter()
            .any(|d| d.code == LocaleCatalogDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 3. 基线漂移被拒绝，零副作用
    let drifted_base = LocaleCatalogManifest::builder()
        .with_catalog_id("survivor-ui-v1")
        .with_locale("en-US")
        .with_fallback_locale("en")
        .add_entries(base.entries.values().cloned())
        .add_entry(make_entry(
            "ui.extra_drift",
            "Extra",
            &[],
            &[],
            Some(16),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "drift",
        ))
        .build()
        .expect("drifted base");
    let mut working_drifted = drifted_base.clone();
    assert!(matches!(
        apply_i18n_locale_catalog_delta_with_options(&mut working_drifted, &patch, &opts),
        Err(LocaleCatalogDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted_base);

    // 4. 非规范 BCP-47 语种标签直接注入补丁被拒绝
    let mut bad_locale_patch = patch.clone();
    bad_locale_patch.base_locale = String::from("en_us");
    assert!(matches!(
        verify_i18n_locale_catalog_delta_with_options(&base, &bad_locale_patch, &opts),
        Err(LocaleCatalogDeltaError::InvalidLocale { .. })
    ));

    // 5. Locked 文案无审批删除被拒绝且零副作用
    let target_del_locked = LocaleCatalogManifest::builder()
        .with_catalog_id("survivor-ui-v1")
        .with_locale("en-US")
        .with_fallback_locale("en")
        .add_entries(
            base.entries
                .values()
                .filter(|e| e.message_key != "combat.kill_counter")
                .cloned(),
        )
        .build()
        .expect("target del locked");
    let del_locked_patch =
        plan_i18n_locale_catalog_delta(&base, &target_del_locked, 5).expect("del locked patch");
    assert_eq!(del_locked_patch.stats.locked_messages_removed, 1);
    let mut working_locked = base.clone();
    assert!(matches!(
        apply_i18n_locale_catalog_delta(&mut working_locked, &del_locked_patch),
        Err(LocaleCatalogDeltaError::LockedMessageMutationUnapproved {
            message_key,
            status: LocaleMessageStatus::Locked,
            op: LocaleCatalogDeltaOpKind::Remove,
            ..
        }) if message_key == "combat.kill_counter"
    ));
    assert_eq!(working_locked, base);

    // 6. 重复 message_key、非法 message_key 与非规范顺序被拒绝
    let dup_build = LocaleCatalogManifest::builder()
        .with_catalog_id("dup-keys")
        .with_locale("en-US")
        .add_entry(make_entry(
            "ui.dup",
            "First",
            &[],
            &[],
            None,
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "first",
        ))
        .add_entry(make_entry(
            "ui.dup",
            "Second",
            &[],
            &[],
            None,
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "second",
        ))
        .build();
    assert!(matches!(
        dup_build,
        Err(LocaleCatalogDeltaError::DuplicateMessageKey { message_key }) if message_key == "ui.dup"
    ));

    assert!(matches!(
        LocaleMessageEntry::new(
            "Invalid.Key",
            "Text",
            BTreeMap::new(),
            BTreeMap::new(),
            None,
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "bad key",
        ),
        Err(LocaleCatalogDeltaError::InvalidMessageKey { .. })
    ));

    let mut dup_patch = patch.clone();
    if let Some(first) = dup_patch.message_deltas.first().cloned() {
        dup_patch.message_deltas.insert(0, first);
    }
    assert!(matches!(
        dup_patch.validate_integrity(),
        Err(LocaleCatalogDeltaError::DuplicateMessageKey { .. })
    ));

    let mut unordered_patch = patch.clone();
    unordered_patch.message_deltas.reverse();
    assert!(matches!(
        unordered_patch.validate_integrity(),
        Err(LocaleCatalogDeltaError::NonCanonicalOrder { .. })
    ));

    // 7. 复数分支缺失 other、分支内缺失/多余占位符、分支超字符宽度预算拦截
    assert!(matches!(
        LocaleMessageEntry::new(
            "inv.items",
            "{count} items",
            BTreeMap::from([(LocalePluralCategory::One, String::from("{count} item"))]),
            BTreeMap::from([(String::from("count"), LocalePlaceholderType::Integer)]),
            Some(32),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "no other",
        ),
        Err(LocaleCatalogDeltaError::MissingPluralOtherBranch { .. })
    ));

    assert!(matches!(
        LocaleMessageEntry::new(
            "inv.items",
            "{count} items",
            BTreeMap::from([
                (LocalePluralCategory::One, String::from("single item")),
                (LocalePluralCategory::Other, String::from("{count} items")),
            ]),
            BTreeMap::from([(String::from("count"), LocalePlaceholderType::Integer)]),
            Some(32),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "missing placeholder in plural branch",
        ),
        Err(LocaleCatalogDeltaError::MissingPlaceholder { form, .. }) if form == "plural:one"
    ));

    assert!(matches!(
        LocaleMessageEntry::new(
            "inv.items",
            "{count} items",
            BTreeMap::from([(
                LocalePluralCategory::Other,
                String::from("{count} {extra} items"),
            )]),
            BTreeMap::from([(String::from("count"), LocalePlaceholderType::Integer)]),
            Some(32),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "unexpected placeholder in plural branch",
        ),
        Err(LocaleCatalogDeltaError::UnexpectedPlaceholder { form, placeholder, .. })
            if form == "plural:other" && placeholder == "extra"
    ));

    assert!(matches!(
        LocaleMessageEntry::new(
            "inv.items",
            "{count} items",
            BTreeMap::from([(
                LocalePluralCategory::Other,
                String::from("{count} extraordinarily verbose items"),
            )]),
            BTreeMap::from([(String::from("count"), LocalePlaceholderType::Integer)]),
            Some(16),
            LocaleMessageStatus::Draft,
            LocaleMessageProtectionPolicy::Standard,
            "plural branch exceeds width budget",
        ),
        Err(LocaleCatalogDeltaError::CharWidthBudgetExceeded { form, .. }) if form == "plural:other"
    ));

    // 8. 回滚计划摘要篡改与当前清单漂移均零副作用拒绝
    let mut applied = base.clone();
    let outcome =
        apply_i18n_locale_catalog_delta_with_options(&mut applied, &patch, &opts).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0xaa;
    assert!(matches!(
        apply_i18n_locale_catalog_delta_rollback(&mut applied, &tampered_rb),
        Err(LocaleCatalogDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_current = base.clone();
    assert!(matches!(
        apply_i18n_locale_catalog_delta_rollback(&mut wrong_current, &outcome.rollback),
        Err(LocaleCatalogDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_current, base);

    // 9. 不支持的 schema 版本被拒绝
    let mut bad_schema = patch;
    bad_schema.schema_version = I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION + 99;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(LocaleCatalogDeltaError::UnsupportedSchemaVersion { .. })
    ));
}

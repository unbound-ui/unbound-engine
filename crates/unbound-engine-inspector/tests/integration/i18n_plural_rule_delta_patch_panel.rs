use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::i18n_plural_rule_delta_patch::{
    I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION, I18nPluralRuleDeltaPreflightOptions,
    I18nPluralRuleSnapshot, LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec,
    PlaceholderValueType, PluralIntRange, PluralModuloCondition, PluralPredicateClause,
    PluralRuleBranch, PluralRuleCategory, plan_i18n_plural_rule_delta,
};
use unbound_engine_inspector::i18n_plural_rule_delta_patch_panel::{
    I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE, I18nPluralRuleDeltaEntryDomainView,
    I18nPluralRuleDeltaEntrySortOrder, I18nPluralRuleDeltaPatchAlertKind,
    I18nPluralRuleDeltaPatchFilter, I18nPluralRuleDeltaPatchHealthStatus,
    I18nPluralRuleDeltaPatchPanel, I18nPluralRuleDeltaPatchPanelInput,
    I18nPluralRuleDeltaPatchSeverity, I18nPluralRuleDeltaPatchSnapshotInput,
    I18nPluralRuleDeltaPatchSortOrder, I18nPluralRuleDeltaPreflightVerdictView,
    diff_i18n_plural_rule_delta_patch_snapshots,
    simulate_i18n_plural_rule_delta_apply_and_rollback, upstream_plural_rule_delta_schema_version,
};

fn en_us_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "en-US".to_owned(),
        branches: vec![
            PluralRuleBranch {
                category: PluralRuleCategory::One,
                clauses: vec![PluralPredicateClause {
                    conditions: vec![PluralModuloCondition {
                        divisor: None,
                        ranges: vec![PluralIntRange { min: 1, max: 1 }],
                        negated: false,
                    }],
                }],
            },
            PluralRuleBranch {
                category: PluralRuleCategory::Other,
                clauses: Vec::new(),
            },
        ],
        protected,
        notes: Some("English cardinal plural rules".to_owned()),
    }
}

fn fr_fr_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "fr-FR".to_owned(),
        branches: vec![
            PluralRuleBranch {
                category: PluralRuleCategory::One,
                clauses: vec![PluralPredicateClause {
                    conditions: vec![PluralModuloCondition {
                        divisor: None,
                        ranges: vec![PluralIntRange { min: 0, max: 1 }],
                        negated: false,
                    }],
                }],
            },
            PluralRuleBranch {
                category: PluralRuleCategory::Other,
                clauses: Vec::new(),
            },
        ],
        protected,
        notes: Some("French cardinal plural rules".to_owned()),
    }
}

fn ja_jp_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "ja-JP".to_owned(),
        branches: vec![PluralRuleBranch {
            category: PluralRuleCategory::Other,
            clauses: Vec::new(),
        }],
        protected,
        notes: Some("Japanese other-only plural rule".to_owned()),
    }
}

fn make_contract(key: &str, protected: bool, extra_slot: bool) -> PlaceholderFormatContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        "count".to_owned(),
        PlaceholderSlotSpec {
            name: "count".to_owned(),
            value_type: PlaceholderValueType::Uint,
            required: true,
            plural_driver: true,
            format_hint: None,
        },
    );
    if extra_slot {
        slots.insert(
            "unit".to_owned(),
            PlaceholderSlotSpec {
                name: "unit".to_owned(),
                value_type: PlaceholderValueType::String,
                required: false,
                plural_driver: false,
                format_hint: None,
            },
        );
    }
    PlaceholderFormatContract {
        message_key: key.to_owned(),
        slots,
        plural_required: true,
        allow_extra_placeholders: false,
        protected,
        tags: BTreeSet::new(),
    }
}

fn build_baseline_snapshot() -> I18nPluralRuleSnapshot {
    I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
        .revision(1)
        .with_protected_key_prefix("core.sys.")
        .with_protected_key_prefix("quest.main.")
        .with_plural_rule_set(en_us_rule(true))
        .with_placeholder_contract(make_contract("core.sys.gold", true, false))
        .with_placeholder_contract(make_contract("quest.main.kills", false, false))
        .with_placeholder_contract(make_contract("ui.bag.items", false, false))
        .build()
        .expect("baseline snapshot should build")
}

#[test]
fn protected_base_locale_and_prefix_gate_blocks_unauthorized_mutations() {
    assert_eq!(
        upstream_plural_rule_delta_schema_version(),
        I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION
    );

    let base = build_baseline_snapshot();
    let default_opts = I18nPluralRuleDeltaPreflightOptions::default();

    // 1. Attempt to mutate base_locale (en-US -> fr-FR)
    let base_locale_target = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "fr-FR")
        .revision(2)
        .with_protected_key_prefix("core.sys.")
        .with_protected_key_prefix("quest.main.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(fr_fr_rule(true))
        .with_placeholder_contract(make_contract("core.sys.gold", true, false))
        .with_placeholder_contract(make_contract("quest.main.kills", false, false))
        .with_placeholder_contract(make_contract("ui.bag.items", false, false))
        .build()
        .expect("base_locale target should build");

    let base_locale_patch =
        plan_i18n_plural_rule_delta(&base, &base_locale_target).expect("plan base_locale delta");

    let sim_base = simulate_i18n_plural_rule_delta_apply_and_rollback(
        &base,
        &base_locale_patch,
        &default_opts,
    );
    assert!(!sim_base.simulated_applied);
    assert!(sim_base.protected_gate_blocked);
    assert_eq!(
        sim_base.verdict,
        I18nPluralRuleDeltaPreflightVerdictView::Blocked
    );

    let panel_base = I18nPluralRuleDeltaPatchPanel::from_assets_patch(
        &base_locale_patch,
        Some(&base),
        1,
        "patch-base-locale",
        "alice",
        "switch base locale",
        &default_opts,
    );
    let snap_base = panel_base.snapshot();
    assert_eq!(
        snap_base.summary.health_status,
        I18nPluralRuleDeltaPatchHealthStatus::Blocked
    );
    assert!(snap_base.summary.base_locale_mutations >= 1);
    assert!(snap_base.alerts.iter().any(|a| {
        a.kind == I18nPluralRuleDeltaPatchAlertKind::ProtectedBaseLocaleMutation
            && a.severity == I18nPluralRuleDeltaPatchSeverity::Critical
    }));

    // 2. Attempt to remove a contract under protected_key_prefix `quest.main.` and remove the prefix
    let prefix_target = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.sys.")
        .with_plural_rule_set(en_us_rule(true))
        .with_placeholder_contract(make_contract("core.sys.gold", true, false))
        .with_placeholder_contract(make_contract("ui.bag.items", false, false))
        .build()
        .expect("prefix target should build");

    let prefix_patch =
        plan_i18n_plural_rule_delta(&base, &prefix_target).expect("plan prefix delta");
    let sim_prefix_blocked =
        simulate_i18n_plural_rule_delta_apply_and_rollback(&base, &prefix_patch, &default_opts);
    assert!(!sim_prefix_blocked.simulated_applied);
    assert!(sim_prefix_blocked.protected_gate_blocked);

    // 3. With explicit approval token & allow_protected_mutation, simulation succeeds and rolls back cleanly
    let approved_opts = I18nPluralRuleDeltaPreflightOptions {
        allow_protected_mutation: true,
        approval_token: Some("APPROVE-297-PLURAL".to_owned()),
        required_approval_token: Some("APPROVE-297-PLURAL".to_owned()),
        ..I18nPluralRuleDeltaPreflightOptions::default()
    };
    let sim_prefix_ok =
        simulate_i18n_plural_rule_delta_apply_and_rollback(&base, &prefix_patch, &approved_opts);
    assert!(sim_prefix_ok.simulated_applied);
    assert!(sim_prefix_ok.rollback_succeeded);
    assert!(sim_prefix_ok.rollback_roundtrip_exact);
    assert!(!sim_prefix_ok.protected_gate_blocked);
}

#[test]
fn tamper_detection_audit_chain_diff_and_deterministic_exports() {
    let base = build_baseline_snapshot();
    let target_v2 = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.sys.")
        .with_protected_key_prefix("quest.main.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(ja_jp_rule(false))
        .with_placeholder_contract(make_contract("core.sys.gold", true, false))
        .with_placeholder_contract(make_contract("quest.main.kills", false, false))
        .with_placeholder_contract(make_contract("ui.bag.items", false, true))
        .build()
        .expect("v2 snapshot");

    let target_v3 = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
        .revision(3)
        .with_protected_key_prefix("core.sys.")
        .with_protected_key_prefix("quest.main.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(ja_jp_rule(false))
        .with_plural_rule_set(fr_fr_rule(false))
        .with_placeholder_contract(make_contract("core.sys.gold", true, false))
        .with_placeholder_contract(make_contract("quest.main.kills", false, false))
        .with_placeholder_contract(make_contract("ui.bag.items", false, true))
        .build()
        .expect("v3 snapshot");

    let patch1 = plan_i18n_plural_rule_delta(&base, &target_v2).expect("patch1");
    let patch2 = plan_i18n_plural_rule_delta(&target_v2, &target_v3).expect("patch2");
    let opts = I18nPluralRuleDeltaPreflightOptions::default();

    let mut snap1 = I18nPluralRuleDeltaPatchSnapshotInput::from_assets_patch(
        &patch1,
        Some(&base),
        1,
        "patch-001",
        "alice",
        "add ja-JP and update ui.bag.items",
        &opts,
    );
    let mut snap2 = I18nPluralRuleDeltaPatchSnapshotInput::from_assets_patch(
        &patch2,
        Some(&target_v2),
        2,
        "patch-002",
        "bob",
        "add fr-FR",
        &opts,
    );
    snap2.prev_audit_hash = Some(snap1.audit_hash.clone());

    // Input order independence: [snap1, snap2] vs [snap2, snap1] must yield identical state_hash & exports
    let panel_ab = I18nPluralRuleDeltaPatchPanel::from_input(&I18nPluralRuleDeltaPatchPanelInput {
        active_sequence: Some(2),
        snapshots: vec![snap1.clone(), snap2.clone()],
        recovery: None,
        quarantine_files: Vec::new(),
    });
    let panel_ba = I18nPluralRuleDeltaPatchPanel::from_input(&I18nPluralRuleDeltaPatchPanelInput {
        active_sequence: Some(2),
        snapshots: vec![snap2.clone(), snap1.clone()],
        recovery: None,
        quarantine_files: Vec::new(),
    });
    assert_eq!(
        panel_ab.snapshot().state_hash,
        panel_ba.snapshot().state_hash
    );
    assert!(panel_ab.snapshot().verify_state_hash());
    assert_eq!(
        panel_ab.snapshot().summary.integrity_pass_bps,
        I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        panel_ab.snapshot().summary.health_status,
        I18nPluralRuleDeltaPatchHealthStatus::Healthy
    );

    // Deterministic RON / JSON exports with LF endings & buffer reuse
    let mut ron_ab = String::from("dirty-prefix");
    let mut ron_ba = String::new();
    panel_ab.export_ron_into(&mut ron_ab).expect("ron ab");
    panel_ba.export_ron_into(&mut ron_ba).expect("ron ba");
    assert_eq!(ron_ab, ron_ba);
    assert!(!ron_ab.contains('\r'));
    assert!(ron_ab.ends_with('\n'));

    let mut json_ab = String::from("dirty-prefix");
    let mut json_ba = String::new();
    panel_ab.export_json_into(&mut json_ab).expect("json ab");
    panel_ba.export_json_into(&mut json_ba).expect("json ba");
    assert_eq!(json_ab, json_ba);
    assert!(!json_ab.contains('\r'));
    assert!(json_ab.ends_with('\n'));

    // Version diff & digest verification
    let diff = panel_ab
        .compare_sequences(1, 2)
        .expect("compare sequences 1 and 2");
    assert!(diff.verify_diff_digest());
    assert_eq!(diff.left_sequence, 1);
    assert_eq!(diff.right_sequence, 2);
    assert!(diff.added_entries >= 1);
    assert!(diff.removed_entries >= 1);
    let diff_direct = diff_i18n_plural_rule_delta_patch_snapshots(
        &panel_ab.unfiltered_snapshot().snapshots[1],
        &panel_ab.unfiltered_snapshot().snapshots[0],
    );
    assert_eq!(diff, diff_direct);

    // Validation report digest verification
    let report = panel_ab.export_validation_report();
    assert!(report.passed);
    assert!(report.verify_report_digest());

    // Tamper snap1 content_blake3_hex and break snap2 prev_audit_hash chain
    snap1.content_blake3_hex = "00".repeat(32);
    snap2.prev_audit_hash = Some("ff".repeat(32));
    let mut tampered_panel =
        I18nPluralRuleDeltaPatchPanel::from_input(&I18nPluralRuleDeltaPatchPanelInput {
            active_sequence: Some(2),
            snapshots: vec![snap1, snap2],
            recovery: None,
            quarantine_files: Vec::new(),
        });
    assert_eq!(tampered_panel.snapshot().summary.tampered_snapshots, 1);
    assert_eq!(tampered_panel.snapshot().summary.audit_chain_breaks, 1);
    assert_eq!(
        tampered_panel.snapshot().summary.health_status,
        I18nPluralRuleDeltaPatchHealthStatus::Blocked
    );
    assert!(!tampered_panel.export_validation_report().passed);

    // Filter only_tampered + custom sort order
    tampered_panel.set_filter(I18nPluralRuleDeltaPatchFilter {
        only_tampered: true,
        patch_sort: I18nPluralRuleDeltaPatchSortOrder::SequenceAsc,
        entry_sort: I18nPluralRuleDeltaEntrySortOrder::DomainAndKeyAsc,
        ..I18nPluralRuleDeltaPatchFilter::default()
    });
    assert_eq!(tampered_panel.snapshot().snapshots.len(), 2);
    assert_eq!(tampered_panel.snapshot().snapshots[0].sequence, 1);
    assert_eq!(tampered_panel.snapshot().snapshots[1].sequence, 2);
    assert!(
        tampered_panel.snapshot().snapshots[0]
            .entries
            .iter()
            .any(|e| e.domain == I18nPluralRuleDeltaEntryDomainView::LocaleRule)
    );

    let summary_text = tampered_panel.one_click_diagnostic_summary();
    assert!(summary_text.contains("i18n_plural_rule_delta_patch_panel"));
    assert!(summary_text.contains("status=blocked"));
}

#[cfg(feature = "debug-overlay")]
mod debug_overlay_bridge_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
        I18nLocalePluralRuleSet as PersistLocalePluralRuleSet,
        I18nPluralCategory as PersistPluralCategory,
        I18nPluralPlaceholderContract as PersistPlaceholderContract,
        I18nPluralPlaceholderSlotSpec as PersistPlaceholderSlotSpec,
        I18nPluralPlaceholderValueType as PersistPlaceholderValueType,
        I18nPluralRuleBaselineSnapshot as PersistBaselineSnapshot,
        I18nPluralRuleBranch as PersistPluralRuleBranch, I18nPluralRuleDeltaPatchFaultInjection,
        I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStore,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_inspector_plural_panel_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn persist_rule(locale: &str, protected: bool) -> PersistLocalePluralRuleSet {
        PersistLocalePluralRuleSet {
            locale: locale.to_owned(),
            branches: vec![PersistPluralRuleBranch::other_fallback()],
            protected,
            custom_overrides: BTreeMap::new(),
            notes: Some(format!("{locale} fallback")),
        }
    }

    fn persist_contract(key: &str, protected: bool) -> PersistPlaceholderContract {
        let mut slots = BTreeMap::new();
        slots.insert(
            "count".to_owned(),
            PersistPlaceholderSlotSpec {
                name: "count".to_owned(),
                value_type: PersistPlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: None,
            },
        );
        PersistPlaceholderContract {
            message_key: key.to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected,
            custom_overrides: BTreeMap::new(),
            tags: BTreeSet::new(),
        }
    }

    fn build_persist_baseline(revision: u64, with_ja: bool) -> PersistBaselineSnapshot {
        let mut protected_key_prefixes = BTreeSet::new();
        protected_key_prefixes.insert("core.sys.".to_owned());

        let mut plural_rules = BTreeMap::new();
        plural_rules.insert("en-US".to_owned(), persist_rule("en-US", true));
        if with_ja {
            plural_rules.insert("ja-JP".to_owned(), persist_rule("ja-JP", false));
        }

        let mut placeholder_contracts = BTreeMap::new();
        placeholder_contracts.insert(
            "core.sys.gold".to_owned(),
            persist_contract("core.sys.gold", true),
        );
        placeholder_contracts.insert(
            "ui.bag.items".to_owned(),
            persist_contract("ui.bag.items", false),
        );

        PersistBaselineSnapshot {
            workspace_id: "ws.i18n.plural".to_owned(),
            revision,
            base_locale: "en-US".to_owned(),
            protected_key_prefixes,
            plural_rules,
            placeholder_contracts,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn readonly_persist_store_bridge_and_recovery_reporting() {
        let dir = temp_store_dir("bridge");
        let store = I18nPluralRuleDeltaPatchStore::open(&dir).expect("open store");

        let base_v1 = build_persist_baseline(1, false);
        let base_v2 = build_persist_baseline(2, true);
        let snap1 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "patch-001",
            1,
            "alice",
            "add ja-JP plural rule",
            None,
            &base_v1,
            &base_v2,
            BTreeMap::new(),
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        // Trigger a simulated half-write crash for snap2, then recover cleanly
        let mut base_v3 = build_persist_baseline(3, true);
        base_v3
            .plural_rules
            .insert("ko-KR".to_owned(), persist_rule("ko-KR", false));
        let snap2 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "patch-002",
            2,
            "bob",
            "add ko-KR plural rule",
            Some(snap1.audit_hash.clone()),
            &base_v2,
            &base_v3,
            BTreeMap::new(),
        )
        .expect("build snap2");

        let fault_res = store.save_snapshot_with_fault(
            &snap2,
            I18nPluralRuleDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        );
        assert!(fault_res.is_err());

        let recovery = store.recover().expect("recover store");
        let panel = I18nPluralRuleDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            Some(&recovery),
        )
        .expect("readonly bridge with recovery");

        let snap = panel.snapshot();
        assert_eq!(snap.active_sequence, Some(1));
        assert_eq!(snap.snapshots.len(), 1);
        assert!(snap.verify_state_hash());
        assert_eq!(snap.snapshots[0].patch_id, "patch-001");
        assert!(snap.snapshots[0].content_digest_valid);
        assert!(snap.snapshots[0].audit_hash_valid);

        // Save snap2 cleanly and verify multi-sequence read-only bridge
        store.save_snapshot(&snap2).expect("save snap2 cleanly");
        let panel2 = I18nPluralRuleDeltaPatchPanel::from_persist_store_readonly(&store)
            .expect("readonly bridge");
        assert_eq!(panel2.snapshot().active_sequence, Some(2));
        assert_eq!(panel2.snapshot().snapshots.len(), 2);
        assert_eq!(
            panel2.snapshot().summary.health_status,
            I18nPluralRuleDeltaPatchHealthStatus::Healthy
        );
        let diff = panel2.compare_sequences(1, 2).expect("diff 1 vs 2");
        assert!(diff.verify_diff_digest());

        let _ = PersistPluralCategory::Other;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

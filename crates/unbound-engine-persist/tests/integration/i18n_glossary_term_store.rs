use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_GLOSSARY_TERM_SCHEMA_VERSION, I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict,
    I18nGlossaryConsistencyRule, I18nGlossaryDiffKind, I18nGlossaryLockPolicy,
    I18nGlossaryRuleKind, I18nGlossaryRuleSeverity, I18nGlossaryTermEntry,
    I18nGlossaryTermFaultInjection, I18nGlossaryTermRecoverySource, I18nGlossaryTermSnapshot,
    I18nGlossaryTermStore, I18nGlossaryTermStoreConfig, I18nGlossaryTermStoreError,
    diff_i18n_glossary_term_snapshots, parse_i18n_glossary_term_snapshot_json_bytes,
    parse_i18n_glossary_term_snapshot_json_str, parse_i18n_glossary_term_snapshot_ron_bytes,
    parse_i18n_glossary_term_snapshot_ron_str, to_canonical_i18n_glossary_term_snapshot_json,
    to_canonical_i18n_glossary_term_snapshot_json_into,
    to_canonical_i18n_glossary_term_snapshot_ron,
    to_canonical_i18n_glossary_term_snapshot_ron_into,
};

fn build_snapshot(seq: u64, include_extended_terms: bool) -> I18nGlossaryTermSnapshot {
    let mut crit_translations = BTreeMap::new();
    crit_translations.insert(String::from("zh-Hans-CN"), String::from("致命一击"));
    crit_translations.insert(String::from("ja-JP"), String::from("クリティカル"));
    if seq >= 2 {
        crit_translations.insert(String::from("ko-KR"), String::from("치명타"));
    }

    let mut crit_forbidden = BTreeMap::new();
    crit_forbidden.insert(
        String::from("zh-Hans-CN"),
        BTreeSet::from([String::from("暴击伤害"), String::from("重击")]),
    );

    let term_crit = I18nGlossaryTermEntry::new(
        "combat.critical_strike",
        "en-US",
        "Critical Strike",
        crit_translations,
        I18nGlossaryLockPolicy::StrictLocked,
        crit_forbidden,
        BTreeSet::from([String::from("Critical"), String::from("Heavy Hit")]),
        BTreeSet::from([String::from("combat"), String::from("tooltip")]),
        format!("canonical combat crit term rev {seq}"),
    )
    .expect("valid crit term");

    let mut brand_translations = BTreeMap::new();
    brand_translations.insert(String::from("zh-Hans-CN"), String::from("UnboundEngine"));
    brand_translations.insert(String::from("ja-JP"), String::from("UnboundEngine"));

    let term_brand = I18nGlossaryTermEntry::new(
        "brand.engine_name",
        "en-US",
        "UnboundEngine",
        brand_translations,
        I18nGlossaryLockPolicy::DoNotTranslate,
        BTreeMap::new(),
        BTreeSet::new(),
        BTreeSet::from([String::from("brand"), String::from("ui")]),
        "brand trademark must remain untranslated",
    )
    .expect("valid brand term");

    let mut terms = vec![term_crit, term_brand];
    if include_extended_terms {
        let mut stamina_translations = BTreeMap::new();
        stamina_translations.insert(String::from("zh-Hans-CN"), String::from("耐力"));
        stamina_translations.insert(String::from("ja-JP"), String::from("スタミナ"));
        terms.push(
            I18nGlossaryTermEntry::new(
                "combat.stamina",
                "en-US",
                "Stamina",
                stamina_translations,
                I18nGlossaryLockPolicy::Preferred,
                BTreeMap::from([(
                    String::from("zh-Hans-CN"),
                    BTreeSet::from([String::from("精力")]),
                )]),
                BTreeSet::from([String::from("Energy")]),
                BTreeSet::from([String::from("combat")]),
                "preferred stamina translation",
            )
            .expect("valid stamina term"),
        );
    }

    let rule_forbid = I18nGlossaryConsistencyRule::new(
        "rule.forbid_terms",
        I18nGlossaryRuleKind::ForbidTerms,
        I18nGlossaryRuleSeverity::Blocking,
        true,
        BTreeSet::from([String::from("zh-Hans-CN"), String::from("ja-JP")]),
        BTreeSet::from([String::from("combat")]),
        "block translations containing forbidden glossary terms",
    )
    .expect("valid forbid rule");

    let rule_dnt = I18nGlossaryConsistencyRule::new(
        "rule.dnt_brand",
        I18nGlossaryRuleKind::DoNotTranslateMatch,
        I18nGlossaryRuleSeverity::Blocking,
        true,
        BTreeSet::new(),
        BTreeSet::from([String::from("brand")]),
        "brand terms must match source text verbatim",
    )
    .expect("valid dnt rule");

    let mut rules = vec![rule_forbid, rule_dnt];
    if include_extended_terms {
        rules.push(
            I18nGlossaryConsistencyRule::new(
                "rule.disambiguate",
                I18nGlossaryRuleKind::DisambiguateAmbiguous,
                I18nGlossaryRuleSeverity::Warning,
                true,
                BTreeSet::from([String::from("zh-Hans-CN")]),
                BTreeSet::from([String::from("combat")]),
                "flag ambiguous terms for contextual review",
            )
            .expect("valid disambiguate rule"),
        );
    }

    let review = if include_extended_terms {
        I18nGlossaryComplianceReview::new(
            "lqa.auditor.v1",
            100 + seq * 10,
            I18nGlossaryComplianceVerdict::CompliantWithWarnings,
            1,
            1,
            0,
            0,
            vec![format!("ambiguous term warning for seq {seq}")],
        )
        .expect("valid warning review")
    } else {
        I18nGlossaryComplianceReview::new(
            "lqa.auditor.v1",
            100 + seq * 10,
            I18nGlossaryComplianceVerdict::Compliant,
            1,
            0,
            0,
            0,
            vec![format!("clean compliance pass for seq {seq}")],
        )
        .expect("valid clean review")
    };

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-297"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("lane"), String::from("persist"));
    metadata.insert(String::from("glossary_rev"), format!("v{seq}"));

    I18nGlossaryTermSnapshot::with_metadata(
        seq,
        format!("glossary-seq-{seq:03}"),
        "en-US",
        terms,
        rules,
        review,
        tags,
        metadata,
    )
    .expect("valid snapshot")
}

#[test]
fn atomic_save_load_duplicate_glossary_id_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = I18nGlossaryTermStore::new(temp.path());

    assert_eq!(store.load_active().expect("empty active"), None);
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(1, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.glossary_id, "glossary-seq-001");
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.payload_blake3_hex, snap1.payload_blake3_hex);
    assert_eq!(report1.content_blake3_hex, snap1.content_blake3_hex);
    assert!(report1.pruned_sequences.is_empty());
    assert_eq!(report1.retained_history_count, 1);

    let loaded1 = store
        .load_active()
        .expect("load active 1")
        .expect("active present");
    assert_eq!(loaded1, snap1);
    assert!(!store.active_backup_path().exists());

    // 非严格递增逻辑序号被拒绝
    let dup_seq = build_snapshot(1, true);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(I18nGlossaryTermStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // 重复 glossary_id 被拒绝
    let mut dup_id = build_snapshot(2, false);
    dup_id.glossary_id = String::from("glossary-seq-001");
    dup_id.payload_blake3_hex = dup_id.compute_payload_blake3_hex();
    dup_id.content_blake3_hex = dup_id.compute_content_blake3_hex();
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(I18nGlossaryTermStoreError::DuplicateGlossaryId { .. })
    ));

    let snap2 = build_snapshot(2, true);

    // 故障注入：替换前中止 -> 回滚且不残留历史
    assert!(matches!(
        store.save_snapshot_with_fault(&snap2, I18nGlossaryTermFaultInjection::FailBeforeReplace),
        Err(I18nGlossaryTermStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("still seq 1").expect("active"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    // 故障注入：替换期间失败 -> 从 .bak 自动回滚
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            I18nGlossaryTermFaultInjection::FailDuringReplaceRollback
        ),
        Err(I18nGlossaryTermStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("still seq 1 after rollback")
            .expect("active"),
        snap1
    );
    assert!(!store.active_backup_path().exists());

    let report2 = store.save_snapshot(&snap2).expect("save seq 2");
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.retained_history_count, 2);
    assert_eq!(
        store.load_active().expect("load active 2").expect("active"),
        snap2
    );
}

#[test]
fn term_conflict_and_forbidden_term_validation_are_strictly_enforced() {
    // 1. 禁用词校验（含大小写不敏感 ASCII 匹配）
    let mut en_tr = BTreeMap::new();
    en_tr.insert(String::from("fr-FR"), String::from("Coup Critique Fatal"));
    let mut fr_forbidden = BTreeMap::new();
    fr_forbidden.insert(
        String::from("fr-FR"),
        BTreeSet::from([String::from("fatal")]),
    );
    assert!(matches!(
        I18nGlossaryTermEntry::new(
            "combat.crit_fr",
            "en-US",
            "Critical Strike",
            en_tr,
            I18nGlossaryLockPolicy::StrictLocked,
            fr_forbidden,
            BTreeSet::new(),
            BTreeSet::from([String::from("combat")]),
            "forbid fatal in French",
        ),
        Err(I18nGlossaryTermStoreError::ForbiddenTermViolation {
            ref term_id,
            ref locale,
            ..
        }) if term_id == "combat.crit_fr" && locale == "fr-FR"
    ));

    // 2. 重叠领域同源术语译文冲突被拒绝；不重叠领域同源术语允许不同译文
    let term_combat = I18nGlossaryTermEntry::new(
        "combat.charge",
        "en-US",
        "Charge",
        BTreeMap::from([(String::from("zh-Hans-CN"), String::from("冲锋"))]),
        I18nGlossaryLockPolicy::StrictLocked,
        BTreeMap::new(),
        BTreeSet::from([String::from("Dash")]),
        BTreeSet::from([String::from("combat")]),
        "combat action",
    )
    .expect("combat charge");

    let term_billing_same_domain_conflict = I18nGlossaryTermEntry::new(
        "combat.charge_dup",
        "en-US",
        "Charge",
        BTreeMap::from([(String::from("zh-Hans-CN"), String::from("充能"))]),
        I18nGlossaryLockPolicy::StrictLocked,
        BTreeMap::new(),
        BTreeSet::new(),
        BTreeSet::from([String::from("combat")]),
        "conflicting combat charge",
    )
    .expect("conflicting charge");

    let term_energy_disjoint_domain = I18nGlossaryTermEntry::new(
        "energy.charge",
        "en-US",
        "Charge",
        BTreeMap::from([(String::from("zh-Hans-CN"), String::from("充能"))]),
        I18nGlossaryLockPolicy::Preferred,
        BTreeMap::new(),
        BTreeSet::new(),
        BTreeSet::from([String::from("energy")]),
        "energy subsystem charge",
    )
    .expect("disjoint energy charge");

    let clean_review = I18nGlossaryComplianceReview::new(
        "lqa.verifier",
        1,
        I18nGlossaryComplianceVerdict::Compliant,
        0,
        0,
        0,
        0,
        Vec::new(),
    )
    .expect("clean review");

    assert!(matches!(
        I18nGlossaryTermSnapshot::new(
            1,
            "glossary-conflict",
            "en-US",
            vec![term_combat.clone(), term_billing_same_domain_conflict],
            Vec::new(),
            clean_review.clone(),
        ),
        Err(I18nGlossaryTermStoreError::TermConflict { .. })
    ));

    // 不同领域允许同源术语分别定义译文与锁定策略
    let disjoint_ok = I18nGlossaryTermSnapshot::new(
        1,
        "glossary-disjoint",
        "en-US",
        vec![term_combat, term_energy_disjoint_domain],
        Vec::new(),
        clean_review,
    )
    .expect("disjoint domains allowed");
    assert_eq!(disjoint_ok.terms.len(), 2);
}

#[test]
fn bounded_history_pruning_inspect_and_rollback_by_seq_and_glossary_id_and_diff() {
    let temp = TempDir::new().expect("tempdir");
    let config = I18nGlossaryTermStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = I18nGlossaryTermStore::with_config(temp.path(), config).expect("store");

    let mut saved_snaps = Vec::new();
    for seq in 1..=5_u64 {
        let snap = build_snapshot(seq, seq >= 4);
        let report = store.save_snapshot(&snap).expect("save snapshot");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        assert_eq!(
            report.retained_history_count,
            usize::try_from(seq.min(3)).expect("usize")
        );
        saved_snaps.push(snap);
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    assert!(matches!(
        store.load_history_sequence(1),
        Err(I18nGlossaryTermStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_by_glossary_id("glossary-seq-002"),
        Err(I18nGlossaryTermStoreError::GlossaryIdNotFound { .. })
    ));

    // 按 glossary_id 检视历史快照
    let inspected = store
        .load_history_by_glossary_id("glossary-seq-004")
        .expect("inspect by glossary_id");
    assert_eq!(inspected, saved_snaps[3]);

    // 结构化差异比较：seq 3 -> seq 4
    let diff_store = store.diff_sequences(3, 4).expect("diff 3->4");
    let diff_direct =
        diff_i18n_glossary_term_snapshots(&saved_snaps[2], &saved_snaps[3]).expect("direct");
    assert_eq!(diff_store, diff_direct);
    assert!(!diff_store.is_empty());
    assert_eq!(diff_store.from_seq, 3);
    assert_eq!(diff_store.to_seq, 4);
    assert_eq!(diff_store.from_glossary_id, "glossary-seq-003");
    assert_eq!(diff_store.to_glossary_id, "glossary-seq-004");
    assert_eq!(diff_store.added_term_count, 1);
    assert_eq!(diff_store.modified_term_count, 1);
    assert_eq!(diff_store.unchanged_term_count, 1);
    assert_eq!(diff_store.added_rule_count, 1);
    assert_eq!(diff_store.unchanged_rule_count, 2);
    assert!(
        diff_store
            .term_diffs
            .iter()
            .any(|d| d.term_id == "combat.stamina" && d.kind == I18nGlossaryDiffKind::Added)
    );
    assert!(
        diff_store
            .rule_diffs
            .iter()
            .any(|d| d.rule_id == "rule.disambiguate" && d.kind == I18nGlossaryDiffKind::Added)
    );

    let diff_same = store.diff_sequences(4, 4).expect("diff 4->4");
    assert!(diff_same.is_empty());

    // 故障注入回滚失败不破坏当前 seq 5
    assert!(matches!(
        store.rollback_to_glossary_id_with_fault(
            "glossary-seq-003",
            I18nGlossaryTermFaultInjection::FailDuringReplaceRollback
        ),
        Err(I18nGlossaryTermStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("seq 5")
            .snapshot_seq,
        5
    );

    // 按 glossary_id 确定性回滚至 seq 3
    let rb_id = store
        .rollback_to_glossary_id("glossary-seq-003")
        .expect("rollback by glossary_id");
    assert_eq!(rb_id.previous_active_seq, Some(5));
    assert_eq!(rb_id.restored_seq, 3);
    assert_eq!(rb_id.restored_glossary_id, "glossary-seq-003");
    assert_eq!(
        store.load_active().expect("active").expect("present"),
        saved_snaps[2]
    );

    // 按序号回滚至 seq 4
    let rb_seq = store.rollback_to_sequence(4).expect("rollback to seq 4");
    assert_eq!(rb_seq.previous_active_seq, Some(3));
    assert_eq!(rb_seq.restored_seq, 4);
    assert_eq!(rb_seq.restored_glossary_id, "glossary-seq-004");
    assert_eq!(
        store.load_active().expect("active").expect("present"),
        saved_snaps[3]
    );
}

#[test]
fn dual_digest_tampering_quarantine_and_safe_fallback_recovery() {
    // 场景 A：半写崩溃 -> 清理 .tmp + 隔离坏主档 + 从 .bak 无损恢复
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = I18nGlossaryTermStore::new(temp_a.path());
    let snap1 = build_snapshot(1, false);
    let snap2 = build_snapshot(2, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(
            &snap2,
            I18nGlossaryTermFaultInjection::SimulateHalfWriteCrash
        ),
        Err(I18nGlossaryTermStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        I18nGlossaryTermRecoverySource::BackupFile
    );
    assert_eq!(rep_a.active_seq, Some(1));
    assert!(!rep_a.removed_temp_files.is_empty());
    assert_eq!(rep_a.quarantined_files.len(), 1);
    assert_eq!(store_a.list_quarantined_files().expect("q").len(), 1);

    let rep_a2 = store_a.recover().expect("idempotent recover");
    assert!(!rep_a2.had_recovery_actions());
    assert_eq!(
        rep_a2.active_recovery_source,
        I18nGlossaryTermRecoverySource::PrimaryIntact
    );

    // 场景 B：双层摘要篡改检测（载荷篡改 + 信封篡改）与 schema 不兼容隔离降级至最近有效历史 seq 1
    let mut payload_tampered = snap2.clone();
    payload_tampered.compliance_review.review_epoch += 1;
    assert!(matches!(
        payload_tampered.validate(),
        Err(I18nGlossaryTermStoreError::IntegrityMismatch { ref context, .. })
            if context.contains("payload_blake3_hex")
    ));

    let mut envelope_tampered = snap2.clone();
    envelope_tampered
        .metadata
        .insert(String::from("tampered"), String::from("yes"));
    assert!(matches!(
        envelope_tampered.validate(),
        Err(I18nGlossaryTermStoreError::IntegrityMismatch { ref context, .. })
            if context.contains("content_blake3_hex")
    ));

    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = I18nGlossaryTermStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("review_epoch: 120,", "review_epoch: 121,");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {I18N_GLOSSARY_TERM_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(I18nGlossaryTermStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        I18nGlossaryTermRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    // 场景 C：主文件与所有历史均损坏 -> 隔离并安全降级为空状态
    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = I18nGlossaryTermStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        I18nGlossaryTermRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn canonical_ron_json_roundtrip_crlf_lf_and_into_buffer_reuse() {
    let snap = build_snapshot(7, true);

    let ron_1 = to_canonical_i18n_glossary_term_snapshot_ron(&snap).expect("ron 1");
    let ron_2 = snap.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer\r\n");
    to_canonical_i18n_glossary_term_snapshot_ron_into(&snap, &mut ron_buf).expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap.to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let ron_crlf = ron_1.replace('\n', "\r\n");
    let parsed_ron_lf = parse_i18n_glossary_term_snapshot_ron_str(&ron_1).expect("parse ron lf");
    let parsed_ron_crlf =
        parse_i18n_glossary_term_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    let parsed_ron_bytes =
        parse_i18n_glossary_term_snapshot_ron_bytes(ron_crlf.as_bytes(), "t.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_lf, snap);
    assert_eq!(parsed_ron_crlf, snap);
    assert_eq!(parsed_ron_bytes, snap);
    assert_eq!(parsed_ron_crlf.to_canonical_ron().expect("re-ron"), ron_1);

    let json_1 = to_canonical_i18n_glossary_term_snapshot_json(&snap).expect("json 1");
    let json_2 = snap.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_i18n_glossary_term_snapshot_json_into(&snap, &mut json_buf).expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap.to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let json_crlf = json_1.replace('\n', "\r\n");
    let parsed_json_lf =
        parse_i18n_glossary_term_snapshot_json_str(&json_1).expect("parse json lf");
    let parsed_json_crlf =
        parse_i18n_glossary_term_snapshot_json_str(&json_crlf).expect("parse json crlf");
    let parsed_json_bytes =
        parse_i18n_glossary_term_snapshot_json_bytes(json_crlf.as_bytes(), "t.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_lf, snap);
    assert_eq!(parsed_json_crlf, snap);
    assert_eq!(parsed_json_bytes, snap);
    assert_eq!(
        parsed_json_crlf.to_canonical_json().expect("re-json"),
        json_1
    );

    let bad_json = json_1.replace(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": 42,",
    );
    assert!(matches!(
        parse_i18n_glossary_term_snapshot_json_str(&bad_json),
        Err(I18nGlossaryTermStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_1.replace(
        "schema_version: 1,",
        "schema_version: 1,\n    unknown_extra: 42,",
    );
    assert!(matches!(
        parse_i18n_glossary_term_snapshot_ron_str(&bad_ron),
        Err(I18nGlossaryTermStoreError::RonCodec { .. })
    ));
}

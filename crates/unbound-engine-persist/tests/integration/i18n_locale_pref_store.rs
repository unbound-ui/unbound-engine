use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    LOCALE_PREF_DEFAULT_FILE_NAME, LOCALE_PREF_FILE_EXTENSION, LOCALE_PREF_JOURNAL_EXTENSION,
    LOCALE_PREF_JOURNAL_SCHEMA_VERSION, LOCALE_PREF_SCHEMA_VERSION, LocaleFontWeightPreference,
    LocaleLayoutDirectionPreference, LocalePrefError, LocalePrefExpectedState,
    LocalePrefFaultInjection, LocalePrefJournalState, LocalePrefRecoveryOutcome,
    LocalePrefRollbackJournal, LocalePrefStore, LocalePreferenceRecord,
    LocaleTypographyPreferences, MAX_CUSTOM_FALLBACK_LOCALES, compute_locale_pref_digest,
    compute_locale_pref_digest_hex, load_locale_pref_file, locale_pref_journal_path_for,
    parse_locale_pref_journal_json_bytes, parse_locale_pref_journal_json_str,
    parse_locale_pref_journal_ron_bytes, parse_locale_pref_journal_ron_str,
    parse_locale_pref_json_bytes, parse_locale_pref_json_str, parse_locale_pref_ron_bytes,
    parse_locale_pref_ron_str, recover_locale_pref_from_journal, save_locale_pref_atomic,
    save_locale_pref_atomic_with_fault, to_canonical_locale_pref_journal_json,
    to_canonical_locale_pref_journal_json_into, to_canonical_locale_pref_journal_ron,
    to_canonical_locale_pref_journal_ron_into, to_canonical_locale_pref_json,
    to_canonical_locale_pref_json_into, to_canonical_locale_pref_ron,
    to_canonical_locale_pref_ron_into,
};

fn sample_record_v1() -> LocalePreferenceRecord {
    LocalePreferenceRecord::new("zh-hans-cn")
        .with_revision(1)
        .with_fallback_chain(["en-us", "ZH-HANS-CN", "EN-US", "ja-jp", "zh-hant-tw"])
        .with_typography(LocaleTypographyPreferences {
            preferred_font_family: Some(String::from("Noto Sans CJK SC")),
            font_scale_percent: 115,
            line_height_percent: 135,
            letter_spacing_milli_em: -15,
            layout_direction: LocaleLayoutDirectionPreference::Auto,
            font_weight: LocaleFontWeightPreference::Medium,
            tabular_numerals: true,
            enable_ligatures: true,
            enable_script_fallback: true,
        })
        .with_tags(["desktop", "cjk", "high-dpi"])
        .with_updated_by("settings-panel")
}

fn sample_record_v2() -> LocalePreferenceRecord {
    LocalePreferenceRecord::new("ja-jp")
        .with_revision(2)
        .with_fallback_chain(["zh-hans-cn", "en-gb", "en-us"])
        .with_typography(LocaleTypographyPreferences {
            preferred_font_family: Some(String::from("Noto Sans CJK JP")),
            font_scale_percent: 130,
            line_height_percent: 150,
            letter_spacing_milli_em: 40,
            layout_direction: LocaleLayoutDirectionPreference::LeftToRight,
            font_weight: LocaleFontWeightPreference::SemiBold,
            tabular_numerals: false,
            enable_ligatures: false,
            enable_script_fallback: true,
        })
        .with_tags(["accessibility", "cjk"])
        .with_updated_by("cloud-sync")
}

#[test]
fn normalization_and_strict_validation_intercept_all_invalid_inputs() {
    assert_eq!(LOCALE_PREF_SCHEMA_VERSION, 1);
    assert_eq!(LOCALE_PREF_JOURNAL_SCHEMA_VERSION, 1);
    assert_eq!(LOCALE_PREF_FILE_EXTENSION, ".locale.pref.ron");
    assert_eq!(LOCALE_PREF_DEFAULT_FILE_NAME, "locale_preferences.ron");
    assert_eq!(LOCALE_PREF_JOURNAL_EXTENSION, ".rollback.ron");

    let raw = sample_record_v1();
    assert!(matches!(
        raw.validate(),
        Err(LocalePrefError::NonCanonicalLocale { .. })
    ));

    let Ok(normalized) = raw.normalize() else {
        panic!("valid mixed-case BCP-47 record must normalize");
    };
    assert_eq!(normalized.primary_locale, "zh-Hans-CN");
    assert_eq!(
        normalized.fallback_chain,
        vec![
            String::from("en-US"),
            String::from("ja-JP"),
            String::from("zh-Hant-TW"),
        ]
    );
    assert!(normalized.validate().is_ok());

    // 严格校验拦截非法版本号、0 修订号、非法 BCP-47、自环、重复项、超长回退链与越界排版参数。
    let mut bad_version = normalized.clone();
    bad_version.schema_version = 99;
    assert!(matches!(
        bad_version.validate(),
        Err(LocalePrefError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1,
            ..
        })
    ));

    let bad_rev = normalized.clone().with_revision(0);
    assert!(matches!(
        bad_rev.validate(),
        Err(LocalePrefError::InvalidRevision { revision: 0 })
    ));

    let bad_locale = LocalePreferenceRecord::new("not_a_valid_locale!");
    assert!(matches!(
        bad_locale.normalize(),
        Err(LocalePrefError::InvalidLocale { .. })
    ));

    let self_fallback = LocalePreferenceRecord::new("en-US").with_fallback_chain(["en-US"]);
    assert!(matches!(
        self_fallback.validate(),
        Err(LocalePrefError::SelfFallbackLocale { .. })
    ));

    let dup_fallback = LocalePreferenceRecord::new("en-US").with_fallback_chain(["fr-FR", "fr-FR"]);
    assert!(matches!(
        dup_fallback.validate(),
        Err(LocalePrefError::DuplicateFallbackLocale { .. })
    ));

    let too_many_fallbacks: Vec<String> = (0..=MAX_CUSTOM_FALLBACK_LOCALES)
        .map(|idx| format!("en-{:03}", 100 + idx))
        .collect();
    let over_limit =
        LocalePreferenceRecord::new("zh-Hans-CN").with_fallback_chain(too_many_fallbacks);
    assert!(matches!(
        over_limit.normalize(),
        Err(LocalePrefError::FallbackChainTooLong { .. })
    ));

    let bad_line_height =
        LocalePreferenceRecord::new("en-US").with_typography(LocaleTypographyPreferences {
            line_height_percent: 300,
            ..LocaleTypographyPreferences::default()
        });
    assert!(matches!(
        bad_line_height.normalize(),
        Err(LocalePrefError::InvalidTypography { .. })
    ));

    let bad_tag = LocalePreferenceRecord::new("en-US").with_tags(["bad tag with space"]);
    assert!(matches!(
        bad_tag.normalize(),
        Err(LocalePrefError::InvalidMetadataField { .. })
    ));

    // JSON 未知字段与重复键拦截。
    let unknown_field_json = r#"{
  "schema_version": 1,
  "revision": 1,
  "primary_locale": "en-US",
  "unexpected_extra": true
}"#;
    assert!(matches!(
        parse_locale_pref_json_str(unknown_field_json, "unknown.json"),
        Err(LocalePrefError::JsonCodec { .. })
    ));

    let dup_key_json = r#"{
  "schema_version": 1,
  "schema_version": 1,
  "revision": 1,
  "primary_locale": "en-US"
}"#;
    assert!(matches!(
        parse_locale_pref_json_str(dup_key_json, "dup.json"),
        Err(LocalePrefError::JsonCodec { .. })
    ));
}

#[test]
fn optimistic_concurrency_blocks_drift_and_non_monotonic_revisions() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let store = LocalePrefStore::in_dir(temp_dir.path());

    // 文件不存在时，期望 Existing 必须被拦截且不创建任何磁盘文件。
    let v1 = sample_record_v1();
    assert!(matches!(
        store.save_atomic(&v1, &LocalePrefExpectedState::revision(1)),
        Err(LocalePrefError::MissingExpectedState { .. })
    ));
    assert!(!store.target_path().exists());
    assert!(!store.journal_path().exists());

    // 首次创建使用 Absent 成功落盘。
    let Ok(report_v1) = store.save_atomic(&v1, &LocalePrefExpectedState::absent()) else {
        panic!("initial Absent save should succeed");
    };
    assert_eq!(report_v1.previous_revision, None);
    assert_eq!(report_v1.target_revision, 1);

    // 已存在时再次使用 Absent 必须拦截。
    assert!(matches!(
        store.save_atomic(&v1, &LocalePrefExpectedState::absent()),
        Err(LocalePrefError::AlreadyExists {
            existing_revision: 1,
            ..
        })
    ));

    // 修订号不匹配拦截。
    let v2 = sample_record_v2();
    assert!(matches!(
        store.save_atomic(&v2, &LocalePrefExpectedState::revision(99)),
        Err(LocalePrefError::RevisionConflict {
            expected: 99,
            actual: 1
        })
    ));

    // 基线指纹漂移拦截。
    let wrong_digest = "0".repeat(64);
    assert!(matches!(
        store.save_atomic(
            &v2,
            &LocalePrefExpectedState::revision_and_digest(1, wrong_digest)
        ),
        Err(LocalePrefError::BaseDigestMismatch { .. })
    ));

    // 修订号未严格递增（1 -> 1）拦截。
    let non_monotonic = v2.clone().with_revision(1);
    assert!(matches!(
        store.save_atomic(
            &non_monotonic,
            &LocalePrefExpectedState::revision_and_digest(1, report_v1.target_digest_hex.clone())
        ),
        Err(LocalePrefError::NonMonotonicRevision {
            current: 1,
            proposed: 1
        })
    ));

    // 正确前置修订号与指纹，且修订号单调递增（1 -> 2）允许提交。
    let Ok(report_v2) = store.save_atomic(
        &v2,
        &LocalePrefExpectedState::revision_and_digest(1, report_v1.target_digest_hex.clone()),
    ) else {
        panic!("valid optimistic concurrency update v1 -> v2 must succeed");
    };
    assert_eq!(report_v2.previous_revision, Some(1));
    assert_eq!(
        report_v2.previous_digest_hex.as_deref(),
        Some(report_v1.target_digest_hex.as_str())
    );
    assert_eq!(report_v2.target_revision, 2);

    let Ok(Some(loaded)) = load_locale_pref_file(store.target_path()) else {
        panic!("reload after v2 commit failed");
    };
    assert_eq!(loaded, report_v2.record);
}

#[test]
fn fault_injection_rolls_back_atomically_across_all_points_and_recovers_idempotently() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let target_path = temp_dir.path().join("user.locale.pref.ron");
    let journal_path = locale_pref_journal_path_for(&target_path);

    let v1 = sample_record_v1();
    let v2 = sample_record_v2();

    // 1. 首次创建场景下注入故障：回滚后应保持目标文件不存在。
    let create_fault = save_locale_pref_atomic_with_fault(
        &target_path,
        &journal_path,
        &v1,
        &LocalePrefExpectedState::absent(),
        LocalePrefFaultInjection::AfterTargetWriteBeforeCommit,
    );
    assert!(matches!(
        create_fault,
        Err(LocalePrefError::RolledBack {
            restored_digest_hex: None,
            ..
        })
    ));
    assert!(!target_path.exists());

    // 2. 正常写入 v1。
    let Ok(r1) = save_locale_pref_atomic(&target_path, &v1, &LocalePrefExpectedState::absent())
    else {
        panic!("baseline v1 save failed");
    };
    let Ok(v1_disk_bytes) = fs::read(&target_path) else {
        panic!("read v1 bytes failed");
    };

    // 3. 依次验证三个自动回滚故障注入点：覆盖写入前、写入后提交前、提交后校验失败。
    for fault in [
        LocalePrefFaultInjection::BeforeTargetWrite,
        LocalePrefFaultInjection::AfterTargetWriteBeforeCommit,
        LocalePrefFaultInjection::PostCommitVerificationFailure,
    ] {
        let res = save_locale_pref_atomic_with_fault(
            &target_path,
            &journal_path,
            &v2,
            &LocalePrefExpectedState::revision_and_digest(1, r1.target_digest_hex.clone()),
            fault,
        );
        assert!(matches!(
            res,
            Err(LocalePrefError::RolledBack {
                restored_digest_hex: Some(ref restored),
                ..
            }) if restored == &r1.target_digest_hex
        ));

        let Ok(after_bytes) = fs::read(&target_path) else {
            panic!("target file must exist after rollback");
        };
        assert_eq!(after_bytes, v1_disk_bytes);

        let Ok(journal_raw) = fs::read(&journal_path) else {
            panic!("journal must exist after rollback");
        };
        let Ok(journal) = parse_locale_pref_journal_ron_bytes(&journal_raw, "rollback.journal")
        else {
            panic!("journal must parse cleanly after rollback");
        };
        assert_eq!(journal.state, LocalePrefJournalState::RolledBack);
        assert!(journal.failure_reason.is_some());
    }

    // 4. 模拟进程崩溃：目标文件被半写破坏，日志停留在 Prepared。
    let crash = save_locale_pref_atomic_with_fault(
        &target_path,
        &journal_path,
        &v2,
        &LocalePrefExpectedState::revision_and_digest(1, r1.target_digest_hex.clone()),
        LocalePrefFaultInjection::SimulateCrashAfterPartialWrite,
    );
    assert!(matches!(crash, Err(LocalePrefError::CrashSimulated { .. })));
    assert!(load_locale_pref_file(&target_path).is_err());

    let Ok(rec_a) = recover_locale_pref_from_journal(&journal_path) else {
        panic!("first crash recovery must succeed");
    };
    assert_eq!(rec_a.outcome, LocalePrefRecoveryOutcome::RestoredPrevious);
    assert_eq!(rec_a.verified_revision, Some(1));
    assert_eq!(
        rec_a.verified_digest_hex.as_deref(),
        Some(r1.target_digest_hex.as_str())
    );
    assert_eq!(fs::read(&target_path).ok(), Some(v1_disk_bytes.clone()));

    // 5. 重复调用崩溃恢复保持幂等。
    let Ok(rec_b) = recover_locale_pref_from_journal(&journal_path) else {
        panic!("idempotent recovery must succeed");
    };
    assert_eq!(rec_b, rec_a);

    // 6. 恢复后正常提交 v2，随后调用恢复应报告 AlreadyCommitted。
    let Ok(r2) = save_locale_pref_atomic(
        &target_path,
        &v2,
        &LocalePrefExpectedState::revision_and_digest(1, r1.target_digest_hex.clone()),
    ) else {
        panic!("v2 commit after recovery failed");
    };
    let Ok(rec_committed) = recover_locale_pref_from_journal(&journal_path) else {
        panic!("recovery on committed journal must succeed");
    };
    assert_eq!(
        rec_committed.outcome,
        LocalePrefRecoveryOutcome::AlreadyCommitted
    );
    assert_eq!(rec_committed.verified_revision, Some(2));
    assert_eq!(
        rec_committed.verified_digest_hex.as_deref(),
        Some(r2.target_digest_hex.as_str())
    );
}

#[test]
fn canonical_ron_json_and_buffer_reuse_are_byte_identical_across_input_orderings() {
    let rec_order_a = LocalePreferenceRecord::new("zh-hans-cn")
        .with_revision(5)
        .with_fallback_chain(["en-us", "ZH-HANS-CN", "EN-US", "ja-jp", "fr-fr"])
        .with_typography(LocaleTypographyPreferences {
            preferred_font_family: Some(String::from("Inter \"UI\" \\ CJK")),
            font_scale_percent: 120,
            line_height_percent: 145,
            letter_spacing_milli_em: -35,
            layout_direction: LocaleLayoutDirectionPreference::RightToLeft,
            font_weight: LocaleFontWeightPreference::Bold,
            tabular_numerals: true,
            enable_ligatures: false,
            enable_script_fallback: true,
        })
        .with_tags(["z-tag", "a-tag", "m-tag"])
        .with_updated_by("migrator\\v1");

    let rec_order_b = LocalePreferenceRecord::new("ZH-HANS-CN")
        .with_revision(5)
        .with_fallback_chain(["EN-US", "JA-JP", "FR-FR", "ja-JP"])
        .with_typography(rec_order_a.typography.clone())
        .with_tags(["m-tag", "z-tag", "a-tag"])
        .with_updated_by("migrator\\v1");

    let Ok(ron_a) = to_canonical_locale_pref_ron(&rec_order_a) else {
        panic!("ron_a failed");
    };
    let Ok(ron_b) = to_canonical_locale_pref_ron(&rec_order_b) else {
        panic!("ron_b failed");
    };
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));
    assert!(ron_a.ends_with('\n'));

    let Ok(json_a) = to_canonical_locale_pref_json(&rec_order_a) else {
        panic!("json_a failed");
    };
    let Ok(json_b) = to_canonical_locale_pref_json(&rec_order_b) else {
        panic!("json_b failed");
    };
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.ends_with('\n'));

    assert_eq!(
        compute_locale_pref_digest(&rec_order_a),
        compute_locale_pref_digest(&rec_order_b)
    );
    assert_eq!(
        compute_locale_pref_digest_hex(&rec_order_a),
        compute_locale_pref_digest_hex(&rec_order_b)
    );

    // 复用脏缓冲区必须与新分配输出逐字节一致。
    let mut ron_buf = String::from("garbage-ron-data\r\n12345");
    assert!(to_canonical_locale_pref_ron_into(&rec_order_a, &mut ron_buf).is_ok());
    assert_eq!(ron_buf, ron_a);
    assert!(to_canonical_locale_pref_ron_into(&rec_order_b, &mut ron_buf).is_ok());
    assert_eq!(ron_buf, ron_b);

    let mut json_buf = String::from("garbage-json-data\r\n67890");
    assert!(to_canonical_locale_pref_json_into(&rec_order_a, &mut json_buf).is_ok());
    assert_eq!(json_buf, json_a);
    assert!(to_canonical_locale_pref_json_into(&rec_order_b, &mut json_buf).is_ok());
    assert_eq!(json_buf, json_b);

    // CRLF 输入往返解析后仍能无损还原并与规范输出逐字节一致。
    let Ok(from_ron_crlf) =
        parse_locale_pref_ron_str(&ron_a.replace('\n', "\r\n"), "pref_crlf.ron")
    else {
        panic!("parse_locale_pref_ron_str CRLF failed");
    };
    let Ok(from_ron_bytes) = parse_locale_pref_ron_bytes(ron_a.as_bytes(), "pref.ron") else {
        panic!("parse_locale_pref_ron_bytes failed");
    };
    let Ok(from_json_bytes) = parse_locale_pref_json_bytes(json_a.as_bytes(), "pref.json") else {
        panic!("parse_locale_pref_json_bytes failed");
    };
    assert_eq!(from_ron_crlf, from_ron_bytes);
    assert_eq!(from_ron_bytes, from_json_bytes);

    // 回滚日志的 RON / JSON 往返与缓冲复用一致性。
    let Ok(digest_hex) = compute_locale_pref_digest_hex(&rec_order_a) else {
        panic!("digest failed");
    };
    let journal = LocalePrefRollbackJournal {
        schema_version: LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
        state: LocalePrefJournalState::Prepared,
        target_path: String::from("/tmp/locale_preferences.ron"),
        had_previous_file: true,
        previous_revision: Some(5),
        previous_digest_hex: Some(digest_hex.clone()),
        target_revision: 6,
        target_digest_hex: digest_hex,
        backup_content: Some(ron_a),
        failure_reason: None,
    };

    let Ok(j_ron) = to_canonical_locale_pref_journal_ron(&journal) else {
        panic!("journal ron failed");
    };
    let Ok(j_json) = to_canonical_locale_pref_journal_json(&journal) else {
        panic!("journal json failed");
    };
    assert!(!j_ron.contains("\r\n") && j_ron.ends_with('\n'));
    assert!(!j_json.contains("\r\n") && j_json.ends_with('\n'));

    let mut j_ron_buf = String::from("dirty-journal-ron");
    assert!(to_canonical_locale_pref_journal_ron_into(&journal, &mut j_ron_buf).is_ok());
    assert_eq!(j_ron_buf, j_ron);

    let mut j_json_buf = String::from("dirty-journal-json");
    assert!(to_canonical_locale_pref_journal_json_into(&journal, &mut j_json_buf).is_ok());
    assert_eq!(j_json_buf, j_json);

    let Ok(j_from_ron) = parse_locale_pref_journal_ron_str(&j_ron, "journal.ron") else {
        panic!("parse journal ron failed");
    };
    let Ok(j_from_json) = parse_locale_pref_journal_json_str(&j_json, "journal.json") else {
        panic!("parse journal json failed");
    };
    let Ok(j_from_json_bytes) =
        parse_locale_pref_journal_json_bytes(j_json.as_bytes(), "journal_bytes.json")
    else {
        panic!("parse journal json bytes failed");
    };
    assert_eq!(j_from_ron, journal);
    assert_eq!(j_from_json, journal);
    assert_eq!(j_from_json_bytes, journal);
}

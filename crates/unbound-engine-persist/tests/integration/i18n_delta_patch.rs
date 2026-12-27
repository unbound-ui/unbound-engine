use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    LOC_DELTA_PATCH_FILE_EXTENSION, LOC_DELTA_PATCH_SCHEMA_VERSION, LOC_ROLLBACK_JOURNAL_EXTENSION,
    LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION, LocDeltaOp, LocDeltaPatchError, LocEntryModification,
    LocOptionalFieldDelta, LocPatchFaultInjection, LocRollbackJournal, LocRollbackJournalState,
    LocRollbackRecoveryOutcome, LocRonBundle, LocRonEntry, LocRonMetadata, apply_loc_delta_patch,
    apply_loc_delta_patch_atomic, apply_loc_delta_patch_atomic_with_fault,
    atomic_write_loc_ron_file, compute_loc_delta_patch, compute_loc_delta_patch_digest,
    compute_loc_delta_patch_digest_hex, compute_loc_ron_digest_hex,
    parse_loc_delta_patch_json_bytes, parse_loc_delta_patch_json_str,
    parse_loc_delta_patch_ron_bytes, parse_loc_delta_patch_ron_str,
    parse_loc_rollback_journal_ron_str, parse_loc_ron_bytes, recover_loc_bundle_from_journal,
    rollback_journal_path_for, to_canonical_loc_delta_patch_json,
    to_canonical_loc_delta_patch_json_into, to_canonical_loc_delta_patch_ron,
    to_canonical_loc_delta_patch_ron_into, to_canonical_loc_rollback_journal_json,
    to_canonical_loc_rollback_journal_json_into, to_canonical_loc_rollback_journal_ron,
    to_canonical_loc_rollback_journal_ron_into, validate_loc_delta_patch_against_base,
};

fn build_v1_bundle() -> LocRonBundle {
    let mut bundle = LocRonBundle::new("en-US");
    bundle.metadata = LocRonMetadata {
        domain: Some(String::from("narrative")),
        author: Some(String::from("core-loc")),
        fallback_locale: Some(String::from("en")),
        revision: 1,
        tags: ["base", "chapter1"].into_iter().map(String::from).collect(),
    };
    bundle.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome, {player}!")
            .with_variant("formal", "Greetings, traveler {player}.")
            .with_variant("casual", "Hey {player}!")
            .with_context("Tavern opening"),
    );
    bundle.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Collect {count} herbs")
            .with_plural("zero", "No herbs remaining")
            .with_plural("one", "Collect 1 herb")
            .with_plural("other", "Collect {count} herbs")
            .with_context("Side quest"),
    );
    bundle.insert_entry(
        "ui.legacy.hint",
        LocRonEntry::new("Press F1 for legacy help"),
    );
    bundle
}

fn build_v2_bundle() -> LocRonBundle {
    let mut bundle = LocRonBundle::new("en-US");
    bundle.metadata = LocRonMetadata {
        domain: Some(String::from("narrative")),
        author: Some(String::from("core-loc-v2")),
        fallback_locale: None,
        revision: 2,
        tags: ["base", "chapter2"].into_iter().map(String::from).collect(),
    };
    bundle.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome back, {player}!")
            .with_variant("formal", "Greetings, traveler {player}.")
            .with_variant("gamepad", "Press A to greet {player}")
            .with_context("Updated tavern opening"),
    );
    bundle.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Gather {count} wild herbs")
            .with_plural("one", "Gather 1 wild herb")
            .with_plural("other", "Gather {count} wild herbs")
            .with_plural("few", "Gather a few wild herbs"),
    );
    bundle.insert_entry(
        "ui.common.save",
        LocRonEntry::new("Save Progress\n\"Quick\" \\Slot\\")
            .with_variant("gamepad", "Press X to Save")
            .with_context("Pause menu"),
    );
    bundle
}

#[test]
fn delta_patch_generation_and_lossless_roundtrip_apply_ron_and_json() {
    assert_eq!(LOC_DELTA_PATCH_SCHEMA_VERSION, 1);
    assert_eq!(LOC_DELTA_PATCH_FILE_EXTENSION, ".loc.patch.ron");
    assert_eq!(LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION, 1);
    assert_eq!(LOC_ROLLBACK_JOURNAL_EXTENSION, ".loc.rollback.ron");

    let v1 = build_v1_bundle();
    let v2 = build_v2_bundle();

    let Ok(patch) = compute_loc_delta_patch(&v1, &v2) else {
        panic!("compute_loc_delta_patch failed");
    };
    assert!(!patch.is_empty());
    assert_eq!(patch.added_count(), 1);
    assert_eq!(patch.modified_count(), 2);
    assert_eq!(patch.removed_count(), 1);

    let Ok(ron_text) = to_canonical_loc_delta_patch_ron(&patch) else {
        panic!("to_canonical_loc_delta_patch_ron failed");
    };
    let Ok(json_text) = to_canonical_loc_delta_patch_json(&patch) else {
        panic!("to_canonical_loc_delta_patch_json failed");
    };
    assert!(!ron_text.contains("\r\n"));
    assert!(ron_text.ends_with('\n'));
    assert!(!json_text.contains("\r\n"));
    assert!(json_text.ends_with('\n'));

    let Ok(patch_from_ron) = parse_loc_delta_patch_ron_bytes(ron_text.as_bytes(), "v1_to_v2.ron")
    else {
        panic!("parse_loc_delta_patch_ron_bytes failed");
    };
    let Ok(patch_from_json) =
        parse_loc_delta_patch_json_bytes(json_text.as_bytes(), "v1_to_v2.json")
    else {
        panic!("parse_loc_delta_patch_json_bytes failed");
    };
    let Ok(patch_from_ron_str) =
        parse_loc_delta_patch_ron_str(&ron_text.replace('\n', "\r\n"), "v1_to_v2_crlf.ron")
    else {
        panic!("parse_loc_delta_patch_ron_str failed");
    };
    assert_eq!(patch_from_ron, patch);
    assert_eq!(patch_from_ron_str, patch);
    assert_eq!(patch_from_json, patch);

    let Ok(applied_from_ron) = apply_loc_delta_patch(&v1, &patch_from_ron) else {
        panic!("apply_loc_delta_patch from RON failed");
    };
    let Ok(applied_from_json) = apply_loc_delta_patch(&v1, &patch_from_json) else {
        panic!("apply_loc_delta_patch from JSON failed");
    };
    assert_eq!(applied_from_ron, v2);
    assert_eq!(applied_from_json, v2);
    assert_eq!(
        compute_loc_ron_digest_hex(&applied_from_ron),
        compute_loc_ron_digest_hex(&v2)
    );

    // 相同版本生成的差分补丁为空且可无损应用。
    let Ok(noop_patch) = compute_loc_delta_patch(&v2, &v2) else {
        panic!("noop patch failed");
    };
    assert!(noop_patch.is_empty());
    let Ok(noop_applied) = apply_loc_delta_patch(&v2, &noop_patch) else {
        panic!("noop apply failed");
    };
    assert_eq!(noop_applied, v2);
}

#[test]
fn prevalidation_blocks_base_digest_drift_invalid_keys_and_conflicts() {
    let v1 = build_v1_bundle();
    let v2 = build_v2_bundle();
    let Ok(patch) = compute_loc_delta_patch(&v1, &v2) else {
        panic!("compute_loc_delta_patch failed");
    };

    // 1. 基线指纹漂移拦截
    let mut drifted = v1.clone();
    drifted.insert_entry("ui.legacy.hint", LocRonEntry::new("Drifted text"));
    let err = validate_loc_delta_patch_against_base(&drifted, &patch);
    assert!(matches!(
        err,
        Err(LocDeltaPatchError::BaseDigestMismatch { .. })
    ));

    // 2. 语言标签不匹配拦截
    let mut wrong_locale = v1.clone();
    wrong_locale.locale = String::from("fr-FR");
    assert!(matches!(
        validate_loc_delta_patch_against_base(&wrong_locale, &patch),
        Err(LocDeltaPatchError::LocaleMismatch { .. })
    ));

    // 3. 非法空键拦截
    let mut empty_key_patch = patch.clone();
    empty_key_patch.operations.push(LocDeltaOp::Add {
        key: String::new(),
        entry: LocRonEntry::new("bad"),
    });
    assert!(matches!(
        empty_key_patch.validate(),
        Err(LocDeltaPatchError::InvalidEntryKey { .. })
    ));

    // 4. 同键重复操作冲突拦截
    let mut duplicate_key_patch = patch.clone();
    duplicate_key_patch.operations.push(LocDeltaOp::Remove {
        key: String::from("ui.legacy.hint"),
    });
    assert!(matches!(
        duplicate_key_patch.validate(),
        Err(LocDeltaPatchError::ConflictingOperation { .. })
    ));

    // 5. Add 已存在键 / Remove 不存在键冲突拦截（构造基线摘要匹配但操作冲突的补丁）
    let mut add_existing = patch.clone();
    add_existing.operations = vec![LocDeltaOp::Add {
        key: String::from("ui.legacy.hint"),
        entry: LocRonEntry::new("duplicate"),
    }];
    assert!(matches!(
        validate_loc_delta_patch_against_base(&v1, &add_existing),
        Err(LocDeltaPatchError::ConflictingOperation { .. })
    ));

    let mut remove_missing = patch.clone();
    remove_missing.operations = vec![LocDeltaOp::Remove {
        key: String::from("nonexistent.key"),
    }];
    assert!(matches!(
        validate_loc_delta_patch_against_base(&v1, &remove_missing),
        Err(LocDeltaPatchError::ConflictingOperation { .. })
    ));

    // 6. 空修改操作与变体冲突拦截
    let mut empty_modify = patch.clone();
    empty_modify.operations = vec![LocDeltaOp::Modify {
        key: String::from("ui.legacy.hint"),
        changes: LocEntryModification::default(),
    }];
    assert!(matches!(
        empty_modify.validate(),
        Err(LocDeltaPatchError::ConflictingOperation { .. })
    ));

    let mut variant_conflict = patch.clone();
    variant_conflict.operations = vec![LocDeltaOp::Modify {
        key: String::from("dialogue.intro.greeting"),
        changes: LocEntryModification {
            text: None,
            context: Some(LocOptionalFieldDelta::Clear),
            upsert_plurals: BTreeMap::new(),
            remove_plurals: BTreeSet::new(),
            upsert_variants: [(String::from("formal"), String::from("Hi"))]
                .into_iter()
                .collect(),
            remove_variants: [String::from("formal")].into_iter().collect(),
        },
    }];
    assert!(matches!(
        variant_conflict.validate(),
        Err(LocDeltaPatchError::ConflictingOperation { .. })
    ));

    // 7. JSON 未知字段与重复键严格拒绝
    let bad_json = r#"{"schema_version": 1, "unknown_field": true}"#;
    assert!(matches!(
        parse_loc_delta_patch_json_str(bad_json, "bad.json"),
        Err(LocDeltaPatchError::JsonCodec { .. })
    ));
}

#[test]
fn fault_injection_atomic_rollback_and_crash_recovery_preserve_original_bundle() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let target_path = tmp.path().join("en-US.loc.ron");
    let journal_path = rollback_journal_path_for(&target_path);

    let v1 = build_v1_bundle();
    let v2 = build_v2_bundle();
    let Ok(v1_digest) = compute_loc_ron_digest_hex(&v1) else {
        panic!("v1 digest failed");
    };
    let Ok(v2_digest) = compute_loc_ron_digest_hex(&v2) else {
        panic!("v2 digest failed");
    };
    assert!(atomic_write_loc_ron_file(&target_path, &v1).is_ok());
    let Ok(original_bytes) = fs::read(&target_path) else {
        panic!("read original target failed");
    };

    let Ok(patch) = compute_loc_delta_patch(&v1, &v2) else {
        panic!("compute_loc_delta_patch failed");
    };

    // 依次验证 3 个故障注入点：全部自动回滚并保持磁盘原包逐字节完整。
    for fault in [
        LocPatchFaultInjection::BeforeTargetWrite,
        LocPatchFaultInjection::AfterTargetWriteBeforeCommit,
        LocPatchFaultInjection::PostWriteVerificationFailure,
    ] {
        let err =
            apply_loc_delta_patch_atomic_with_fault(&target_path, &patch, &journal_path, fault);
        assert!(matches!(
            err,
            Err(LocDeltaPatchError::RolledBack {
                ref restored_digest_hex,
                ..
            }) if restored_digest_hex == &v1_digest
        ));

        let Ok(current_bytes) = fs::read(&target_path) else {
            panic!("read target after fault rollback failed");
        };
        assert_eq!(current_bytes, original_bytes);

        let Ok(journal_text) = fs::read_to_string(&journal_path) else {
            panic!("read journal after rollback failed");
        };
        let Ok(journal) = parse_loc_rollback_journal_ron_str(&journal_text, "journal.ron") else {
            panic!("parse journal after rollback failed");
        };
        assert_eq!(journal.state, LocRollbackJournalState::RolledBack);
        assert!(journal.failure_reason.is_some());
    }

    // 模拟进程在 Prepared 状态崩溃且目标文件受损，验证显式崩溃恢复无损还原。
    let Ok(patch_digest) = compute_loc_delta_patch_digest_hex(&patch) else {
        panic!("patch digest failed");
    };
    let Ok(original_text) = String::from_utf8(original_bytes.clone()) else {
        panic!("original bytes not utf8");
    };
    let prepared_journal = LocRollbackJournal {
        schema_version: LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION,
        state: LocRollbackJournalState::Prepared,
        locale: String::from("en-US"),
        target_path: target_path.display().to_string(),
        base_digest_hex: v1_digest.clone(),
        target_digest_hex: v2_digest.clone(),
        patch_digest_hex: patch_digest,
        backup_content: original_text,
        failure_reason: None,
    };
    let Ok(prepared_ron) = to_canonical_loc_rollback_journal_ron(&prepared_journal) else {
        panic!("encode prepared journal failed");
    };
    assert!(fs::write(&journal_path, prepared_ron).is_ok());
    assert!(fs::write(&target_path, b"corrupted-half-write-crash").is_ok());

    let Ok(recovery) = recover_loc_bundle_from_journal(&journal_path) else {
        panic!("recover_loc_bundle_from_journal failed");
    };
    assert_eq!(recovery.outcome, LocRollbackRecoveryOutcome::Restored);
    assert_eq!(recovery.verified_digest_hex, v1_digest);
    let Ok(recovered_bytes) = fs::read(&target_path) else {
        panic!("read recovered target failed");
    };
    assert_eq!(recovered_bytes, original_bytes);

    // 正常原子提交成功，且再次调用恢复识别为 AlreadyCommitted。
    let Ok(commit_report) = apply_loc_delta_patch_atomic(&target_path, &patch) else {
        panic!("apply_loc_delta_patch_atomic failed");
    };
    assert_eq!(commit_report.base_digest_hex, v1_digest);
    assert_eq!(commit_report.target_digest_hex, v2_digest);
    assert_eq!(commit_report.applied_operations, 4);

    let Ok(disk_bytes) = fs::read(&target_path) else {
        panic!("read committed target failed");
    };
    let Ok(disk_bundle) = parse_loc_ron_bytes(&disk_bytes, "committed.loc.ron") else {
        panic!("parse committed target failed");
    };
    assert_eq!(disk_bundle, v2);

    let Ok(already_done) = recover_loc_bundle_from_journal(&journal_path) else {
        panic!("recover on committed journal failed");
    };
    assert_eq!(
        already_done.outcome,
        LocRollbackRecoveryOutcome::AlreadyCommitted
    );
    assert_eq!(already_done.verified_digest_hex, v2_digest);
}

#[test]
fn cross_input_order_and_buffer_reuse_exports_are_byte_identical() {
    let v1_forward = build_v1_bundle();
    let v2_forward = build_v2_bundle();

    // 以逆序插入词条、复数、变体与标签构造等价语言包。
    let mut v2_reverse = LocRonBundle::new("en-US");
    v2_reverse.metadata = LocRonMetadata {
        domain: Some(String::from("narrative")),
        author: Some(String::from("core-loc-v2")),
        fallback_locale: None,
        revision: 2,
        tags: ["chapter2", "base"].into_iter().map(String::from).collect(),
    };
    v2_reverse.insert_entry(
        "ui.common.save",
        LocRonEntry::new("Save Progress\n\"Quick\" \\Slot\\")
            .with_variant("gamepad", "Press X to Save")
            .with_context("Pause menu"),
    );
    v2_reverse.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Gather {count} wild herbs")
            .with_plural("few", "Gather a few wild herbs")
            .with_plural("other", "Gather {count} wild herbs")
            .with_plural("one", "Gather 1 wild herb"),
    );
    v2_reverse.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome back, {player}!")
            .with_variant("gamepad", "Press A to greet {player}")
            .with_variant("formal", "Greetings, traveler {player}.")
            .with_context("Updated tavern opening"),
    );

    let Ok(patch_forward) = compute_loc_delta_patch(&v1_forward, &v2_forward) else {
        panic!("patch_forward failed");
    };
    let Ok(mut patch_reordered) = compute_loc_delta_patch(&v1_forward, &v2_reverse) else {
        panic!("patch_reordered failed");
    };
    patch_reordered.operations.reverse();

    let Ok(ron_fresh) = to_canonical_loc_delta_patch_ron(&patch_forward) else {
        panic!("ron_fresh failed");
    };
    let Ok(json_fresh) = to_canonical_loc_delta_patch_json(&patch_forward) else {
        panic!("json_fresh failed");
    };
    let Ok(digest_forward) = compute_loc_delta_patch_digest(&patch_forward) else {
        panic!("digest_forward failed");
    };
    let Ok(digest_reordered) = compute_loc_delta_patch_digest(&patch_reordered) else {
        panic!("digest_reordered failed");
    };
    assert_eq!(digest_forward, digest_reordered);

    let mut ron_buf = String::from("dirty-prefix-ron\r\n");
    let mut json_buf = String::from("dirty-prefix-json\r\n");
    for _ in 0..3 {
        assert!(to_canonical_loc_delta_patch_ron_into(&patch_reordered, &mut ron_buf).is_ok());
        assert!(to_canonical_loc_delta_patch_json_into(&patch_reordered, &mut json_buf).is_ok());
        assert_eq!(ron_buf.as_bytes(), ron_fresh.as_bytes());
        assert_eq!(json_buf.as_bytes(), json_fresh.as_bytes());
    }

    // 校验回滚日志的规范 RON/JSON 与复用缓冲导出逐字节一致。
    let Ok(backup_ron) = v1_forward.to_canonical_ron() else {
        panic!("backup_ron failed");
    };
    let journal = LocRollbackJournal {
        schema_version: LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION,
        state: LocRollbackJournalState::Committed,
        locale: String::from("en-US"),
        target_path: String::from("en-US.loc.ron"),
        base_digest_hex: patch_forward.base_digest_hex.clone(),
        target_digest_hex: patch_forward.target_digest_hex.clone(),
        patch_digest_hex: patch_forward
            .compute_digest_hex()
            .unwrap_or_else(|err| panic!("patch digest hex failed: {err}")),
        backup_content: backup_ron,
        failure_reason: None,
    };
    let Ok(j_ron_fresh) = to_canonical_loc_rollback_journal_ron(&journal) else {
        panic!("j_ron_fresh failed");
    };
    let Ok(j_json_fresh) = to_canonical_loc_rollback_journal_json(&journal) else {
        panic!("j_json_fresh failed");
    };
    assert!(!j_ron_fresh.contains("\r\n"));
    assert!(!j_json_fresh.contains("\r\n"));

    let mut j_ron_buf = String::from("stale-journal-ron");
    let mut j_json_buf = String::from("stale-journal-json");
    assert!(to_canonical_loc_rollback_journal_ron_into(&journal, &mut j_ron_buf).is_ok());
    assert!(to_canonical_loc_rollback_journal_json_into(&journal, &mut j_json_buf).is_ok());
    assert_eq!(j_ron_buf.as_bytes(), j_ron_fresh.as_bytes());
    assert_eq!(j_json_buf.as_bytes(), j_json_fresh.as_bytes());
}

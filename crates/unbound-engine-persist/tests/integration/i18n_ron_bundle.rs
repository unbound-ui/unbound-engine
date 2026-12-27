use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::i18n_ron_bundle;
use unbound_engine_persist::{
    LOC_RON_FILE_EXTENSION, LOC_RON_SCHEMA_VERSION, LocConflictResolution, LocEntryDiffKind,
    LocMergePolicy, LocOverlayConflictKind, LocRonBundle, LocRonEntry, LocRonError, LocRonMetadata,
    LocRonReloadOutcome, LocRonStore, atomic_write_loc_ron_file, compute_content_digest,
    compute_loc_ron_digest, compute_loc_ron_digest_hex, diff_loc_bundles, is_valid_bcp47_locale,
    merge_loc_overlay, parse_loc_ron_bytes, parse_loc_ron_str, to_canonical_loc_ron,
    to_canonical_loc_ron_into, validate_bcp47_locale,
};

fn build_base_en_bundle() -> LocRonBundle {
    let mut bundle = LocRonBundle::new("en-US");
    bundle.metadata = LocRonMetadata {
        domain: Some(String::from("narrative")),
        author: Some(String::from("core-loc")),
        fallback_locale: Some(String::from("en")),
        revision: 1,
        tags: ["base", "dialogue"].into_iter().map(String::from).collect(),
    };
    bundle.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome, {player}!")
            .with_variant("formal", "Greetings, traveler {player}.")
            .with_context("Opening tavern line"),
    );
    bundle.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Collect {count} herbs")
            .with_plural("zero", "No herbs remaining")
            .with_plural("one", "Collect 1 herb")
            .with_plural("other", "Collect {count} herbs")
            .with_context("Side quest tracker"),
    );
    bundle.insert_entry(
        "ui.common.confirm",
        LocRonEntry::new("Confirm").with_variant("gamepad", "Press A to Confirm"),
    );
    bundle
}

#[test]
fn loc_ron_parse_validation_rejects_malformed_inputs_without_panic() {
    assert_eq!(LOC_RON_FILE_EXTENSION, ".loc.ron");
    assert_eq!(LOC_RON_SCHEMA_VERSION, 1);

    let Ok(normalized) = validate_bcp47_locale("zh-HANS-cn", "locale") else {
        panic!("zh-HANS-cn must normalize cleanly");
    };
    assert_eq!(normalized, "zh-Hans-CN");
    assert!(is_valid_bcp47_locale("ja-JP"));
    assert!(is_valid_bcp47_locale("pt-BR"));
    assert!(is_valid_bcp47_locale("sr-Latn-RS"));
    assert!(!is_valid_bcp47_locale("en_US"));
    assert!(!is_valid_bcp47_locale("123-US"));

    let unknown_field = r#"(
        schema_version: 1,
        locale: "en-US",
        unknown_key: true,
        entries: {},
    )"#;
    assert!(matches!(
        parse_loc_ron_str(unknown_field, "unknown_field.loc.ron"),
        Err(LocRonError::RonDecode { .. })
    ));

    let unknown_entry_field = r#"(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "ui.ok": (
                text: "OK",
                bogus: 42,
            ),
        },
    )"#;
    assert!(matches!(
        parse_loc_ron_str(unknown_entry_field, "unknown_entry_field.loc.ron"),
        Err(LocRonError::RonDecode { .. })
    ));

    let bad_schema = "(schema_version: 99, locale: \"en-US\", entries: {})";
    assert!(matches!(
        parse_loc_ron_str(bad_schema, "bad_schema.loc.ron"),
        Err(LocRonError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1
        })
    ));

    let bad_locale = "(schema_version: 1, locale: \"not_a_locale\", entries: {})";
    assert!(matches!(
        parse_loc_ron_str(bad_locale, "bad_locale.loc.ron"),
        Err(LocRonError::InvalidLocale { .. })
    ));

    let bad_fallback = r#"(
        schema_version: 1,
        locale: "en-US",
        metadata: (fallback_locale: Some("en-us")),
        entries: {},
    )"#;
    assert!(matches!(
        parse_loc_ron_str(bad_fallback, "self_fallback.loc.ron"),
        Err(LocRonError::SelfFallbackLocale { .. })
    ));

    let bad_entry_key = r#"(
        schema_version: 1,
        locale: "en-US",
        entries: { "invalid key with space": (text: "hi") },
    )"#;
    assert!(matches!(
        parse_loc_ron_str(bad_entry_key, "bad_key.loc.ron"),
        Err(LocRonError::InvalidEntryKey { .. })
    ));

    let bad_plural = r#"(
        schema_version: 1,
        locale: "en-US",
        entries: { "k": (text: "v", plurals: { "dozen": "12" }) },
    )"#;
    assert!(matches!(
        parse_loc_ron_str(bad_plural, "bad_plural.loc.ron"),
        Err(LocRonError::InvalidPluralForm { .. })
    ));

    let bad_variant = r#"(
        schema_version: 1,
        locale: "en-US",
        entries: { "k": (text: "v", variants: { "bad variant!": "x" }) },
    )"#;
    assert!(matches!(
        parse_loc_ron_str(bad_variant, "bad_variant.loc.ron"),
        Err(LocRonError::InvalidVariantKey { .. })
    ));

    let bad_utf8 = [0xff_u8, 0xfe_u8, 0x28_u8];
    assert!(matches!(
        parse_loc_ron_bytes(&bad_utf8, "bad_utf8.loc.ron"),
        Err(LocRonError::InvalidUtf8 { .. })
    ));

    let deep_ron = format!("{}{}", "(".repeat(200), ")".repeat(200));
    assert!(matches!(
        parse_loc_ron_str(&deep_ron, "deep.loc.ron"),
        Err(LocRonError::NestingDepthExceeded { .. })
    ));
}

#[test]
fn canonical_serialization_roundtrip_order_invariance_and_domain_digest() {
    let bundle_forward = build_base_en_bundle();

    let mut bundle_reverse = LocRonBundle::new("en-US");
    bundle_reverse.metadata = LocRonMetadata {
        domain: Some(String::from("narrative")),
        author: Some(String::from("core-loc")),
        fallback_locale: Some(String::from("en")),
        revision: 1,
        tags: ["dialogue", "base"].into_iter().map(String::from).collect(),
    };
    bundle_reverse.insert_entry(
        "ui.common.confirm",
        LocRonEntry::new("Confirm").with_variant("gamepad", "Press A to Confirm"),
    );
    bundle_reverse.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Collect {count} herbs")
            .with_plural("other", "Collect {count} herbs")
            .with_plural("one", "Collect 1 herb")
            .with_plural("zero", "No herbs remaining")
            .with_context("Side quest tracker"),
    );
    bundle_reverse.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome, {player}!")
            .with_variant("formal", "Greetings, traveler {player}.")
            .with_context("Opening tavern line"),
    );

    let Ok(ron_a) = to_canonical_loc_ron(&bundle_forward) else {
        panic!("encode forward failed");
    };
    let Ok(ron_b) = i18n_ron_bundle::to_canonical_ron(&bundle_reverse) else {
        panic!("encode reverse failed");
    };
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains("\r\n"));
    assert!(ron_a.ends_with('\n'));

    let mut reused = String::from("garbage-from-previous-call\r\n");
    assert!(to_canonical_loc_ron_into(&bundle_reverse, &mut reused).is_ok());
    assert_eq!(reused, ron_a);

    let crlf_input = ron_a.replace('\n', "\r\n");
    let Ok(reparsed) = parse_loc_ron_str(&crlf_input, "crlf.loc.ron") else {
        panic!("reparse CRLF input failed");
    };
    assert_eq!(reparsed, bundle_forward);

    let Ok(digest_forward) = compute_loc_ron_digest(&bundle_forward) else {
        panic!("digest forward failed");
    };
    let Ok(digest_reparsed) = i18n_ron_bundle::compute_digest(&reparsed) else {
        panic!("digest reparsed failed");
    };
    assert_eq!(digest_forward, digest_reparsed);

    let raw_digest = compute_content_digest(ron_a.as_bytes());
    assert_ne!(digest_forward, raw_digest);

    let Ok(hex) = compute_loc_ron_digest_hex(&bundle_forward) else {
        panic!("digest hex failed");
    };
    assert_eq!(hex.len(), 64);
}

#[test]
fn diff_and_overlay_merge_audit_conflicts_deterministically() {
    let base = build_base_en_bundle();

    let mut overlay = LocRonBundle::new("en-us");
    overlay.metadata.revision = 4;
    overlay.metadata.tags.insert(String::from("mod_hd"));
    overlay.insert_entry(
        "dialogue.intro.greeting",
        LocRonEntry::new("Welcome back, {player}!")
            .with_variant("formal", "Hail, traveler {player}.")
            .with_variant("casual", "Hey {player}!"),
    );
    overlay.insert_entry(
        "quest.collect.herbs",
        LocRonEntry::new("Collect {count} herbs")
            .with_plural("one", "Gather 1 herb")
            .with_plural("few", "Gather {count} herbs"),
    );
    overlay.insert_entry("mod.extra.tip", LocRonEntry::new("Watch the frost."));

    let Ok(merged_overlay_wins) = merge_loc_overlay(&base, &overlay, LocMergePolicy::OverlayWins)
    else {
        panic!("merge OverlayWins failed");
    };
    assert_eq!(merged_overlay_wins.report.locale, "en-US");
    assert_eq!(merged_overlay_wins.report.added_entries, 1);
    assert_eq!(merged_overlay_wins.report.updated_entries, 2);
    assert_eq!(merged_overlay_wins.report.unchanged_entries, 1);
    assert_eq!(merged_overlay_wins.report.conflict_count, 3);
    assert_eq!(
        merged_overlay_wins.merged.entries["dialogue.intro.greeting"].text,
        "Welcome back, {player}!"
    );
    assert_eq!(
        merged_overlay_wins.merged.entries["dialogue.intro.greeting"].variants["casual"],
        "Hey {player}!"
    );
    assert_eq!(
        merged_overlay_wins.merged.entries["quest.collect.herbs"].plurals["one"],
        "Gather 1 herb"
    );
    assert_eq!(
        merged_overlay_wins.merged.entries["quest.collect.herbs"].plurals["few"],
        "Gather {count} herbs"
    );
    assert!(
        merged_overlay_wins
            .report
            .conflicts
            .iter()
            .all(|c| c.resolution == LocConflictResolution::AppliedOverlay)
    );
    assert!(merged_overlay_wins.report.conflicts.iter().any(|c| c.kind
        == LocOverlayConflictKind::Variant
        && c.subkey.as_deref() == Some("formal")));

    let Ok(merged_base_wins) = merge_loc_overlay(&base, &overlay, LocMergePolicy::BaseWins) else {
        panic!("merge BaseWins failed");
    };
    assert_eq!(
        merged_base_wins.merged.entries["dialogue.intro.greeting"].text,
        "Welcome, {player}!"
    );
    assert_eq!(
        merged_base_wins.merged.entries["dialogue.intro.greeting"].variants["casual"],
        "Hey {player}!"
    );
    assert_eq!(
        merged_base_wins.merged.entries["quest.collect.herbs"].plurals["one"],
        "Collect 1 herb"
    );
    assert!(
        merged_base_wins
            .report
            .conflicts
            .iter()
            .all(|c| c.resolution == LocConflictResolution::KeptBase)
    );

    let mut wrong_locale = LocRonBundle::new("fr-FR");
    wrong_locale.insert_entry("ui.common.confirm", LocRonEntry::new("Confirmer"));
    assert!(matches!(
        merge_loc_overlay(&base, &wrong_locale, LocMergePolicy::OverlayWins),
        Err(LocRonError::LocaleMismatch { .. })
    ));

    let mut target_with_removal = merged_overlay_wins.merged.clone();
    target_with_removal.entries.remove("ui.common.confirm");
    let Ok(diff) = diff_loc_bundles(&base, &target_with_removal) else {
        panic!("diff_loc_bundles failed");
    };
    assert_eq!(diff.added_count, 1);
    assert_eq!(diff.removed_count, 1);
    assert_eq!(diff.modified_count, 2);
    assert_eq!(diff.unchanged_count, 0);
    assert!(diff.metadata_changed);

    let keys: Vec<&str> = diff.changes.iter().map(|c| c.key.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "dialogue.intro.greeting",
            "mod.extra.tip",
            "quest.collect.herbs",
            "ui.common.confirm",
        ]
    );
    assert_eq!(diff.changes[1].kind, LocEntryDiffKind::Added);
    assert_eq!(diff.changes[3].kind, LocEntryDiffKind::Removed);
}

#[test]
fn atomic_disk_write_and_transactional_hot_reload_rollback_on_fault_injection() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let loc_path = temp_dir.path().join("locales").join("en-US.loc.ron");

    let initial = build_base_en_bundle();
    let Ok(written_digest) = atomic_write_loc_ron_file(&loc_path, &initial) else {
        panic!("atomic_write_loc_ron_file failed");
    };

    let Ok(expected_canonical) = to_canonical_loc_ron(&initial) else {
        panic!("to_canonical_loc_ron failed");
    };
    let Ok(on_disk_text) = fs::read_to_string(&loc_path) else {
        panic!("read back written .loc.ron failed");
    };
    assert_eq!(on_disk_text, expected_canonical);

    let Ok(dir_entries) = fs::read_dir(temp_dir.path().join("locales")) else {
        panic!("read_dir failed");
    };
    let remaining_files: Vec<String> = dir_entries
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining_files, vec![String::from("en-US.loc.ron")]);

    let Ok(mut store) = LocRonStore::from_path(&loc_path) else {
        panic!("LocRonStore::from_path failed");
    };
    assert_eq!(store.current(), &initial);
    assert_eq!(store.digest(), written_digest);
    assert_eq!(store.reload_count(), 0);
    assert_eq!(store.rejected_count(), 0);

    assert!(
        fs::write(
            &loc_path,
            "(schema_version: 1, locale: \"en-US\", entries: {"
        )
        .is_ok()
    );
    let partial_outcome = store.reload_from_path(&loc_path);
    assert!(matches!(
        partial_outcome,
        LocRonReloadOutcome::Rejected {
            error: LocRonError::SuspectedPartialWrite { .. },
            ..
        }
    ));
    assert_eq!(store.current(), &initial);
    assert_eq!(store.digest(), written_digest);
    assert_eq!(store.rejected_count(), 1);
    assert!(
        store
            .last_diagnostic()
            .is_some_and(|d| d.suspected_partial_write)
    );

    assert!(fs::write(&loc_path, [0xff_u8, 0xfe_u8, 0x00_u8]).is_ok());
    let utf8_outcome = store.reload_from_path(&loc_path);
    assert!(matches!(
        utf8_outcome,
        LocRonReloadOutcome::Rejected {
            error: LocRonError::InvalidUtf8 { .. },
            ..
        }
    ));
    assert_eq!(store.current(), &initial);
    assert_eq!(store.rejected_count(), 2);

    assert!(
        fs::write(
            &loc_path,
            "(schema_version: 1, locale: \"en-US\", stray_field: 1, entries: {})"
        )
        .is_ok()
    );
    let unknown_outcome = store.reload_from_path(&loc_path);
    assert!(matches!(
        unknown_outcome,
        LocRonReloadOutcome::Rejected {
            error: LocRonError::RonDecode { .. },
            ..
        }
    ));
    assert_eq!(store.current(), &initial);
    assert_eq!(store.rejected_count(), 3);
    assert_eq!(store.diagnostics().len(), 3);

    let mut updated = initial.clone();
    updated.metadata.revision = 2;
    updated.insert_entry(
        "ui.common.confirm",
        LocRonEntry::new("Accept").with_variant("gamepad", "Press A to Accept"),
    );
    updated.insert_entry("ui.common.cancel", LocRonEntry::new("Cancel"));

    let Ok(updated_digest) = atomic_write_loc_ron_file(&loc_path, &updated) else {
        panic!("atomic write updated bundle failed");
    };
    let reload_outcome = store.reload_from_path(&loc_path);
    match reload_outcome {
        LocRonReloadOutcome::Reloaded {
            digest,
            diff,
            bytes_read,
        } => {
            assert_eq!(digest, updated_digest);
            assert!(bytes_read > 0);
            assert_eq!(diff.added_count, 1);
            assert_eq!(diff.modified_count, 1);
            assert!(diff.metadata_changed);
        }
        other => panic!("expected Reloaded, got {other:?}"),
    }
    assert_eq!(store.current(), &updated);
    assert_eq!(store.digest(), updated_digest);
    assert_eq!(store.reload_count(), 1);
    assert_eq!(store.rejected_count(), 3);
    assert!(store.last_diagnostic().is_none());

    let unchanged_outcome = store.reload_from_path(&loc_path);
    assert!(matches!(
        unchanged_outcome,
        LocRonReloadOutcome::Unchanged { digest } if digest == updated_digest
    ));

    let save_copy_path = temp_dir.path().join("locales").join("en-US-copy.loc.ron");
    let Ok(saved_copy_digest) = store.save_atomic(&save_copy_path) else {
        panic!("store.save_atomic failed");
    };
    assert_eq!(saved_copy_digest, updated_digest);

    let tiny_limit_store = store.with_max_file_bytes(16);
    let mut limited = tiny_limit_store;
    let oversized_outcome = limited.reload_from_path(&save_copy_path);
    assert!(matches!(
        oversized_outcome,
        LocRonReloadOutcome::Rejected {
            error: LocRonError::FileTooLarge { .. },
            ..
        }
    ));
    assert_eq!(limited.current(), &updated);
}

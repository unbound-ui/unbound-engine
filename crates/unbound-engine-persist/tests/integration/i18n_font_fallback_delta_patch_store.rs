use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX, I18nFontEntryDelta,
    I18nFontFallbackApprovalToken, I18nFontFallbackBaseline, I18nFontFallbackDeltaDiffKind,
    I18nFontFallbackDeltaFontEntry, I18nFontFallbackDeltaOpKind,
    I18nFontFallbackDeltaPatchBuildParams, I18nFontFallbackDeltaPatchFaultHook,
    I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchRecoverySource,
    I18nFontFallbackDeltaPatchStore, I18nFontFallbackDeltaPatchStoreConfig,
    I18nFontFallbackDeltaPatchStoreError, I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript,
    I18nFontFallbackLoadPolicy, I18nLocaleChainDelta, I18nLocaleFallbackChainDelta,
    I18nScriptChainDelta, apply_i18n_font_fallback_delta_patch_to_baseline,
    parse_i18n_font_fallback_delta_patch_json_bytes, parse_i18n_font_fallback_delta_patch_json_str,
    parse_i18n_font_fallback_delta_patch_ron_bytes, parse_i18n_font_fallback_delta_patch_ron_str,
    to_canonical_i18n_font_fallback_delta_patch_json,
    to_canonical_i18n_font_fallback_delta_patch_json_into,
    to_canonical_i18n_font_fallback_delta_patch_ron,
    to_canonical_i18n_font_fallback_delta_patch_ron_into,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn sample_font(
    id: &str,
    family: &str,
    path: &str,
    role: I18nFontFallbackDeltaRole,
    script: I18nFontFallbackDeltaScript,
    locale: &str,
    digest_ch: char,
) -> I18nFontFallbackDeltaFontEntry {
    I18nFontFallbackDeltaFontEntry::new(
        id,
        family,
        path,
        role,
        400,
        false,
        10_000,
        BTreeSet::from([script]),
        BTreeSet::from([locale.to_owned()]),
        9_800,
        hex64(digest_ch),
    )
    .expect("valid sample font")
}

fn sample_baseline() -> I18nFontFallbackBaseline {
    let f_latin = sample_font(
        "inter-regular",
        "Inter",
        "fonts/latin/Inter-Regular.ttf",
        I18nFontFallbackDeltaRole::Primary,
        I18nFontFallbackDeltaScript::Latin,
        "en-US",
        'a',
    );
    let f_emoji = sample_font(
        "noto-emoji",
        "Noto Color Emoji",
        "fonts/emoji/NotoColorEmoji.ttf",
        I18nFontFallbackDeltaRole::SymbolFallback,
        I18nFontFallbackDeltaScript::Emoji,
        "en-US",
        'b',
    );
    let fonts = BTreeMap::from([
        (f_latin.font_id.clone(), f_latin),
        (f_emoji.font_id.clone(), f_emoji),
    ]);
    let locale_chains = BTreeMap::from([(
        String::from("en-US"),
        vec![String::from("inter-regular"), String::from("noto-emoji")],
    )]);
    let script_chains = BTreeMap::from([
        (
            I18nFontFallbackDeltaScript::Latin,
            vec![String::from("inter-regular")],
        ),
        (
            I18nFontFallbackDeltaScript::Emoji,
            vec![String::from("noto-emoji")],
        ),
    ]);
    let locale_fallback_chains =
        BTreeMap::from([(String::from("en-GB"), vec![String::from("en-US")])]);

    I18nFontFallbackBaseline::new(
        "baseline-i18n-fonts",
        10,
        "en-US",
        Some(String::from("inter-regular")),
        fonts,
        locale_chains,
        script_chains,
        locale_fallback_chains,
        vec![String::from("inter-regular"), String::from("noto-emoji")],
    )
    .expect("baseline must be valid")
}

fn build_cjk_patch(
    baseline: &I18nFontFallbackBaseline,
    seq: u64,
    patch_id: &str,
    parent_chain: &str,
    logical_tick: u64,
) -> I18nFontFallbackDeltaPatchRecord {
    let f_cjk = sample_font(
        "noto-cjk-sc",
        "Noto Sans CJK SC",
        "fonts/cjk/NotoSansCJKsc-Regular.otf",
        I18nFontFallbackDeltaRole::ScriptFallback,
        I18nFontFallbackDeltaScript::HanSimplified,
        "zh-Hans-CN",
        'c',
    );
    let f_ar = sample_font(
        "noto-arabic",
        "Noto Naskh Arabic",
        "fonts/rtl/NotoNaskhArabic-Regular.ttf",
        I18nFontFallbackDeltaRole::ScriptFallback,
        I18nFontFallbackDeltaScript::Arabic,
        "ar-SA",
        'd',
    );

    let font_deltas = BTreeMap::from([
        (
            f_cjk.font_id.clone(),
            I18nFontEntryDelta {
                font_id: f_cjk.font_id.clone(),
                op: I18nFontFallbackDeltaOpKind::Add,
                before: None,
                after: Some(f_cjk),
                reason: String::from("add CJK SC fallback font"),
            },
        ),
        (
            f_ar.font_id.clone(),
            I18nFontEntryDelta {
                font_id: f_ar.font_id.clone(),
                op: I18nFontFallbackDeltaOpKind::Add,
                before: None,
                after: Some(f_ar),
                reason: String::from("add Arabic RTL fallback font"),
            },
        ),
    ]);

    let locale_chain_deltas = BTreeMap::from([
        (
            String::from("en-US"),
            I18nLocaleChainDelta {
                locale_tag: String::from("en-US"),
                op: I18nFontFallbackDeltaOpKind::Modify,
                before_chain: Some(vec![
                    String::from("inter-regular"),
                    String::from("noto-emoji"),
                ]),
                after_chain: Some(vec![
                    String::from("noto-emoji"),
                    String::from("inter-regular"),
                    String::from("noto-cjk-sc"),
                ]),
                reason: String::from("reorder en-US and append CJK fallback"),
            },
        ),
        (
            String::from("zh-Hans-CN"),
            I18nLocaleChainDelta {
                locale_tag: String::from("zh-Hans-CN"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec![
                    String::from("noto-cjk-sc"),
                    String::from("inter-regular"),
                    String::from("noto-emoji"),
                ]),
                reason: String::from("add zh-Hans-CN fallback chain"),
            },
        ),
    ]);

    let script_chain_deltas = BTreeMap::from([
        (
            I18nFontFallbackDeltaScript::HanSimplified,
            I18nScriptChainDelta {
                script: I18nFontFallbackDeltaScript::HanSimplified,
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec![String::from("noto-cjk-sc")]),
                reason: String::from("add HanSimplified script chain"),
            },
        ),
        (
            I18nFontFallbackDeltaScript::Emoji,
            I18nScriptChainDelta {
                script: I18nFontFallbackDeltaScript::Emoji,
                op: I18nFontFallbackDeltaOpKind::Remove,
                before_chain: Some(vec![String::from("noto-emoji")]),
                after_chain: None,
                reason: String::from("remove redundant Emoji script chain"),
            },
        ),
    ]);

    let locale_fallback_chain_deltas = BTreeMap::from([(
        String::from("zh-Hant-TW"),
        I18nLocaleFallbackChainDelta {
            locale_tag: String::from("zh-Hant-TW"),
            op: I18nFontFallbackDeltaOpKind::Add,
            before_locales: None,
            after_locales: Some(vec![String::from("zh-Hans-CN"), String::from("en-US")]),
            reason: String::from("add zh-Hant-TW locale fallback chain"),
        },
    )]);

    I18nFontFallbackDeltaPatchRecord::build_unapproved(I18nFontFallbackDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        seq,
        logical_tick,
        parent_state_chain_blake3_hex: parent_chain.to_owned(),
        rollback_of_seq: None,
        rollback_of_patch_id: None,
        base_baseline_id: baseline.baseline_id.clone(),
        base_baseline_sequence: baseline.sequence,
        base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
        target_baseline_sequence: baseline.sequence + seq,
        target_default_locale: String::from("en-US"),
        target_default_fallback_font_id: Some(String::from("inter-regular")),
        target_global_fallbacks: Some(vec![
            String::from("inter-regular"),
            String::from("noto-cjk-sc"),
            String::from("noto-emoji"),
        ]),
        font_deltas,
        locale_chain_deltas,
        script_chain_deltas,
        locale_fallback_chain_deltas,
        tags: BTreeSet::from([String::from("spec-297"), String::from("cjk-rtl")]),
        notes: format!("delta patch seq={seq}"),
    })
    .expect("patch build must succeed")
}

#[test]
fn two_phase_approval_gate_blocks_unapproved_and_digest_mismatched_commits() {
    let tmp = TempDir::new().expect("tempdir");
    let store = I18nFontFallbackDeltaPatchStore::open(tmp.path()).expect("open store");
    let baseline = sample_baseline();

    let rec1 = build_cjk_patch(
        &baseline,
        1,
        "patch-gate-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        100,
    );

    // 1. Unapproved record cannot be committed directly
    assert!(matches!(
        store.commit_record(&rec1),
        Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected { .. })
    ));
    assert!(!store.active_path().exists());

    // 2. Phase 1 challenge -> Phase 2 token
    let challenge = store
        .prepare_approval_challenge(&rec1)
        .expect("prepare challenge");
    let token = I18nFontFallbackApprovalToken::issue(
        &challenge,
        "lead-i18n-reviewer",
        105,
        "verified dual digests",
    )
    .expect("issue token");

    // 3. Tampered token digest is rejected
    let mut bad_token = token.clone();
    bad_token.reason = String::from("tampered reason");
    assert!(matches!(
        store.commit_approved_patch(&rec1, &bad_token),
        Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // 4. Token bound to rec1 cannot approve a modified record with different content_blake3_hex
    let mut rec1_modified = build_cjk_patch(
        &baseline,
        1,
        "patch-gate-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        100,
    );
    rec1_modified.notes = String::from("different note");
    rec1_modified.content_blake3_hex = rec1_modified.compute_content_blake3_hex();
    rec1_modified.state_chain_blake3_hex = rec1_modified.compute_state_chain_blake3_hex();
    assert!(matches!(
        store.commit_approved_patch(&rec1_modified, &token),
        Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // 5. Valid token commits atomically
    let report = store
        .commit_approved_patch(&rec1, &token)
        .expect("approved commit must succeed");
    assert_eq!(report.seq, 1);
    assert_eq!(report.content_blake3_hex, rec1.content_blake3_hex);
    assert_eq!(report.state_chain_blake3_hex, rec1.state_chain_blake3_hex);

    // 6. Stale parent state chain is rejected
    let stale_rec2 = build_cjk_patch(
        &baseline,
        2,
        "patch-gate-02",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        200,
    );
    assert!(matches!(
        store.prepare_approval_challenge(&stale_rec2),
        Err(I18nFontFallbackDeltaPatchStoreError::StateChainMismatch { .. })
    ));
}

#[test]
fn structured_diff_reports_locale_script_fallback_chain_and_font_changes() {
    let baseline = sample_baseline();
    let patch = build_cjk_patch(
        &baseline,
        1,
        "patch-diff-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        50,
    );

    let (merged, diff) =
        apply_i18n_font_fallback_delta_patch_to_baseline(&baseline, &patch).expect("apply patch");
    assert_eq!(merged.sequence, 11);
    assert!(!diff.is_empty());
    assert!(diff.global_fallbacks_changed);
    assert!(!diff.default_locale_changed);

    // Font diffs: 2 added (noto-arabic, noto-cjk-sc)
    assert_eq!(diff.font_diffs.len(), 2);
    assert_eq!(diff.font_diffs[0].font_id, "noto-arabic");
    assert_eq!(
        diff.font_diffs[0].kind,
        I18nFontFallbackDeltaDiffKind::Added
    );
    assert_eq!(diff.font_diffs[1].font_id, "noto-cjk-sc");
    assert_eq!(
        diff.font_diffs[1].kind,
        I18nFontFallbackDeltaDiffKind::Added
    );

    // Locale chain diffs: en-US modified (reordered + added noto-cjk-sc), zh-Hans-CN added
    assert_eq!(diff.locale_chain_diffs.len(), 2);
    let en_diff = &diff.locale_chain_diffs[0];
    assert_eq!(en_diff.locale_tag, "en-US");
    assert_eq!(en_diff.kind, I18nFontFallbackDeltaDiffKind::Modified);
    assert!(en_diff.reordered);
    assert!(en_diff.added_fonts.contains("noto-cjk-sc"));
    let zh_diff = &diff.locale_chain_diffs[1];
    assert_eq!(zh_diff.locale_tag, "zh-Hans-CN");
    assert_eq!(zh_diff.kind, I18nFontFallbackDeltaDiffKind::Added);

    // Script chain diffs: HanSimplified added, Emoji removed
    assert_eq!(diff.script_chain_diffs.len(), 2);
    assert!(diff.script_chain_diffs.iter().any(|d| {
        d.script == I18nFontFallbackDeltaScript::HanSimplified
            && d.kind == I18nFontFallbackDeltaDiffKind::Added
    }));
    assert!(diff.script_chain_diffs.iter().any(|d| {
        d.script == I18nFontFallbackDeltaScript::Emoji
            && d.kind == I18nFontFallbackDeltaDiffKind::Removed
    }));

    // Locale fallback chain diffs: zh-Hant-TW added
    assert_eq!(diff.locale_fallback_chain_diffs.len(), 1);
    assert_eq!(diff.locale_fallback_chain_diffs[0].locale_tag, "zh-Hant-TW");
    assert_eq!(
        diff.locale_fallback_chain_diffs[0].kind,
        I18nFontFallbackDeltaDiffKind::Added
    );
}

#[test]
fn fault_hooks_and_strict_vs_safe_recover_policies() {
    let tmp = TempDir::new().expect("tempdir");
    let store = I18nFontFallbackDeltaPatchStore::open(tmp.path()).expect("open store");
    let baseline = sample_baseline();

    // Commit seq 1 cleanly
    let rec1 = build_cjk_patch(
        &baseline,
        1,
        "patch-v1",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        10,
    );
    let tok1 = I18nFontFallbackApprovalToken::issue(
        &store.prepare_approval_challenge(&rec1).expect("c1"),
        "reviewer-a",
        11,
        "ok",
    )
    .expect("t1");
    let rep1 = store.commit_approved_patch(&rec1, &tok1).expect("commit 1");

    // Prepare seq 2
    let rec2 = build_cjk_patch(&baseline, 2, "patch-v2", &rep1.state_chain_blake3_hex, 20);
    let tok2 = I18nFontFallbackApprovalToken::issue(
        &store.prepare_approval_challenge(&rec2).expect("c2"),
        "reviewer-a",
        21,
        "ok",
    )
    .expect("t2");

    // Test FailTempWrite, FailFsync, FailBeforeReplace, FailDuringReplaceRollback
    for hook in [
        I18nFontFallbackDeltaPatchFaultHook::FailTempWrite,
        I18nFontFallbackDeltaPatchFaultHook::FailFsync,
        I18nFontFallbackDeltaPatchFaultHook::FailBeforeReplace,
        I18nFontFallbackDeltaPatchFaultHook::FailDuringReplaceRollback,
    ] {
        assert!(matches!(
            store.commit_approved_patch_with_fault(&rec2, &tok2, hook),
            Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected { hook: h, .. }) if h == hook
        ));
        let intact = store
            .load_active_with_policy(I18nFontFallbackLoadPolicy::Strict)
            .expect("active seq 1 must remain intact");
        assert_eq!(intact.record.expect("some").seq, 1);
    }

    // Test SimulatePrimaryCorruption -> Strict refuses fallback; SafeRecover restores from .bak with diagnostics
    assert!(matches!(
        store.commit_approved_patch_with_fault(
            &rec2,
            &tok2,
            I18nFontFallbackDeltaPatchFaultHook::SimulatePrimaryCorruption
        ),
        Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
            hook: I18nFontFallbackDeltaPatchFaultHook::SimulatePrimaryCorruption,
            ..
        })
    ));

    // Strict mode MUST fail explicitly without silent fallback
    assert!(
        store
            .load_active_with_policy(I18nFontFallbackLoadPolicy::Strict)
            .is_err()
    );

    // SafeRecover cleans stale .tmp, quarantines corrupted active, restores from .bak, records diagnostic events
    let recovered = store
        .load_active_with_policy(I18nFontFallbackLoadPolicy::SafeRecover)
        .expect("safe recover must succeed");
    assert_eq!(
        recovered.source,
        I18nFontFallbackDeltaPatchRecoverySource::BackupFile
    );
    assert_eq!(recovered.record.expect("recovered record").seq, 1);
    assert!(recovered.cleaned_temp_files >= 1);
    assert_eq!(recovered.quarantined_files.len(), 1);
    assert!(
        recovered
            .diagnostic_events
            .iter()
            .any(|e| e.code == "RECOVERED_FROM_BACKUP")
    );
    assert_eq!(store.list_quarantined_files().expect("q list").len(), 1);

    // Corrupt BOTH active and .bak -> SafeRecover falls back to LatestValidHistory
    fs::write(store.active_path(), b"corrupted active bytes").expect("corrupt active");
    fs::write(store.active_backup_path(), b"corrupted bak bytes").expect("corrupt bak");
    assert!(store.load_active_strict().is_err());

    let hist_recovered = store
        .load_active_with_policy(I18nFontFallbackLoadPolicy::SafeRecover)
        .expect("history fallback must succeed");
    assert_eq!(
        hist_recovered.source,
        I18nFontFallbackDeltaPatchRecoverySource::LatestValidHistory
    );
    assert_eq!(hist_recovered.record.expect("hist record").seq, 1);
    assert!(
        hist_recovered
            .diagnostic_events
            .iter()
            .any(|e| e.code == "RECOVERED_FROM_HISTORY")
    );
}

#[test]
fn bounded_history_ring_pruning_and_auditable_rollback_by_seq_and_patch_id() {
    let tmp = TempDir::new().expect("tempdir");
    let config = I18nFontFallbackDeltaPatchStoreConfig {
        max_history: 3,
        ..I18nFontFallbackDeltaPatchStoreConfig::default()
    };
    let store =
        I18nFontFallbackDeltaPatchStore::open_with_config(tmp.path(), config).expect("open");
    let baseline = sample_baseline();

    let mut parent = String::from(I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX);
    for seq in 1..=5_u64 {
        let patch_id = format!("patch-ring-{seq:02}");
        let rec = build_cjk_patch(&baseline, seq, &patch_id, &parent, seq * 100);
        let challenge = store.prepare_approval_challenge(&rec).expect("challenge");
        let token = I18nFontFallbackApprovalToken::issue(
            &challenge,
            "release-bot",
            seq * 100 + 1,
            "ring test",
        )
        .expect("token");
        let rep = store.commit_approved_patch(&rec, &token).expect("commit");
        parent = rep.state_chain_blake3_hex;
    }

    // Only newest 3 sequences (3, 4, 5) remain in bounded history ring
    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    // Rollback by seq=3 -> creates new auditable record seq=6
    let rb_seq = store
        .rollback_to_seq(3, 6, "rollback-to-seq3", 600, "ops-lead", "revert to seq 3")
        .expect("rollback by seq");
    assert_eq!(rb_seq.target_seq, 3);
    assert_eq!(rb_seq.target_patch_id, "patch-ring-03");
    assert_eq!(rb_seq.previous_active_seq, 5);
    assert_eq!(rb_seq.new_seq, 6);
    assert_eq!(rb_seq.pruned_sequences, vec![3]);

    let active_after_rb1 = store.load_active_strict().expect("load active");
    assert_eq!(active_after_rb1.seq, 6);
    assert_eq!(active_after_rb1.rollback_of_seq, Some(3));
    assert_eq!(
        active_after_rb1.rollback_of_patch_id.as_deref(),
        Some("patch-ring-03")
    );
    assert!(active_after_rb1.tags.contains("rollback"));

    // Rollback by patch_id="patch-ring-04" -> creates new auditable record seq=7
    let rb_pid = store
        .rollback_to_patch_id(
            "patch-ring-04",
            7,
            "rollback-to-pid4",
            700,
            "ops-lead",
            "revert to patch-ring-04",
        )
        .expect("rollback by patch_id");
    assert_eq!(rb_pid.target_seq, 4);
    assert_eq!(rb_pid.target_patch_id, "patch-ring-04");
    assert_eq!(rb_pid.new_seq, 7);
    assert_eq!(rb_pid.pruned_sequences, vec![4]);

    let final_history: Vec<u64> = store
        .list_history()
        .expect("final history")
        .into_iter()
        .map(|s| s.seq)
        .collect();
    assert_eq!(final_history, vec![5, 6, 7]);
}

#[test]
fn canonical_ron_and_json_double_roundtrip_and_strict_rejection() {
    let baseline = sample_baseline();
    let rec = build_cjk_patch(
        &baseline,
        1,
        "patch-codec-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        42,
    );
    let challenge = rec.approval_challenge().expect("challenge");
    let token =
        I18nFontFallbackApprovalToken::issue(&challenge, "reviewer-codec", 43, "codec test")
            .expect("token");
    let approved = rec.with_approval(token).expect("approved");

    // RON double roundtrip + CRLF tolerance + reusable buffer
    let ron1 = to_canonical_i18n_font_fallback_delta_patch_ron(&approved).expect("ron1");
    assert!(!ron1.contains('\r'));
    assert!(ron1.ends_with('\n'));
    let crlf_ron = ron1.replace('\n', "\r\n");
    let parsed_ron =
        parse_i18n_font_fallback_delta_patch_ron_bytes(crlf_ron.as_bytes()).expect("parse crlf");
    assert_eq!(parsed_ron, approved);
    let mut ron_buf = String::from("dirty");
    to_canonical_i18n_font_fallback_delta_patch_ron_into(&parsed_ron, &mut ron_buf)
        .expect("ron_into");
    assert_eq!(ron1, ron_buf);

    // JSON double roundtrip + reusable buffer
    let json1 = to_canonical_i18n_font_fallback_delta_patch_json(&approved).expect("json1");
    assert!(!json1.contains('\r'));
    assert!(json1.ends_with('\n'));
    let parsed_json =
        parse_i18n_font_fallback_delta_patch_json_bytes(json1.as_bytes()).expect("parse json");
    assert_eq!(parsed_json, approved);
    let mut json_buf = String::from("dirty");
    to_canonical_i18n_font_fallback_delta_patch_json_into(&parsed_json, &mut json_buf)
        .expect("json_into");
    assert_eq!(json1, json_buf);

    // Reject float, duplicate key, unknown field
    let float_json = json1.replacen("\"logical_tick\":42", "\"logical_tick\":42.5", 1);
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_json_str(&float_json),
        Err(I18nFontFallbackDeltaPatchStoreError::JsonCodec { .. })
    ));
    let dup_json = json1.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_json_str(&dup_json),
        Err(I18nFontFallbackDeltaPatchStoreError::JsonCodec { .. })
    ));
    let unknown_json = json1.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":123",
        1,
    );
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_json_str(&unknown_json),
        Err(I18nFontFallbackDeltaPatchStoreError::JsonCodec { .. })
    ));

    // Reject unknown field in RON
    let unknown_ron = ron1.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 123,",
        1,
    );
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_ron_str(&unknown_ron),
        Err(I18nFontFallbackDeltaPatchStoreError::RonCodec { .. })
    ));
}

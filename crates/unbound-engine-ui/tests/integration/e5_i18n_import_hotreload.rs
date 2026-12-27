use unbound_engine_ui::{
    DEFAULT_MAX_CSV_FIELD_BYTES, I18N_IMPORT_REPORT_SCHEMA_VERSION, I18nCsvFormat,
    I18nImportAction, I18nImportDiagnosticKind, I18nImportOptions, I18nImportPolicy,
    I18nImportScratch, LocalizationTable, PluralForms, audit_i18n, export_i18n_diff_csv,
    export_i18n_template_csv, format_i18n_import_report_json, format_i18n_import_report_json_into,
    hot_reload_i18n_csv_batch, import_i18n_csv, import_i18n_csv_with_scratch,
    parse_rfc4180_csv_into, preview_i18n_csv_import,
};
use unbound_i18n::Locale;

#[test]
fn export_translate_import_full_roundtrip_template_and_diff_is_bit_exact() {
    let mut base_table =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    base_table.insert(
        Locale::EnUs,
        "a.title",
        "Welcome, \"Hero\"!\nLine 2 with {name}",
    );
    base_table.insert(Locale::EnUs, "hud.score", "Score: {points:int} ({rank})");
    base_table.insert_plural(
        Locale::EnUs,
        "bag.gems",
        PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
    );

    // 1. Export diff CSV for zh-CN, translate every row, and import back.
    let diff_zh = export_i18n_diff_csv(&base_table, Locale::ZhCn);
    let translated_diff_zh = diff_zh
        .replace(
            "\"Welcome, \"\"Hero\"\"!\nLine 2 with {name}\",zh-CN,,",
            "\"Welcome, \"\"Hero\"\"!\nLine 2 with {name}\",zh-CN,\"欢迎, \"\"勇士\"\"!\n第二行 {name}\",",
        )
        .replace(
            "Score: {points:int} ({rank}),zh-CN,,",
            "Score: {points:int} ({rank}),zh-CN,分数: {points:int} ({rank}),",
        )
        .replace(
            "{count:int} gem,zh-CN,,",
            "{count:int} gem,zh-CN,{count:int} 颗宝石,",
        )
        .replace(
            "{count:int} gems,zh-CN,,",
            "{count:int} gems,zh-CN,{count:int} 颗宝石,",
        )
        .replace("No gems,zh-CN,,", "No gems,zh-CN,没有宝石,");

    let mut table = base_table.clone();
    let diff_report = table
        .import_i18n_csv(&translated_diff_zh, &I18nImportOptions::strict())
        .expect("translated diff CSV must import cleanly");

    assert_eq!(
        diff_report.schema_version,
        I18N_IMPORT_REPORT_SCHEMA_VERSION
    );
    assert_eq!(diff_report.format, I18nCsvFormat::Diff);
    assert!(diff_report.committed);
    assert!(!diff_report.rolled_back);
    assert!(diff_report.is_clean());
    assert_eq!(diff_report.added_count, 5);
    assert_eq!(diff_report.updated_count, 0);
    assert_eq!(diff_report.rejected_count, 0);
    assert!(audit_i18n(&table).is_clean());
    assert_eq!(
        table.lookup(Locale::ZhCn, "a.title").text,
        "欢迎, \"勇士\"!\n第二行 {name}"
    );

    // 2. Export template CSV from fully translated table and round-trip into a fresh base table.
    let template_csv = export_i18n_template_csv(&table);
    let mut restored = base_table.clone();
    let template_report =
        import_i18n_csv(&mut restored, &template_csv, &I18nImportOptions::strict())
            .expect("template CSV round-trip must succeed");

    assert_eq!(template_report.format, I18nCsvFormat::Template);
    assert!(template_report.is_clean());
    assert_eq!(restored.content_digest(), table.content_digest());
    assert_eq!(export_i18n_template_csv(&restored), template_csv);

    // 3. Re-importing the exact same template CSV is idempotent (all unchanged, digest identical).
    let repeat_report = import_i18n_csv(&mut restored, &template_csv, &I18nImportOptions::strict())
        .expect("idempotent re-import must succeed");
    assert_eq!(repeat_report.added_count, 0);
    assert_eq!(repeat_report.updated_count, 0);
    assert_eq!(repeat_report.unchanged_count, 10);
    assert_eq!(
        repeat_report.table_digest_before,
        repeat_report.table_digest_after
    );

    // 4. Partial plural form patch via diff CSV merges into existing PluralForms without losing other forms.
    let single_form_patch = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "bag.gems,one,placeholder_mismatch,en-US,{count:int} gem,zh-CN,{count:int} 枚宝石,{count:int}\n",
    );
    let patch_report = restored
        .import_i18n_csv(single_form_patch, &I18nImportOptions::strict())
        .expect("partial plural form patch must merge");
    assert_eq!(patch_report.updated_count, 1);
    assert_eq!(
        restored
            .format_plural(Locale::ZhCn, "bag.gems", 0, &[])
            .text,
        "没有宝石"
    );
    assert_eq!(
        restored
            .format_plural(Locale::ZhCn, "bag.gems", 1, &[])
            .text,
        "1 枚宝石"
    );
    assert_eq!(
        restored
            .format_plural(Locale::ZhCn, "bag.gems", 5, &[])
            .text,
        "5 颗宝石"
    );
}

#[test]
fn rfc4180_complex_quoting_multiline_crlf_normalization_and_scratch_reuse() {
    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table.insert(Locale::EnUs, "dlg.intro", "Line 1, \"Quote\"\nLine 2");
    table.insert(Locale::EnUs, "dlg.end", "Goodbye, {player}");

    // Mixed CRLF record endings, CRLF inside quoted multiline fields, UTF-8 BOM, escaped quotes.
    let crlf_csv = concat!(
        "\u{FEFF}key,form,placeholders,en-US,zh-CN\r\n",
        "dlg.intro,text,,\"Line 1, \"\"Quote\"\"\r\nLine 2\",\"第一行, \"\"引言\"\"\r\n第二行\"\r\n",
        "dlg.end,text,{player},\"Goodbye, {player}\",\"再见, {player}\"\r\n",
    );

    let mut scratch = I18nImportScratch::with_capacity(2048, 64, 16);
    let ptrs_before = scratch.buffer_ptrs();
    let caps_before = scratch.buffer_capacities();

    let first = import_i18n_csv_with_scratch(
        &mut table,
        crlf_csv,
        &I18nImportOptions::strict(),
        &mut scratch,
    )
    .expect("CRLF RFC-4180 CSV must import");
    assert!(first.is_clean());
    assert_eq!(first.added_count, 2);
    assert_eq!(first.unchanged_count, 2);
    assert_eq!(
        table.lookup(Locale::ZhCn, "dlg.intro").text,
        "第一行, \"引言\"\n第二行"
    );
    assert!(!table.lookup(Locale::ZhCn, "dlg.intro").text.contains('\r'));

    // Second pass through hot-path scratch must not reallocate any buffer.
    let second = import_i18n_csv_with_scratch(
        &mut table,
        crlf_csv,
        &I18nImportOptions::strict(),
        &mut scratch,
    )
    .expect("second pass must succeed");
    assert_eq!(second.unchanged_count, 4);
    assert_eq!(scratch.buffer_ptrs(), ptrs_before);
    assert_eq!(scratch.buffer_capacities(), caps_before);

    let mut json_buf = String::with_capacity(4096);
    let json_ptr = json_buf.as_ptr();
    let json_cap = json_buf.capacity();
    format_i18n_import_report_json_into(&second, &mut json_buf);
    assert_eq!(json_buf, format_i18n_import_report_json(&second));
    assert_eq!(json_buf.as_ptr(), json_ptr);
    assert_eq!(json_buf.capacity(), json_cap);
    assert!(!json_buf.contains("\r\n"));
}

#[test]
fn strict_and_allow_partial_policies_validate_all_semantic_constraints() {
    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [
            ("a.good", "Good {name}"),
            ("b.mismatch", "HP: {cur:int}/{max:int}"),
            ("c.empty", "Empty Check"),
            ("d.dup", "Duplicate Check"),
            ("e.long", "Length Check"),
        ],
    );

    let mixed_csv = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "a.good,text,missing,en-US,Good {name},zh-CN,你好 {name},{name}\n",
        "b.mismatch,text,missing,en-US,HP: {cur:int}/{max:int},zh-CN,生命: {cur}/{max:int},\"{cur:int}, {max:int}\"\n",
        "c.empty,text,missing,en-US,Empty Check,zh-CN,   ,\n",
        "d.dup,text,missing,en-US,Duplicate Check,zh-CN,重复一,\n",
        "d.dup,text,missing,en-US,Duplicate Check,zh-CN,重复二,\n",
        "e.long,text,missing,en-US,Length Check,zh-CN,0123456789012345678901234567890123456789,\n",
        "z.unknown,text,orphan,en-US,,zh-CN,未知键,\n",
    );

    let strict_opts = I18nImportOptions::strict().with_max_field_bytes(32);
    let digest_before = table.content_digest();
    let state_before = table.state_hash();

    let err = import_i18n_csv(&mut table, mixed_csv, &strict_opts)
        .expect_err("strict mode must roll back on semantic errors");
    assert!(err.report.rolled_back);
    assert!(!err.report.committed);
    assert_eq!(err.report.added_count, 0);
    assert_eq!(err.report.updated_count, 0);
    assert_eq!(table.content_digest(), digest_before);
    assert_eq!(table.state_hash(), state_before);
    assert!(!table.contains_key(Locale::ZhCn, "a.good"));

    let kinds: Vec<I18nImportDiagnosticKind> =
        err.report.diagnostics.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&I18nImportDiagnosticKind::PlaceholderMismatch));
    assert!(kinds.contains(&I18nImportDiagnosticKind::EmptyTranslation));
    assert!(kinds.contains(&I18nImportDiagnosticKind::DuplicateKey));
    assert!(kinds.contains(&I18nImportDiagnosticKind::FieldTooLong));
    assert!(kinds.contains(&I18nImportDiagnosticKind::UnknownKey));

    // AllowPartial commits valid entries (a.good, first d.dup) while rejecting invalid ones.
    let partial_opts = I18nImportOptions::allow_partial().with_max_field_bytes(32);
    let partial_report = import_i18n_csv(&mut table, mixed_csv, &partial_opts)
        .expect("allow_partial must commit valid entries");
    assert!(partial_report.committed);
    assert!(!partial_report.rolled_back);
    assert_eq!(partial_report.policy, I18nImportPolicy::AllowPartial);
    assert_eq!(partial_report.added_count, 2);
    assert_eq!(partial_report.rejected_count, 5);
    assert_eq!(table.lookup(Locale::ZhCn, "a.good").text, "你好 {name}");
    assert_eq!(table.lookup(Locale::ZhCn, "d.dup").text, "重复一");
    assert!(!table.contains_key(Locale::ZhCn, "b.mismatch"));
    assert!(!table.contains_key(Locale::ZhCn, "c.empty"));
    assert!(!table.contains_key(Locale::ZhCn, "e.long"));
    assert!(!table.contains_key(Locale::ZhCn, "z.unknown"));
    assert_eq!(DEFAULT_MAX_CSV_FIELD_BYTES, 16 * 1024);
}

#[test]
fn transactional_batch_hot_reload_rolls_back_atomically_on_later_failure() {
    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [("hud.start", "Start"), ("hud.score", "Score: {points:int}")],
    );
    table.insert(Locale::ZhCn, "hud.start", "旧开始");

    let digest_before = table.content_digest();
    let state_before = table.state_hash();

    let good_patch_zh = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "hud.start,text,missing,en-US,Start,zh-CN,新开始,\n",
        "hud.score,text,missing,en-US,Score: {points:int},zh-CN,得分: {points:int},{points:int}\n",
    );
    let bad_patch_ja = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "hud.start,text,missing,en-US,Start,ja-JP,スタート,\n",
        "hud.score,text,missing,en-US,Score: {points:int},ja-JP,スコア: {points},{points:int}\n",
    );

    // Batch hot-reload where patch 1 is valid and patch 2 fails -> zero partial write!
    let err = hot_reload_i18n_csv_batch(
        &mut table,
        &[good_patch_zh, bad_patch_ja],
        &I18nImportOptions::strict(),
    )
    .expect_err("batch must roll back completely when second CSV fails");

    assert!(err.report.rolled_back);
    assert!(!err.report.committed);
    assert_eq!(table.content_digest(), digest_before);
    assert_eq!(table.state_hash(), state_before);
    assert_eq!(table.lookup(Locale::ZhCn, "hud.start").text, "旧开始");
    assert!(!table.contains_key(Locale::ZhCn, "hud.score"));
    assert!(!table.contains_key(Locale::JaJp, "hud.start"));

    // Fix patch 2 -> dry-run preview succeeds without mutation, then batch commit succeeds atomically.
    let fixed_patch_ja = bad_patch_ja.replace("{points}", "{points:int}");
    let dry_report = hot_reload_i18n_csv_batch(
        &mut table,
        &[good_patch_zh, &fixed_patch_ja],
        &I18nImportOptions::strict().with_dry_run(true),
    )
    .expect("dry-run batch must succeed");
    assert!(dry_report.dry_run);
    assert!(!dry_report.committed);
    assert_eq!(dry_report.added_count, 3);
    assert_eq!(dry_report.updated_count, 1);
    assert_eq!(table.content_digest(), digest_before);

    let commit_report = hot_reload_i18n_csv_batch(
        &mut table,
        &[good_patch_zh, &fixed_patch_ja],
        &I18nImportOptions::strict(),
    )
    .expect("valid batch must commit atomically");
    assert!(commit_report.committed);
    assert!(commit_report.is_clean());
    assert_eq!(table.lookup(Locale::ZhCn, "hud.start").text, "新开始");
    assert_eq!(
        table.lookup(Locale::JaJp, "hud.score").text,
        "スコア: {points:int}"
    );
}

#[test]
fn malformed_csv_fault_injection_is_rejected_without_panicking_or_mutating() {
    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table.insert(Locale::EnUs, "hud.ok", "OK");
    let digest_before = table.content_digest();

    let fault_cases = [
        ("", I18nImportDiagnosticKind::EmptyCsv),
        (
            "key,form,zh-CN\nhud.ok,text,\"unclosed",
            I18nImportDiagnosticKind::UnclosedQuote,
        ),
        (
            "key,form,zh-CN\nhud.ok,text,\"bad\"trailing\n",
            I18nImportDiagnosticKind::MalformedQuote,
        ),
        (
            "key,form,zh-CN\nhud.ok,text,raw\"quote\n",
            I18nImportDiagnosticKind::MalformedQuote,
        ),
        (
            "key,form,zh-CN\nhud.ok,text,确定,extra_col\n",
            I18nImportDiagnosticKind::ColumnCountMismatch,
        ),
        (
            "key,placeholders,zh-CN\nhud.ok,,确定\n",
            I18nImportDiagnosticKind::MissingRequiredColumn,
        ),
        (
            "key,form,status,base_locale,target_locale\nhud.ok,text,missing,en-US,zh-CN\n",
            I18nImportDiagnosticKind::MissingRequiredColumn,
        ),
        (
            "key,form,zh-CN,zh-CN\nhud.ok,text,确定,确定\n",
            I18nImportDiagnosticKind::DuplicateColumn,
        ),
    ];

    let mut scratch = I18nImportScratch::new();
    for (bad_csv, expected_kind) in fault_cases {
        // Structural errors must roll back even under AllowPartial!
        let err = import_i18n_csv_with_scratch(
            &mut table,
            bad_csv,
            &I18nImportOptions::allow_partial(),
            &mut scratch,
        )
        .expect_err("malformed CSV must be rejected");
        assert!(err.report.rolled_back);
        assert_eq!(table.content_digest(), digest_before);
        assert!(
            err.report
                .diagnostics
                .iter()
                .any(|d| d.kind == expected_kind),
            "expected {:?} for input {:?}, got {:?}",
            expected_kind,
            bad_csv,
            err.report.diagnostics
        );
    }

    assert!(parse_rfc4180_csv_into("key,form\na,text,extra\n", &mut scratch).is_err());
}

#[test]
fn import_report_and_blake3_digest_are_row_order_independent_and_key_sorted() {
    let mut table_a =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table_a.insert_batch(
        Locale::EnUs,
        [
            ("a.alpha", "Alpha {v}"),
            ("m.mid", "Mid {n:int}"),
            ("z.omega", "Omega"),
        ],
    );
    let mut table_b = table_a.clone();

    let csv_order_1 = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "z.omega,text,missing,en-US,Omega,zh-CN,终章,\n",
        "m.mid,text,missing,en-US,Mid {n:int},zh-CN,中段 {n},{n:int}\n",
        "a.alpha,text,missing,en-US,Alpha {v},zh-CN,序章 {v},{v}\n",
        "x.unknown,text,orphan,en-US,,zh-CN,未知,\n",
    );
    let csv_order_2 = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "a.alpha,text,missing,en-US,Alpha {v},zh-CN,序章 {v},{v}\n",
        "x.unknown,text,orphan,en-US,,zh-CN,未知,\n",
        "z.omega,text,missing,en-US,Omega,zh-CN,终章,\n",
        "m.mid,text,missing,en-US,Mid {n:int},zh-CN,中段 {n},{n:int}\n",
    );

    let opts = I18nImportOptions::allow_partial();
    let preview_1 = preview_i18n_csv_import(&table_a, csv_order_1, &opts);
    let preview_2 = preview_i18n_csv_import(&table_b, csv_order_2, &opts);
    assert_eq!(preview_1, preview_2);
    assert_eq!(preview_1.digest_blake3, preview_2.digest_blake3);
    assert_eq!(preview_1.to_json(), preview_2.to_json());

    let report_a = import_i18n_csv(&mut table_a, csv_order_1, &opts).expect("order 1 commit");
    let report_b = import_i18n_csv(&mut table_b, csv_order_2, &opts).expect("order 2 commit");

    assert_eq!(report_a, report_b);
    assert_eq!(report_a.digest_blake3, report_b.digest_blake3);
    assert_eq!(report_a.digest_hex(), report_b.digest_hex());
    assert_eq!(report_a.to_json(), report_b.to_json());
    assert_eq!(table_a.content_digest(), table_b.content_digest());

    // Entries and diagnostics must be strictly sorted by key lexicographically.
    let entry_keys: Vec<&str> = report_a.entries.iter().map(|e| e.key.as_str()).collect();
    assert_eq!(entry_keys, vec!["a.alpha", "m.mid", "x.unknown", "z.omega"]);
    assert_eq!(report_a.entries[0].action, I18nImportAction::Added);
    assert_eq!(report_a.entries[1].action, I18nImportAction::Rejected);
    assert_eq!(report_a.entries[2].action, I18nImportAction::Rejected);
    assert_eq!(report_a.entries[3].action, I18nImportAction::Added);

    let diag_keys: Vec<&str> = report_a
        .diagnostics
        .iter()
        .map(|d| d.key.as_str())
        .collect();
    assert_eq!(diag_keys, vec!["m.mid", "x.unknown"]);
}

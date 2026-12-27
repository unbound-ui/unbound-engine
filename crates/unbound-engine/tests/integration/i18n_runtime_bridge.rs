use unbound_engine::assets::ComponentRegistry;
use unbound_engine::core::{
    PieParticipant, TimeMachineParticipant, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine::i18n::Locale;
use unbound_engine::ui::{
    I18nImportDiagnosticKind, I18nImportOptions, LocArg, LocalePreference, LocalizationStatus,
    LocalizationTable, PluralForms, TableMissingKeyPolicy,
};
use unbound_engine::{
    I18nBridgeError, I18nCsvReloadBatch, I18nCsvReloadRequest, I18nRuntimeBridge,
    I18nSafepointPhase, assemble_headless_app,
};
#[allow(deprecated)]
use unbound_engine_inspector::{InspectorComponentRegistry, PieSession, PieState, PieStepOutcome};

fn build_baseline_table(reverse_insert: bool) -> LocalizationTable {
    let mut table = LocalizationTable::with_locale_chain(Locale::EnUs, Locale::EnUs, Locale::EnUs);
    table.set_missing_key_policy(TableMissingKeyPolicy::Marker);

    let pairs_en = [
        ("hud.hp", "HP: {cur}/{max}"),
        ("hud.wave", "Wave {num}"),
        ("menu.title", "Unbound Arena"),
    ];
    let pairs_zh = [
        ("hud.hp", "生命: {cur}/{max}"),
        ("hud.wave", "第 {num} 波"),
        ("menu.title", "无界竞技场"),
    ];

    if reverse_insert {
        for (k, v) in pairs_zh.iter().rev() {
            table.insert(Locale::ZhCn, *k, *v);
        }
        for (k, v) in pairs_en.iter().rev() {
            table.insert(Locale::EnUs, *k, *v);
        }
        table.insert_plural(
            Locale::ZhCn,
            "bag.items",
            PluralForms::with_zero("无物品", "{count} 件物品", "{count} 件物品"),
        );
        table.insert_plural(
            Locale::EnUs,
            "bag.items",
            PluralForms::with_zero("No items", "{count} item", "{count} items"),
        );
    } else {
        for (k, v) in &pairs_en {
            table.insert(Locale::EnUs, *k, *v);
        }
        for (k, v) in &pairs_zh {
            table.insert(Locale::ZhCn, *k, *v);
        }
        table.insert_plural(
            Locale::EnUs,
            "bag.items",
            PluralForms::with_zero("No items", "{count} item", "{count} items"),
        );
        table.insert_plural(
            Locale::ZhCn,
            "bag.items",
            PluralForms::with_zero("无物品", "{count} 件物品", "{count} 件物品"),
        );
    }

    table
}

fn run_dual_determinism_scenario(reverse_insert: bool) -> ([u8; 32], Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut bridge = I18nRuntimeBridge::new(
        build_baseline_table(reverse_insert),
        LocalePreference::Fixed(Locale::EnUs),
    );

    let mut tick_hashes = Vec::new();

    bridge.begin_step(1).expect("begin tick 1");
    let _ = bridge.set_active_locale(Locale::ZhCn);
    bridge.enqueue_csv_reload(
        "zh_wave.csv",
        "key,form,placeholders,zh-CN\nhud.wave,text,{num},第 {num} 波次\n",
    );
    bridge.end_step(1).expect("end tick 1");
    let audit1 = bridge
        .commit_pending_at_safepoint()
        .expect("commit tick 1 safepoint");
    tick_hashes.push(bridge.state_hash());

    bridge.begin_step(2).expect("begin tick 2");
    let _ = bridge.set_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
    bridge.enqueue_csv_reload(
        "ja_menu.csv",
        "key,form,placeholders,ja-JP\nmenu.title,text,,アンバウンド・アリーナ\n",
    );
    bridge.end_step(2).expect("end tick 2");
    let audit2 = bridge
        .commit_pending_at_safepoint()
        .expect("commit tick 2 safepoint");
    tick_hashes.push(bridge.state_hash());

    let event_digests = vec![
        bridge.locale_switch_events()[0].event_digest_blake3,
        bridge.locale_switch_events()[1].event_digest_blake3,
        audit1.event_digest_blake3,
        audit2.event_digest_blake3,
    ];

    (bridge.state_hash(), tick_hashes, event_digests)
}

#[test]
fn i18n_bridge_dual_run_determinism_and_insertion_order_independence() {
    let (hash_a, ticks_a, events_a) = run_dual_determinism_scenario(false);
    let (hash_b, ticks_b, events_b) = run_dual_determinism_scenario(true);

    assert_eq!(hash_a, hash_b, "final state_hash must match bit-for-bit");
    assert_eq!(ticks_a, ticks_b, "per-tick state hashes must match");
    assert_eq!(events_a, events_b, "all event digests must match");
}

#[test]
#[allow(deprecated)]
fn i18n_bridge_locale_switch_time_machine_rewind_and_pie_zero_leak() {
    let mut bridge = I18nRuntimeBridge::new(
        build_baseline_table(false),
        LocalePreference::Fixed(Locale::EnUs),
    );
    let _ = bridge.set_fallback_locale(Locale::EnUs);

    // 1. TimeMachine keyframe capture -> mutate locale & hot-reload & queue -> rewind bit-exact.
    let keyframe_hash = bridge.state_hash();
    let keyframe = {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut bridge];
        capture_keyframe_from_participants(10, &mut participants)
            .expect("capture time machine keyframe")
    };

    bridge.begin_step(11).expect("begin tick 11");
    let _ = bridge.set_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
    bridge.enqueue_csv_reload(
        "zh_override.csv",
        "key,form,placeholders,zh-CN\nhud.hp,text,{cur}|{max},护盾生命: {cur}/{max}\n",
    );
    bridge.end_step(11).expect("end tick 11");
    let _ = bridge
        .commit_pending_at_safepoint()
        .expect("commit zh override");
    bridge.enqueue_csv_reload(
        "dangling_pending.csv",
        "key,form,placeholders,zh-CN\nmenu.title,text,,待提交标题\n",
    );
    assert_ne!(bridge.state_hash(), keyframe_hash);
    assert_eq!(bridge.active_locale(), Locale::JaJp);
    assert_eq!(bridge.generation(), 1);
    assert_eq!(bridge.pending_reload_count(), 1);

    // Verify deterministic fallback chain (JaJp -> ZhCn -> EnUs) before rewind.
    let fallback_res = bridge.format_values(
        "hud.hp",
        &[("cur", LocArg::Int(80)), ("max", LocArg::Int(100))],
    );
    assert_eq!(fallback_res.status, LocalizationStatus::FallbackLocale);
    assert_eq!(fallback_res.resolved_locale, Some(Locale::ZhCn));
    assert_eq!(fallback_res.text, "护盾生命: 80/100");

    // Rewind via TimeMachine keyframe.
    {
        let mut participants: [&mut dyn TimeMachineParticipant; 1] = [&mut bridge];
        restore_keyframe_to_participants(&keyframe, &mut participants)
            .expect("restore time machine keyframe");
    }
    assert_eq!(bridge.state_hash(), keyframe_hash);
    assert_eq!(bridge.active_locale(), Locale::EnUs);
    assert_eq!(bridge.preference(), LocalePreference::Fixed(Locale::EnUs));
    assert_eq!(bridge.generation(), 0);
    assert_eq!(bridge.pending_reload_count(), 0);
    assert_eq!(bridge.audit_log().len(), 0);
    assert_eq!(bridge.lookup("hud.hp").text, "HP: {cur}/{max}");

    // Tampered snapshot blob must be rejected atomically without mutating state.
    let mut tampered = bridge.encode_snapshot_blob();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    assert!(bridge.decode_snapshot_blob(&tampered).is_err());
    assert_eq!(bridge.state_hash(), keyframe_hash);

    // 2. PIE Session enter -> mutate locale, commit reload, enqueue pending -> normal exit & panic exit zero leak.
    let inspector_reg = InspectorComponentRegistry::new();
    let asset_reg = ComponentRegistry::new();
    let mut editing_app = assemble_headless_app(0x297_0001);
    let pre_pie_hash = bridge.state_hash();

    let mut session = PieSession::new();
    let mut play_app = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut bridge];
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("enter normal PIE session")
    };
    assert_eq!(session.state(), &PieState::Playing);

    let step_res = session
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(1);
        })
        .expect("step guarded play");
    assert_eq!(step_res, PieStepOutcome::Completed);

    let _ = bridge.set_locale_preference(LocalePreference::Fixed(Locale::ZhCn));
    bridge.enqueue_csv_reload(
        "pie_hot_reload.csv",
        "key,form,placeholders,zh-CN\nmenu.title,text,,PIE 临时标题\n",
    );
    let _ = bridge
        .commit_pending_at_safepoint()
        .expect("commit inside PIE");
    bridge.enqueue_csv_reload(
        "pie_uncommitted.csv",
        "key,form,placeholders,zh-CN\nhud.wave,text,{num},PIE 未提交 {num}\n",
    );
    assert_ne!(bridge.state_hash(), pre_pie_hash);

    let report = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut bridge];
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("exit normal PIE session")
    };
    assert!(report.is_zero_leak(), "normal PIE exit leaked: {report:?}");
    assert_eq!(bridge.state_hash(), pre_pie_hash);
    assert_eq!(bridge.active_locale(), Locale::EnUs);
    assert_eq!(bridge.pending_reload_count(), 0);
    assert_eq!(bridge.generation(), 0);

    // Panic PIE session recovery must also restore zero-leak state and drop pending reloads.
    let mut play_app_panic = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut bridge];
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("enter panic PIE session")
    };
    let _ = bridge.set_locale_preference(LocalePreference::Auto);
    bridge.enqueue_csv_reload(
        "panic_pending.csv",
        "key,form,placeholders,zh-CN\nmenu.title,text,,崩溃前未提交\n",
    );
    let panic_outcome = session
        .step_play_guarded(&mut play_app_panic, |_app| {
            panic!("simulated play-mode crash during i18n reload");
        })
        .expect("catch_unwind intercepts panic");
    assert!(matches!(panic_outcome, PieStepOutcome::Panicked { .. }));

    let panic_report = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut bridge];
        session
            .exit(
                &mut editing_app,
                play_app_panic,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("exit panic PIE session")
    };
    assert!(panic_report.recovered_from_panic);
    assert!(
        panic_report.is_zero_leak(),
        "panic PIE exit leaked: {panic_report:?}"
    );
    assert_eq!(bridge.state_hash(), pre_pie_hash);
    assert_eq!(bridge.pending_reload_count(), 0);
    assert_eq!(bridge.preference(), LocalePreference::Fixed(Locale::EnUs));
}

#[test]
fn i18n_bridge_safepoint_hot_reload_and_dry_run_preview() {
    let mut bridge = I18nRuntimeBridge::new(
        build_baseline_table(false),
        LocalePreference::Fixed(Locale::ZhCn),
    );
    assert_eq!(
        bridge.safepoint_phase(),
        I18nSafepointPhase::AtSafepoint { last_tick: 0 }
    );

    bridge.begin_step(5).expect("begin step 5");
    assert_eq!(
        bridge.safepoint_phase(),
        I18nSafepointPhase::InStep { tick: 5 }
    );
    bridge.enqueue_csv_reload(
        "zh_update.csv",
        "key,form,placeholders,zh-CN\nhud.hp,text,{cur}|{max},生命值: {cur}/{max}\nmenu.title,text,,无界竞技场 II\n",
    );

    // Committing mid-step must be rejected while preserving queued reloads.
    let err = bridge
        .commit_pending_at_safepoint()
        .expect_err("mid-step commit must fail");
    assert_eq!(err, I18nBridgeError::NotAtSafepoint { active_tick: 5 });
    assert_eq!(bridge.pending_reload_count(), 1);
    assert_eq!(bridge.lookup("hud.hp").text, "生命: {cur}/{max}");

    bridge.end_step(5).expect("end step 5");
    let pre_preview_hash = bridge.state_hash();
    let pre_preview_table_digest = bridge.table().content_digest();

    // Explicit dry_run preview must validate without mutating table, generation, queue, or hash.
    let preview = bridge
        .preview_pending_reloads(None)
        .expect("dry_run preview succeeds");
    assert!(preview.dry_run);
    assert!(!preview.committed);
    assert!(!preview.rolled_back);
    assert_eq!(preview.updated_count, 2);
    assert_eq!(bridge.state_hash(), pre_preview_hash);
    assert_eq!(bridge.table().content_digest(), pre_preview_table_digest);
    assert_eq!(bridge.generation(), 0);
    assert_eq!(bridge.pending_reload_count(), 1);

    // Also test commit_pending_at_safepoint_with_options(dry_run = true).
    let dry_opts = I18nImportOptions::strict().with_dry_run(true);
    let dry_evt = bridge
        .commit_pending_at_safepoint_with_options(&dry_opts)
        .expect("dry_run safepoint preview");
    assert!(dry_evt.report.dry_run);
    assert!(!dry_evt.report.committed);
    assert_eq!(dry_evt.generation_before, 0);
    assert_eq!(dry_evt.generation_after, 0);
    assert_eq!(bridge.audit_log().len(), 0);
    assert_eq!(bridge.pending_reload_count(), 1);
    assert_eq!(bridge.state_hash(), pre_preview_hash);

    // Real safepoint commit applies atomically.
    let audit = bridge
        .commit_pending_at_safepoint()
        .expect("safepoint commit succeeds");
    assert!(!audit.report.dry_run);
    assert!(audit.report.committed);
    assert!(!audit.report.rolled_back);
    assert_eq!(audit.generation_before, 0);
    assert_eq!(audit.generation_after, 1);
    assert_eq!(audit.applied_at_tick, 5);
    assert_eq!(audit.source_ids, vec!["zh_update.csv".to_owned()]);
    assert_ne!(audit.table_digest_before, audit.table_digest_after);
    assert_eq!(bridge.generation(), 1);
    assert_eq!(bridge.pending_reload_count(), 0);
    assert_eq!(bridge.audit_log().len(), 1);

    let mut out = String::new();
    let outcome = bridge.format_into(
        "hud.hp",
        &[("cur", LocArg::Int(42)), ("max", LocArg::Int(100))],
        &mut out,
    );
    assert!(outcome.is_exact());
    assert_eq!(out, "生命值: 42/100");
    assert_eq!(bridge.lookup("menu.title").text, "无界竞技场 II");
}

#[test]
fn i18n_bridge_fault_injection_malformed_csv_and_placeholder_mismatch_rollback_zero_pollution() {
    let mut bridge = I18nRuntimeBridge::new(
        build_baseline_table(false),
        LocalePreference::Fixed(Locale::ZhCn),
    );
    let baseline_hash = bridge.state_hash();
    let baseline_table_digest = bridge.table().content_digest();

    // Case 1: Multi-CSV batch where 1st CSV is valid and 2nd CSV has placeholder mismatch.
    bridge.enqueue_csv_reload(
        "good_first.csv",
        "key,form,placeholders,zh-CN\nmenu.title,text,,新标题不应该半写\n",
    );
    bridge.enqueue_csv_reload(
        "bad_placeholder.csv",
        "key,form,placeholders,zh-CN\nhud.hp,text,{cur}|{max},生命: {cur}/{wrong_arg}\n",
    );

    let err = bridge
        .commit_pending_at_safepoint()
        .expect_err("placeholder mismatch must trigger atomic rollback");
    let report = err.rollback_report().expect("structured rollback report");
    assert!(report.rolled_back);
    assert!(!report.committed);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.kind == I18nImportDiagnosticKind::PlaceholderMismatch),
        "expected PlaceholderMismatch diagnostic, got {:?}",
        report.diagnostics
    );
    // Zero partial write: 1st CSV's menu.title change MUST NOT have leaked!
    assert_eq!(bridge.lookup("menu.title").text, "无界竞技场");
    assert_eq!(bridge.lookup("hud.hp").text, "生命: {cur}/{max}");
    assert_eq!(bridge.table().content_digest(), baseline_table_digest);
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.generation(), 0);
    assert_eq!(bridge.audit_log().len(), 0);
    assert_eq!(bridge.pending_reload_count(), 0);

    // Case 2: Malformed RFC-4180 CSV (unclosed quote) via direct batch commit.
    let malformed_batch = I18nCsvReloadBatch::strict(vec![I18nCsvReloadRequest::new(
        "malformed.csv",
        "key,form,placeholders,zh-CN\nmenu.title,text,,\"unclosed quote\n",
    )]);
    let err2 = bridge
        .commit_batch_at_safepoint(&malformed_batch)
        .expect_err("unclosed quote must roll back");
    let report2 = err2.rollback_report().expect("malformed rollback report");
    assert!(report2.rolled_back);
    assert!(
        report2
            .diagnostics
            .iter()
            .any(|d| d.kind == I18nImportDiagnosticKind::UnclosedQuote),
        "expected UnclosedQuote diagnostic, got {:?}",
        report2.diagnostics
    );
    assert_eq!(bridge.table().content_digest(), baseline_table_digest);
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.generation(), 0);

    // Case 3: Raw key leak injection must roll back in strict mode.
    let raw_leak_batch = I18nCsvReloadBatch::new(
        vec![I18nCsvReloadRequest::new(
            "raw_leak.csv",
            "key,form,placeholders,zh-CN\nmenu.title,text,,menu.title.leaked\n",
        )],
        I18nImportOptions::strict().with_reject_raw_key_leaks(true),
    );
    let err3 = bridge
        .commit_batch_at_safepoint(&raw_leak_batch)
        .expect_err("raw key leak must roll back");
    let report3 = err3
        .rollback_report()
        .expect("raw key leak rollback report");
    assert!(report3.rolled_back);
    assert!(
        report3
            .diagnostics
            .iter()
            .any(|d| d.kind == I18nImportDiagnosticKind::RawKeyLeak),
        "expected RawKeyLeak diagnostic, got {:?}",
        report3.diagnostics
    );
    assert_eq!(bridge.table().content_digest(), baseline_table_digest);
    assert_eq!(bridge.state_hash(), baseline_hash);
}

#[test]
fn i18n_bridge_repeated_hot_reloads_and_scratch_buffer_reuse_determinism() {
    let mut bridge_a = I18nRuntimeBridge::new(
        build_baseline_table(false),
        LocalePreference::Fixed(Locale::ZhCn),
    );
    let mut bridge_b = I18nRuntimeBridge::new(
        build_baseline_table(true),
        LocalePreference::Fixed(Locale::ZhCn),
    );

    // Pre-reserve scratch buffers to verify zero steady-state reallocation across repeated reloads.
    bridge_a.reserve_import_scratch(4096, 128, 32);
    bridge_b.reserve_import_scratch(4096, 128, 32);
    let initial_caps_a = bridge_a.import_scratch_capacities();
    let initial_ptrs_a = bridge_a.import_scratch_ptrs();

    for round in 1..=12_u64 {
        let csv = format!(
            "key,form,placeholders,zh-CN\nhud.hp,text,{{cur}}|{{max}},第{round}轮生命: {{cur}}/{{max}}\nhud.wave,text,{{num}},第 {{num}} 波 (v{round})\n"
        );

        for bridge in [&mut bridge_a, &mut bridge_b] {
            bridge.begin_step(round).expect("begin step");
            bridge.enqueue_csv_reload(format!("round_{round}.csv"), csv.clone());
            bridge.end_step(round).expect("end step");
            let audit = bridge
                .commit_pending_at_safepoint()
                .expect("commit repeated reload");
            assert_eq!(audit.generation_after, round);
            assert_eq!(audit.applied_at_tick, round);
        }

        assert_eq!(
            bridge_a.state_hash(),
            bridge_b.state_hash(),
            "repeated reload round {round} diverged"
        );
        assert_eq!(
            bridge_a.import_scratch_capacities(),
            initial_caps_a,
            "scratch capacities must remain stable across steady-state reloads"
        );
        assert_eq!(
            bridge_a.import_scratch_ptrs(),
            initial_ptrs_a,
            "scratch buffer pointers must be reused without reallocation"
        );
    }

    assert_eq!(bridge_a.generation(), 12);
    assert_eq!(bridge_a.audit_log().len(), 12);
    assert_eq!(bridge_a.lookup("hud.hp").text, "第12轮生命: {cur}/{max}");
}

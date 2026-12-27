//! 端到端集成测试：多语言字体回退链增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use unbound_engine::core::PieParticipant;
use unbound_engine::persist::i18n_font_fallback_delta_patch_store::{
    I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX, I18nFontEntryDelta,
    I18nFontFallbackApprovalToken, I18nFontFallbackBaseline, I18nFontFallbackDeltaFontEntry,
    I18nFontFallbackDeltaOpKind, I18nFontFallbackDeltaPatchBuildParams,
    I18nFontFallbackDeltaPatchFaultHook, I18nFontFallbackDeltaPatchRecord,
    I18nFontFallbackDeltaPatchRecoverySource, I18nFontFallbackDeltaPatchStore,
    I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript, I18nLocaleChainDelta,
    I18nScriptChainDelta,
};
use unbound_engine::{
    I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME, I18nFontFallbackDeltaDiagnosticCode,
    I18nFontFallbackDeltaGateVerdict, I18nFontFallbackDeltaHotSwapFault,
    I18nFontFallbackDeltaPatchRuntimeBridge, I18nFontFallbackDeltaRuntimePolicy,
    I18nFontFallbackDeltaRuntimeSnapshot, I18nFontFallbackDeltaStoreLoadMode,
    I18nFontFallbackDeltaTxStatus,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[allow(clippy::too_many_arguments)]
fn make_font(
    id: &str,
    family: &str,
    path: &str,
    role: I18nFontFallbackDeltaRole,
    scripts: &[I18nFontFallbackDeltaScript],
    locales: &[&str],
    coverage_bps: u32,
    size_adjust_bps: u32,
) -> I18nFontFallbackDeltaFontEntry {
    I18nFontFallbackDeltaFontEntry::new(
        id,
        family,
        path,
        role,
        400,
        false,
        size_adjust_bps,
        scripts.iter().copied().collect(),
        locales.iter().map(|s| (*s).to_owned()).collect(),
        coverage_bps,
        hex64('b'),
    )
    .expect("valid font entry")
}

fn make_initial_baseline() -> I18nFontFallbackBaseline {
    let mut fonts = BTreeMap::new();
    fonts.insert(
        "latin-base".to_owned(),
        make_font(
            "latin-base",
            "Unbound Sans",
            "fonts/latin/UnboundSans-Regular.ttf",
            I18nFontFallbackDeltaRole::Primary,
            &[I18nFontFallbackDeltaScript::Latin],
            &["en-US"],
            9_950,
            10_000,
        ),
    );
    fonts.insert(
        "cjk-sc".to_owned(),
        make_font(
            "cjk-sc",
            "Unbound CJK SC",
            "fonts/cjk/UnboundCJKsc-Regular.otf",
            I18nFontFallbackDeltaRole::ScriptFallback,
            &[I18nFontFallbackDeltaScript::HanSimplified],
            &["zh-CN"],
            9_850,
            10_000,
        ),
    );
    fonts.insert(
        "last-resort".to_owned(),
        make_font(
            "last-resort",
            "Unbound Last Resort",
            "fonts/fallback/UnboundLastResort.ttf",
            I18nFontFallbackDeltaRole::LastResort,
            &[I18nFontFallbackDeltaScript::Common],
            &["en-US"],
            10_000,
            10_000,
        ),
    );

    let mut locale_chains = BTreeMap::new();
    locale_chains.insert(
        "en-US".to_owned(),
        vec!["latin-base".to_owned(), "last-resort".to_owned()],
    );
    locale_chains.insert(
        "zh-CN".to_owned(),
        vec!["cjk-sc".to_owned(), "latin-base".to_owned()],
    );

    let mut script_chains = BTreeMap::new();
    script_chains.insert(
        I18nFontFallbackDeltaScript::HanSimplified,
        vec!["cjk-sc".to_owned()],
    );

    let mut locale_fallback_chains = BTreeMap::new();
    locale_fallback_chains.insert("zh-HK".to_owned(), vec!["zh-CN".to_owned()]);

    I18nFontFallbackBaseline::new(
        "engine-font-baseline-v1",
        1,
        "en-US",
        Some("last-resort".to_owned()),
        fonts,
        locale_chains,
        script_chains,
        locale_fallback_chains,
        vec!["last-resort".to_owned()],
    )
    .expect("valid baseline")
}

#[allow(clippy::too_many_arguments)]
fn build_patch_add_locale_font(
    base: &I18nFontFallbackBaseline,
    patch_id: &str,
    seq: u64,
    parent_chain: &str,
    font_id: &str,
    family: &str,
    vpath: &str,
    script: I18nFontFallbackDeltaScript,
    locale: &str,
    coverage_bps: u32,
) -> (
    I18nFontFallbackDeltaPatchRecord,
    I18nFontFallbackApprovalToken,
) {
    let font = make_font(
        font_id,
        family,
        vpath,
        I18nFontFallbackDeltaRole::ScriptFallback,
        &[script],
        &[locale],
        coverage_bps,
        10_100,
    );
    let mut font_deltas = BTreeMap::new();
    font_deltas.insert(
        font_id.to_owned(),
        I18nFontEntryDelta {
            font_id: font_id.to_owned(),
            op: I18nFontFallbackDeltaOpKind::Add,
            before: None,
            after: Some(font),
            reason: format!("add font {font_id}"),
        },
    );
    let mut locale_chain_deltas = BTreeMap::new();
    locale_chain_deltas.insert(
        locale.to_owned(),
        I18nLocaleChainDelta {
            locale_tag: locale.to_owned(),
            op: I18nFontFallbackDeltaOpKind::Add,
            before_chain: None,
            after_chain: Some(vec![font_id.to_owned(), "latin-base".to_owned()]),
            reason: format!("add locale chain {locale}"),
        },
    );
    let mut script_chain_deltas = BTreeMap::new();
    script_chain_deltas.insert(
        script,
        I18nScriptChainDelta {
            script,
            op: I18nFontFallbackDeltaOpKind::Add,
            before_chain: None,
            after_chain: Some(vec![font_id.to_owned()]),
            reason: format!("add script chain {}", script.as_str()),
        },
    );

    let unapproved =
        I18nFontFallbackDeltaPatchRecord::build_unapproved(I18nFontFallbackDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            seq,
            logical_tick: 1000 + seq,
            parent_state_chain_blake3_hex: parent_chain.to_owned(),
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            base_baseline_id: base.baseline_id.clone(),
            base_baseline_sequence: base.sequence,
            base_baseline_blake3_hex: base.baseline_blake3_hex.clone(),
            target_baseline_sequence: base.sequence + 1,
            target_default_locale: base.default_locale.clone(),
            target_default_fallback_font_id: base.default_fallback_font_id.clone(),
            target_global_fallbacks: None,
            font_deltas,
            locale_chain_deltas,
            script_chain_deltas,
            locale_fallback_chain_deltas: BTreeMap::new(),
            tags: BTreeSet::from(["i18n".to_owned(), "font".to_owned()]),
            notes: format!("integration patch {patch_id}"),
        })
        .expect("build unapproved record");
    let challenge = unapproved.approval_challenge().expect("challenge");
    let token = I18nFontFallbackApprovalToken::issue(
        &challenge,
        "release-approver",
        1000 + seq,
        "approved for integration test",
    )
    .expect("issue approval token");
    (unapproved, token)
}

struct TestTempDir {
    path: std::path::PathBuf,
}

impl TestTempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("unbound-font-delta-bridge-e2e-{tag}-{pid}-{seq}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create e2e tempdir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn e2e_store_persist_fault_zero_pollution_and_strict_vs_safe_recover() {
    let dir = TestTempDir::new("fault");
    let store = I18nFontFallbackDeltaPatchStore::open(dir.path()).expect("open store");
    let initial = make_initial_baseline();

    // 1. Empty store in SafeRecover degrades cleanly to initial baseline.
    let (mut bridge, empty_load) = I18nFontFallbackDeltaPatchRuntimeBridge::from_store(
        &store,
        initial.clone(),
        I18nFontFallbackDeltaRuntimePolicy::default(),
    )
    .expect("safe recover on empty store");
    assert_eq!(
        empty_load.status,
        I18nFontFallbackDeltaTxStatus::DegradedToBaseline
    );
    assert_eq!(
        empty_load.recovery_source,
        I18nFontFallbackDeltaPatchRecoverySource::Empty
    );
    assert_eq!(
        bridge.active_baseline().baseline_blake3_hex,
        initial.baseline_blake3_hex
    );

    // 2. Persist patch 1 (ja-JP) cleanly.
    let (p1_unapproved, p1_token) = build_patch_add_locale_font(
        bridge.active_baseline(),
        "patch-jp-v1",
        1,
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "cjk-jp",
        "Unbound CJK JP",
        "fonts/cjk/UnboundCJKjp-Regular.otf",
        I18nFontFallbackDeltaScript::Japanese,
        "ja-JP",
        9_750,
    );
    let p1_outcome = bridge
        .persist_and_apply_patch_record(&store, &p1_unapproved, &p1_token)
        .expect("persist & apply patch 1");
    assert_eq!(
        p1_outcome.tx_record.status,
        I18nFontFallbackDeltaTxStatus::Committed
    );
    assert!(p1_outcome.commit_report.is_some());
    assert_eq!(bridge.active_store_seq(), Some(1));

    // 3. Inject store persist fault on patch 2 -> zero memory & zero disk pollution.
    let parent_chain_1 = store.current_state_chain_blake3_hex().expect("chain 1");
    let (p2_unapproved, p2_token) = build_patch_add_locale_font(
        bridge.active_baseline(),
        "patch-ko-v2",
        2,
        &parent_chain_1,
        "cjk-kr",
        "Unbound CJK KR",
        "fonts/cjk/UnboundCJKkr-Regular.otf",
        I18nFontFallbackDeltaScript::Korean,
        "ko-KR",
        9_700,
    );
    let pre_fault_digest = bridge.runtime_state_digest_blake3();
    let pre_fault_gen = bridge.runtime_generation();
    let fault_err = bridge
        .persist_and_apply_patch_record_with_fault(
            &store,
            &p2_unapproved,
            &p2_token,
            I18nFontFallbackDeltaHotSwapFault::FailDuringStorePersist(
                I18nFontFallbackDeltaPatchFaultHook::FailDuringReplaceRollback,
            ),
        )
        .expect_err("injected persist fault must fail");
    assert_eq!(fault_err.error_code(), "E_FONT_FALLBACK_DELTA_STORE_ERROR");
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_fault_digest);
    assert_eq!(bridge.runtime_generation(), pre_fault_gen);
    assert!(!bridge.active_baseline().fonts.contains_key("cjk-kr"));

    // 4. Now persist patch 2 cleanly without fault.
    let p2_outcome = bridge
        .persist_and_apply_patch_record(&store, &p2_unapproved, &p2_token)
        .expect("persist & apply patch 2");
    assert_eq!(p2_outcome.tx_record.store_seq, Some(2));
    assert_eq!(bridge.active_baseline().fonts.len(), 5);

    // 5. Corrupt active file on disk -> Strict fails, SafeRecover recovers from .bak (seq 1).
    fs::write(store.active_path(), "<<<CORRUPT_RON_PAYLOAD>>>").expect("corrupt active");

    let strict_err = I18nFontFallbackDeltaPatchRuntimeBridge::from_store(
        &store,
        initial.clone(),
        I18nFontFallbackDeltaRuntimePolicy::default()
            .with_store_load_mode(I18nFontFallbackDeltaStoreLoadMode::Strict),
    )
    .expect_err("strict mode must reject corrupt active file");
    assert_eq!(strict_err.error_code(), "E_FONT_FALLBACK_DELTA_STORE_ERROR");

    let (recovered_bridge, recover_outcome) = I18nFontFallbackDeltaPatchRuntimeBridge::from_store(
        &store,
        initial,
        I18nFontFallbackDeltaRuntimePolicy::default()
            .with_store_load_mode(I18nFontFallbackDeltaStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must succeed from .bak");
    assert_eq!(
        recover_outcome.status,
        I18nFontFallbackDeltaTxStatus::Committed
    );
    assert_eq!(
        recover_outcome.recovery_source,
        I18nFontFallbackDeltaPatchRecoverySource::BackupFile
    );
    assert_eq!(recover_outcome.loaded_store_seq, Some(1));
    assert_eq!(recover_outcome.quarantined_file_count, 1);
    assert!(
        recovered_bridge
            .diagnostics()
            .iter()
            .any(|d| { d.code == I18nFontFallbackDeltaDiagnosticCode::StoreRecoveredFromBackup })
    );
    assert!(
        recovered_bridge
            .active_baseline()
            .fonts
            .contains_key("cjk-jp")
    );
    assert!(
        !recovered_bridge
            .active_baseline()
            .fonts
            .contains_key("cjk-kr")
    );
}

#[test]
fn e2e_store_rollback_by_seq_and_patch_id_and_target_baseline_hotswap() {
    let dir = TestTempDir::new("case");
    let store = I18nFontFallbackDeltaPatchStore::open(dir.path()).expect("open store");
    let initial = make_initial_baseline();

    let mut bridge = I18nFontFallbackDeltaPatchRuntimeBridge::new(
        initial.clone(),
        I18nFontFallbackDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");

    let (p1, t1) = build_patch_add_locale_font(
        bridge.active_baseline(),
        "patch-jp-seq1",
        1,
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "cjk-jp",
        "Unbound CJK JP",
        "fonts/cjk/UnboundCJKjp-Regular.otf",
        I18nFontFallbackDeltaScript::Japanese,
        "ja-JP",
        9_750,
    );
    let _ = bridge
        .persist_and_apply_patch_record(&store, &p1, &t1)
        .expect("commit seq 1");
    let after_seq1_hash = bridge.active_baseline().baseline_blake3_hex.clone();

    let chain1 = store.current_state_chain_blake3_hex().expect("chain 1");
    let (p2, t2) = build_patch_add_locale_font(
        bridge.active_baseline(),
        "patch-ko-seq2",
        2,
        &chain1,
        "cjk-kr",
        "Unbound CJK KR",
        "fonts/cjk/UnboundCJKkr-Regular.otf",
        I18nFontFallbackDeltaScript::Korean,
        "ko-KR",
        9_700,
    );
    let _ = bridge
        .persist_and_apply_patch_record(&store, &p2, &t2)
        .expect("commit seq 2");
    let after_seq2_hash = bridge.active_baseline().baseline_blake3_hex.clone();
    assert_ne!(after_seq1_hash, after_seq2_hash);

    // Rollback to seq 1 via store_seq.
    bridge.advance_logical_tick(10);
    let rb_seq1 = bridge
        .rollback_to_store_seq(
            &store,
            1,
            3,
            "rollback-to-jp-seq3",
            "ops-lead",
            "revert ko-KR rollout",
        )
        .expect("rollback to seq 1");
    assert_eq!(rb_seq1.restored_baseline_blake3_hex, after_seq1_hash);
    assert_eq!(bridge.active_store_seq(), Some(3));
    assert!(bridge.active_baseline().fonts.contains_key("cjk-jp"));
    assert!(!bridge.active_baseline().fonts.contains_key("cjk-kr"));

    // Rollback forward to patch-ko-seq2 via patch_id.
    bridge.advance_logical_tick(10);
    let rb_patch2 = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-ko-seq2",
            4,
            "restore-ko-seq4",
            "ops-lead",
            "re-enable ko-KR after verification",
        )
        .expect("rollback to patch_id");
    assert_eq!(rb_patch2.restored_baseline_blake3_hex, after_seq2_hash);
    assert_eq!(bridge.active_store_seq(), Some(4));
    assert!(bridge.active_baseline().fonts.contains_key("cjk-kr"));

    // Target baseline hot-swap directly in memory + local rollback.
    let mut target = bridge.active_baseline().clone();
    target.sequence += 1;
    target.fonts.insert(
        "thai-font".to_owned(),
        make_font(
            "thai-font",
            "Unbound Thai",
            "fonts/thai/UnboundThai-Regular.ttf",
            I18nFontFallbackDeltaRole::ScriptFallback,
            &[I18nFontFallbackDeltaScript::Thai],
            &["th-TH"],
            9_600,
            10_000,
        ),
    );
    target.locale_chains.insert(
        "th-TH".to_owned(),
        vec!["thai-font".to_owned(), "latin-base".to_owned()],
    );
    target.baseline_blake3_hex = target.compute_baseline_blake3_hex();

    let hs = bridge
        .hot_swap_to_target_baseline(&target, "hotswap-th-001", "designer", "preview Thai fonts")
        .expect("target baseline hot-swap");
    assert_eq!(
        hs.tx_record.status,
        I18nFontFallbackDeltaTxStatus::Committed
    );
    let resolved_th = bridge.resolve_font_chain("th-TH", I18nFontFallbackDeltaScript::Thai);
    assert_eq!(resolved_th.resolved_font_ids[0], "thai-font");

    let local_rb = bridge
        .rollback_last_transaction("exit preview")
        .expect("local rollback");
    assert_eq!(local_rb.restored_baseline_blake3_hex, after_seq2_hash);
    assert!(!bridge.active_baseline().fonts.contains_key("thai-font"));
}

#[test]
fn e2e_pie_multi_round_zero_leak_and_policy_gate_enforcement() {
    let dir = TestTempDir::new("case");
    let store = I18nFontFallbackDeltaPatchStore::open(dir.path()).expect("open store");
    let initial = make_initial_baseline();

    let policy = I18nFontFallbackDeltaRuntimePolicy::default()
        .with_protected_locales(["ja-JP"])
        .with_protected_scripts([I18nFontFallbackDeltaScript::Japanese])
        .with_reject_noop_commits(true);
    let mut bridge =
        I18nFontFallbackDeltaPatchRuntimeBridge::new(initial.clone(), policy).expect("bridge");

    assert_eq!(
        bridge.participant_name(),
        I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    // Protected locale/script requires approval -> rejected before approval whitelist.
    let (p1_unapproved, p1_token) = build_patch_add_locale_font(
        bridge.active_baseline(),
        "patch-jp-protected",
        1,
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "cjk-jp",
        "Unbound CJK JP",
        "fonts/cjk/UnboundCJKjp-Regular.otf",
        I18nFontFallbackDeltaScript::Japanese,
        "ja-JP",
        9_750,
    );
    let p1_approved = p1_unapproved
        .with_approval(p1_token.clone())
        .expect("attach token");
    let gate_err = bridge
        .apply_patch_record(&p1_approved)
        .expect_err("protected locale/script must require explicit whitelist");
    assert_eq!(gate_err.error_code(), "E_FONT_FALLBACK_DELTA_GATE_REJECTED");

    // Approve ja-JP & Japanese script via policy hot update.
    let approved_policy = bridge
        .policy()
        .clone()
        .with_approved_protected_locales(["ja-JP"])
        .with_approved_protected_scripts([I18nFontFallbackDeltaScript::Japanese]);
    let _ = bridge
        .update_policy(approved_policy)
        .expect("update policy");
    let decision = bridge
        .evaluate_patch_record_gate(&p1_approved)
        .expect("evaluate gate");
    assert_eq!(decision.verdict, I18nFontFallbackDeltaGateVerdict::Allowed);

    // 3 rounds of PIE enter -> trial hot-swap + blocked store write -> exit with bit-exact host restore.
    let pre_pie_hash = bridge.state_hash();
    let pre_pie_snapshot = bridge.capture_snapshot();

    for round in 0..3_u64 {
        bridge.capture_pie_snapshot();
        assert!(bridge.is_pie_session_active());
        bridge.advance_logical_tick(5 + round);

        let block_err = bridge
            .persist_and_apply_patch_record(&store, &p1_unapproved, &p1_token)
            .expect_err("store writes must be blocked inside PIE");
        assert_eq!(
            block_err.error_code(),
            "E_FONT_FALLBACK_DELTA_PIE_PERSIST_BLOCKED"
        );

        let _ = bridge
            .apply_patch_record(&p1_approved)
            .expect("in-memory trial apply in PIE");
        assert!(bridge.active_baseline().fonts.contains_key("cjk-jp"));
        assert_ne!(bridge.state_hash(), pre_pie_hash);

        bridge.restore_pie_snapshot();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), pre_pie_hash);
        assert_eq!(bridge.capture_snapshot(), pre_pie_snapshot);
        assert!(!bridge.active_baseline().fonts.contains_key("cjk-jp"));
    }

    // Snapshot RON + JSON roundtrip verification.
    let snap = bridge.capture_snapshot();
    let ron_text = snap.to_canonical_ron().expect("to ron");
    let json_text = snap.to_deterministic_json(false).expect("to json");
    assert_eq!(
        I18nFontFallbackDeltaRuntimeSnapshot::from_ron_str(&ron_text).expect("from ron"),
        snap
    );
    assert_eq!(
        I18nFontFallbackDeltaRuntimeSnapshot::from_json_str(&json_text).expect("from json"),
        snap
    );
}

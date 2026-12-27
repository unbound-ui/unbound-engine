use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::i18n_locale_catalog_delta_patch::{
    LocaleCatalogManifest, LocaleMessageEntry, LocaleMessageProtectionPolicy, LocaleMessageStatus,
    LocalePlaceholderType, plan_i18n_locale_catalog_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::i18n_locale_catalog_delta_patch_store::{
    I18nLocaleCatalogDeltaAuditFinding, I18nLocaleCatalogDeltaAuditStatus,
    I18nLocaleCatalogDeltaPatchBuildParams, I18nLocaleCatalogDeltaPatchFaultInjection,
    I18nLocaleCatalogDeltaPatchRecoverySource, I18nLocaleCatalogDeltaPatchSnapshot,
    I18nLocaleCatalogDeltaPatchStore, I18nLocaleCatalogSnapshot, I18nLocaleMessageProtectionPolicy,
    I18nLocaleMessageRecord, I18nLocaleMessageStatus, I18nLocalePlaceholderType,
};
use unbound_engine::prelude::{
    I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME, I18nLocaleCatalogAuditGatePolicy,
    I18nLocaleCatalogDeltaPatchRuntimeBridge, I18nLocaleCatalogDiagnosticCode,
    I18nLocaleCatalogEventKind, I18nLocaleCatalogGateVerdict, I18nLocaleCatalogHotSwapFault,
    I18nLocaleCatalogRuntimePolicy, I18nLocaleCatalogRuntimeSnapshot,
    I18nLocaleCatalogStoreLoadMode, I18nLocaleCatalogTxStatus,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("unbound_i18n_bridge_{prefix}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn asset_entry(
    key: &str,
    text: &str,
    placeholders: BTreeMap<String, LocalePlaceholderType>,
    status: LocaleMessageStatus,
    protection: LocaleMessageProtectionPolicy,
) -> LocaleMessageEntry {
    LocaleMessageEntry::new(
        key,
        text,
        BTreeMap::new(),
        placeholders,
        None,
        status,
        protection,
        "",
    )
    .expect("valid asset message entry")
}

fn store_record(
    key: &str,
    text: &str,
    placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    status: I18nLocaleMessageStatus,
    protection: I18nLocaleMessageProtectionPolicy,
) -> I18nLocaleMessageRecord {
    I18nLocaleMessageRecord::new(
        key,
        text,
        BTreeMap::new(),
        placeholders,
        None,
        status,
        protection,
        "",
    )
    .expect("valid store message record")
}

fn build_baseline_pair() -> (LocaleCatalogManifest, I18nLocaleCatalogSnapshot) {
    let mut ph_asset = BTreeMap::new();
    ph_asset.insert(String::from("count"), LocalePlaceholderType::Integer);
    let mut ph_store = BTreeMap::new();
    ph_store.insert(String::from("count"), I18nLocalePlaceholderType::Integer);

    let asset_manifest = LocaleCatalogManifest::builder()
        .with_catalog_id("game-core")
        .with_locale("zh-Hans-CN")
        .with_fallback_locale("en")
        .add_entry(asset_entry(
            "ui.play",
            "开始游戏",
            BTreeMap::new(),
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
        ))
        .add_entry(asset_entry(
            "ui.items",
            "拥有 {count} 件物品",
            ph_asset,
            LocaleMessageStatus::Reviewed,
            LocaleMessageProtectionPolicy::Standard,
        ))
        .add_entry(asset_entry(
            "legal.terms",
            "用户服务协议",
            BTreeMap::new(),
            LocaleMessageStatus::Locked,
            LocaleMessageProtectionPolicy::LockContent,
        ))
        .build()
        .expect("baseline asset manifest");

    let store_catalog = I18nLocaleCatalogSnapshot::new(
        1,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.play",
                "开始游戏",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_store,
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
        ],
    )
    .expect("baseline store catalog");

    (asset_manifest, store_catalog)
}

#[test]
fn end_to_end_hot_swap_fault_injection_and_deterministic_store_rollbacks() {
    let tmp = TempStoreDir::new("hotswap_rb");
    let store = I18nLocaleCatalogDeltaPatchStore::open(&tmp.path).expect("open store");
    let (baseline_manifest, base_cat) = build_baseline_pair();

    let mut bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
        baseline_manifest.clone(),
        I18nLocaleCatalogRuntimePolicy::default(),
    )
    .expect("create bridge");

    // 构建 v1 与 v2 链式补丁快照
    let mut ph_int = BTreeMap::new();
    ph_int.insert(String::from("count"), I18nLocalePlaceholderType::Integer);

    let cat_v1 = I18nLocaleCatalogSnapshot::new(
        2,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.play",
                "立即游玩",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_int.clone(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.settings",
                "系统设置",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
        ],
    )
    .expect("cat v1");

    let snap_v1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_cat,
        &cat_v1,
        1,
        1,
        "patch-v1",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan snap v1");

    // 1. 正常落盘与热切换 v1
    let out1 = bridge
        .persist_and_apply_store_snapshot(&store, &snap_v1)
        .expect("persist & apply v1");
    assert_eq!(out1.status, I18nLocaleCatalogTxStatus::Committed);
    assert_eq!(
        bridge.active_message_entry("ui.play").unwrap().default_text,
        "立即游玩"
    );
    assert_eq!(
        bridge
            .active_message_entry("ui.settings")
            .unwrap()
            .default_text,
        "系统设置"
    );
    let digest_after_v1 = bridge.active_manifest().manifest_digest_hex();

    // 构建 v2 (基于 v1)
    let cat_v2 = I18nLocaleCatalogSnapshot::new(
        3,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.play",
                "冒险启程",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_int.clone(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.settings",
                "偏好设置",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
        ],
    )
    .expect("cat v2");

    let snap_v2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &cat_v1,
        &cat_v2,
        2,
        2,
        "patch-v2",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan snap v2");

    // 2. 故障注入 FailBeforeCommit 与 FailDuringStorePersist(FailBeforeReplace / FailDuringReplaceRollback) 零污染验证
    let gen_before_faults = bridge.runtime_generation();
    let err_before = bridge
        .persist_and_apply_store_snapshot_with_fault(
            &store,
            &snap_v2,
            I18nLocaleCatalogHotSwapFault::FailBeforeCommit,
        )
        .expect_err("FailBeforeCommit must fail");
    assert_eq!(err_before.error_code(), "fault_injected");
    assert_eq!(bridge.runtime_generation(), gen_before_faults);
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_after_v1
    );
    assert_eq!(store.load_active().unwrap().unwrap().patch_id, "patch-v1");

    let err_replace = bridge
        .persist_and_apply_store_snapshot_with_fault(
            &store,
            &snap_v2,
            I18nLocaleCatalogHotSwapFault::FailDuringStorePersist(
                I18nLocaleCatalogDeltaPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("FailBeforeReplace must fail");
    assert_eq!(err_replace.error_code(), "store_error");
    assert_eq!(bridge.runtime_generation(), gen_before_faults);
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_after_v1
    );
    assert_eq!(store.load_active().unwrap().unwrap().patch_id, "patch-v1");

    let err_rb = bridge
        .persist_and_apply_store_snapshot_with_fault(
            &store,
            &snap_v2,
            I18nLocaleCatalogHotSwapFault::FailDuringStorePersist(
                I18nLocaleCatalogDeltaPatchFaultInjection::FailDuringReplaceRollback,
            ),
        )
        .expect_err("FailDuringReplaceRollback must fail");
    assert_eq!(err_rb.error_code(), "store_error");
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_after_v1
    );
    assert_eq!(store.load_active().unwrap().unwrap().patch_id, "patch-v1");

    // 3. 正常提交 v2
    let out2 = bridge
        .persist_and_apply_store_snapshot(&store, &snap_v2)
        .expect("persist & apply v2");
    assert_eq!(out2.status, I18nLocaleCatalogTxStatus::Committed);
    assert_eq!(
        bridge.active_message_entry("ui.play").unwrap().default_text,
        "冒险启程"
    );
    let digest_after_v2 = bridge.active_manifest().manifest_digest_hex();

    // 4. 按历史序号确定性回滚至 seq=1 (v1)
    let rb_seq = bridge
        .rollback_to_store_sequence(&store, 1)
        .expect("rollback to seq 1");
    assert_eq!(rb_seq.status, I18nLocaleCatalogTxStatus::RolledBack);
    assert!(rb_seq.store_rollback_report.is_some());
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_after_v1
    );
    assert_eq!(
        bridge.active_message_entry("ui.play").unwrap().default_text,
        "立即游玩"
    );

    // 5. 按 patch_id 确定性回滚至 patch-v2
    let rb_pid = bridge
        .rollback_to_store_patch_id(&store, "patch-v2")
        .expect("rollback to patch-v2");
    assert_eq!(rb_pid.status, I18nLocaleCatalogTxStatus::RolledBack);
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_after_v2
    );
    assert_eq!(
        bridge.active_message_entry("ui.play").unwrap().default_text,
        "冒险启程"
    );
}

#[test]
fn dual_digest_tamper_and_approval_gates_cover_locales_keys_placeholders_deletions_and_domains() {
    let (baseline_manifest, base_cat) = build_baseline_pair();

    // 构造同时触发受保护语种、受保护键域/锁定文案、占位符漂移、高风险删除、覆盖域白名单的快照
    let mut ph_str = BTreeMap::new();
    ph_str.insert(String::from("count"), I18nLocalePlaceholderType::String);

    let risky_cat = I18nLocaleCatalogSnapshot::new(
        2,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_str,
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "新版用户协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
            store_record(
                "billing.checkout",
                "立即支付",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
        ],
    )
    .expect("risky cat");

    let risky_snap = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_cat,
        &risky_cat,
        1,
        1,
        "patch-risky",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan risky snap");

    // 1. 篡改 payload_blake3_hex / content_blake3_hex -> Blocked
    let mut tampered_snap = risky_snap.clone();
    tampered_snap.payload_blake3_hex = "0".repeat(64);
    let strict_bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
        baseline_manifest.clone(),
        I18nLocaleCatalogRuntimePolicy::default(),
    )
    .expect("bridge");
    let tamper_report = strict_bridge.preflight_store_snapshot(&tampered_snap);
    assert_eq!(tamper_report.verdict, I18nLocaleCatalogGateVerdict::Blocked);
    assert!(!tamper_report.payload_digest_valid);

    // 2. 配置受保护语种 + 键域前缀 + 删除阈值 + 覆盖域白名单 -> ApprovalRequired
    let guarded_policy = I18nLocaleCatalogRuntimePolicy::default()
        .with_protected_locales(["zh-Hans-CN"])
        .with_protected_key_prefixes(["billing."])
        .with_approved_override_domains(["ui", "legal"])
        .with_high_risk_deletion_policy(Some(0), false);
    let mut guarded_bridge =
        I18nLocaleCatalogDeltaPatchRuntimeBridge::new(baseline_manifest.clone(), guarded_policy)
            .expect("guarded bridge");

    let report = guarded_bridge.preflight_store_snapshot(&risky_snap);
    assert_eq!(
        report.verdict,
        I18nLocaleCatalogGateVerdict::ApprovalRequired
    );
    assert!(report.unapproved_protected_locales.contains("zh-Hans-CN"));
    assert!(report.unapproved_protected_keys.contains("legal.terms"));
    assert!(
        report
            .unapproved_protected_keys
            .contains("billing.checkout")
    );
    assert!(
        report
            .unapproved_placeholder_drift_keys
            .contains("ui.items")
    );
    assert!(report.unapproved_override_domains.contains("billing"));
    assert_eq!(report.high_risk_deletion_count, 1);

    let err = guarded_bridge
        .apply_store_snapshot(&risky_snap)
        .expect_err("unapproved risky snap must be rejected");
    assert_eq!(err.error_code(), "approval_required");

    // 3. 完整审批放行后 Allowed 并成功热切换
    let approved_policy = I18nLocaleCatalogRuntimePolicy::default()
        .with_protected_locales(["zh-Hans-CN"])
        .with_approved_protected_locales(["zh-Hans-CN"])
        .with_protected_key_prefixes(["billing."])
        .with_approved_locked_message_keys(["legal.terms", "billing.checkout"])
        .with_approved_placeholder_drift_keys(["ui.items"])
        .with_approved_override_domains(["ui", "legal", "billing"])
        .with_high_risk_deletion_policy(Some(0), true);
    guarded_bridge
        .update_policy(approved_policy)
        .expect("update policy");

    let ok_report = guarded_bridge.preflight_store_snapshot(&risky_snap);
    assert_eq!(ok_report.verdict, I18nLocaleCatalogGateVerdict::Allowed);
    let applied = guarded_bridge
        .apply_store_snapshot(&risky_snap)
        .expect("approved risky snap should commit");
    assert_eq!(applied.status, I18nLocaleCatalogTxStatus::Committed);
    assert_eq!(
        guarded_bridge
            .active_message_entry("legal.terms")
            .unwrap()
            .default_text,
        "新版用户协议"
    );

    // 4. Blocked 审计状态快照被硬阻断
    let blocked_snap =
        I18nLocaleCatalogDeltaPatchSnapshot::build(I18nLocaleCatalogDeltaPatchBuildParams {
            snapshot_seq: 2,
            logical_patch_version: 2,
            patch_id: String::from("patch-blocked-audit"),
            base_catalog_id: base_cat.catalog_id.clone(),
            target_catalog_id: base_cat.catalog_id.clone(),
            base_locale: base_cat.locale.clone(),
            target_locale: base_cat.locale.clone(),
            base_fallback_locale: base_cat.fallback_locale.clone(),
            target_fallback_locale: base_cat.fallback_locale.clone(),
            base_catalog_blake3_hex: base_cat.catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: base_cat.catalog_blake3_hex.clone(),
            message_deltas: Vec::new(),
            extra_audit_findings: vec![I18nLocaleCatalogDeltaAuditFinding {
                code: String::from("I18N_BLOCK_TEST"),
                severity: I18nLocaleCatalogDeltaAuditStatus::Blocked,
                target_key: String::from("ui.play"),
                detail: String::from("blocked by compliance audit"),
            }],
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        })
        .expect("build blocked snap");
    let blocked_report = guarded_bridge.preflight_store_snapshot(&blocked_snap);
    assert_eq!(
        blocked_report.verdict,
        I18nLocaleCatalogGateVerdict::Blocked
    );
}

#[test]
fn pie_two_round_isolation_blocks_disk_writes_and_restores_bitwise_host_state() {
    let tmp = TempStoreDir::new("pie_two_round");
    let store = I18nLocaleCatalogDeltaPatchStore::open(&tmp.path).expect("open store");
    let (baseline_manifest, base_cat) = build_baseline_pair();

    let mut bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
        baseline_manifest.clone(),
        I18nLocaleCatalogRuntimePolicy::default(),
    )
    .expect("bridge");
    assert_eq!(
        bridge.participant_name(),
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    let host_hash = bridge.state_hash();
    let host_snapshot = bridge.capture_snapshot();

    let mut ph_int = BTreeMap::new();
    ph_int.insert(String::from("count"), I18nLocalePlaceholderType::Integer);
    let pie_cat = I18nLocaleCatalogSnapshot::new(
        2,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.play",
                "沙箱试玩",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_int,
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
        ],
    )
    .expect("pie cat");

    let pie_snap = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_cat,
        &pie_cat,
        1,
        1,
        "patch-pie-trial",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("plan pie snap");

    for round in 1..=2 {
        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());

        // PIE 期间默认阻断落盘
        let err = bridge
            .persist_and_apply_store_snapshot(&store, &pie_snap)
            .expect_err("store writes must be blocked during PIE");
        assert_eq!(err.error_code(), "pie_store_write_blocked");
        assert!(store.load_active().unwrap().is_none());

        // 内存沙箱允许试运行与重置
        bridge
            .apply_store_snapshot(&pie_snap)
            .expect("in-memory PIE snapshot apply should succeed");
        assert_eq!(
            bridge.active_message_entry("ui.play").unwrap().default_text,
            "沙箱试玩"
        );
        assert_ne!(bridge.state_hash(), host_hash);

        bridge.reset_pie_state();
        assert_eq!(
            bridge.active_message_entry("ui.play").unwrap().default_text,
            "开始游戏"
        );
        assert_eq!(bridge.stats().pie_resets, 1);

        // 再次变更后退出 PIE
        let mut ph_asset = BTreeMap::new();
        ph_asset.insert(String::from("count"), LocalePlaceholderType::Integer);
        let alt_manifest = LocaleCatalogManifest::builder()
            .with_catalog_id("game-core")
            .with_locale("zh-Hans-CN")
            .with_fallback_locale("en")
            .add_entry(asset_entry(
                "ui.play",
                &format!("PIE Round {round}"),
                BTreeMap::new(),
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(asset_entry(
                "ui.items",
                "拥有 {count} 件物品",
                ph_asset,
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(asset_entry(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .build()
            .expect("alt manifest");
        let patch = plan_i18n_locale_catalog_delta(&baseline_manifest, &alt_manifest, round)
            .expect("plan delta");
        bridge
            .apply_delta_patch(&patch)
            .expect("apply delta in PIE");

        bridge.exit_pie_session();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), host_hash);
        assert_eq!(bridge.capture_snapshot(), host_snapshot);
        assert!(bridge.events().is_empty());
        assert!(bridge.diagnostics().is_empty());
        assert!(bridge.history().is_empty());
    }
}

#[test]
fn strict_vs_safe_recover_handles_backup_self_heal_and_clean_baseline_degradation() {
    let tmp = TempStoreDir::new("safe_recover");
    let store = I18nLocaleCatalogDeltaPatchStore::open(&tmp.path).expect("open store");
    let (baseline_manifest, base_cat) = build_baseline_pair();

    let mut ph_int = BTreeMap::new();
    ph_int.insert(String::from("count"), I18nLocalePlaceholderType::Integer);

    let cat_v1 = I18nLocaleCatalogSnapshot::new(
        2,
        "game-core",
        "zh-Hans-CN",
        "en",
        [
            store_record(
                "ui.play",
                "自愈目标文案",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "ui.items",
                "拥有 {count} 件物品",
                ph_int.clone(),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
            ),
            store_record(
                "legal.terms",
                "用户服务协议",
                BTreeMap::new(),
                I18nLocaleMessageStatus::Locked,
                I18nLocaleMessageProtectionPolicy::LockContent,
            ),
        ],
    )
    .expect("cat v1");
    let snap_v1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_cat,
        &cat_v1,
        1,
        1,
        "patch-v1",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("snap v1");
    store.save_snapshot(&snap_v1).expect("save v1");

    // 模拟半写崩溃（保留 .bak 中的 v1）
    let snap_v2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
        &base_cat,
        &cat_v1,
        2,
        2,
        "patch-v2-halfwrite",
        BTreeSet::new(),
        BTreeMap::new(),
    )
    .expect("snap v2");
    let _ = store.save_snapshot_with_fault(
        &snap_v2,
        I18nLocaleCatalogDeltaPatchFaultInjection::SimulateHalfWriteCrash,
    );

    // 1. Strict 模式遇坏档直接报错
    let strict_err = I18nLocaleCatalogDeltaPatchRuntimeBridge::from_store_with_baseline(
        &store,
        baseline_manifest.clone(),
        I18nLocaleCatalogRuntimePolicy::default()
            .with_store_load_mode(I18nLocaleCatalogStoreLoadMode::Strict),
    )
    .expect_err("Strict mode must fail on half-write corrupt active file");
    assert_eq!(strict_err.error_code(), "store_error");

    // 2. SafeRecover 模式从 .bak 自愈恢复 v1
    let (recovered_bridge, outcome) =
        I18nLocaleCatalogDeltaPatchRuntimeBridge::from_store_with_baseline(
            &store,
            baseline_manifest.clone(),
            I18nLocaleCatalogRuntimePolicy::default()
                .with_store_load_mode(I18nLocaleCatalogStoreLoadMode::SafeRecover),
        )
        .expect("SafeRecover should heal from backup");
    assert_eq!(outcome.status, I18nLocaleCatalogTxStatus::Committed);
    assert_eq!(
        outcome.recovery_report.as_ref().unwrap().source,
        I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored
    );
    assert_eq!(
        recovered_bridge
            .active_message_entry("ui.play")
            .unwrap()
            .default_text,
        "自愈目标文案"
    );
    assert!(
        recovered_bridge
            .events()
            .iter()
            .any(|e| e.kind == I18nLocaleCatalogEventKind::StoreRecovered)
    );
    assert!(
        recovered_bridge
            .diagnostics()
            .iter()
            .any(|d| d.code == I18nLocaleCatalogDiagnosticCode::StoreLoadRecovered)
    );

    // 3. 彻底破坏主文件、备份与历史 -> SafeRecover 干净降级到基线
    fs::write(store.active_path(), "corrupted_active_bytes").expect("corrupt active");
    if store.active_backup_path().exists() {
        fs::write(store.active_backup_path(), "corrupted_bak_bytes").expect("corrupt bak");
    }
    if store.history_dir().exists() {
        for entry in fs::read_dir(store.history_dir()).expect("read history") {
            let entry = entry.expect("dir entry");
            if entry.path().is_file() {
                fs::write(entry.path(), "corrupted_hist_bytes").expect("corrupt hist");
            }
        }
    }

    let (degraded_bridge, degraded_out) =
        I18nLocaleCatalogDeltaPatchRuntimeBridge::from_store_with_baseline(
            &store,
            baseline_manifest.clone(),
            I18nLocaleCatalogRuntimePolicy::default()
                .with_store_load_mode(I18nLocaleCatalogStoreLoadMode::SafeRecover),
        )
        .expect("SafeRecover should cleanly degrade to baseline");
    assert_eq!(
        degraded_out.status,
        I18nLocaleCatalogTxStatus::DegradedToBaseline
    );
    assert_eq!(
        degraded_bridge.active_manifest().manifest_digest_hex(),
        baseline_manifest.manifest_digest_hex()
    );
    assert_eq!(degraded_bridge.stats().degraded_to_baseline_count, 1);
    assert!(
        degraded_bridge
            .diagnostics()
            .iter()
            .any(|d| d.code == I18nLocaleCatalogDiagnosticCode::StoreLoadDegradedToBaseline)
    );

    // 4. 快照 RON / JSON 往返、*_into 缓冲复用与未知字段/篡改检测
    let snap = degraded_bridge.capture_snapshot();
    assert!(snap.verify_self_digest());
    assert_eq!(
        snap.audit_gate_policy,
        I18nLocaleCatalogAuditGatePolicy::AllowWarning
    );

    let mut ron_buf = String::from("dirty_prefix");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert_eq!(ron_buf, snap.to_canonical_ron());
    assert!(!ron_buf.contains('\r'));
    assert_eq!(
        I18nLocaleCatalogRuntimeSnapshot::from_ron_str(&ron_buf).expect("parse RON"),
        snap
    );

    let mut json_buf = String::from("dirty_prefix");
    snap.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_buf, snap.to_deterministic_json(false));
    assert_eq!(
        I18nLocaleCatalogRuntimeSnapshot::from_json_str(&json_buf).expect("parse JSON"),
        snap
    );

    // 未知字段拒绝
    let bad_json = json_buf.replacen('{', "{\"extra_unknown\":1,", 1);
    let err = I18nLocaleCatalogRuntimeSnapshot::from_json_str(&bad_json)
        .expect_err("unknown field must be rejected");
    assert_eq!(err.error_code(), "parse_error");

    // 摘要篡改拒绝
    let tampered_json = json_buf.replace("game-core", "game-tampered");
    let err = I18nLocaleCatalogRuntimeSnapshot::from_json_str(&tampered_json)
        .expect_err("tampered snapshot must fail digest verification");
    assert_eq!(err.error_code(), "snapshot_digest_mismatch");
}

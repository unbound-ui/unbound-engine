use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::{
    EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME, ModManifestLockfileDeltaAssetChecksum,
    ModManifestLockfileDeltaCompatConstraint, ModManifestLockfileDeltaDependencyRef,
    ModManifestLockfileDeltaEngineVersionChange, ModManifestLockfileDeltaEntryChange,
    ModManifestLockfileDeltaEntryRecord, ModManifestLockfileDeltaLockLevel,
    ModManifestLockfileDeltaOpKind, ModManifestLockfileDeltaPatchBuildParams,
    ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaProtectedModChange,
    ModManifestLockfileDeltaProtectedModOpKind, ModManifestLockfileDeltaSignatureStatus,
    ModManifestLockfileDeltaSourceKind, ModManifestLockfileDeltaSourceRecord,
    mod_manifest_lockfile_delta_patch_history_file_name,
    parse_mod_manifest_lockfile_snapshot_from_json, parse_mod_manifest_lockfile_snapshot_from_ron,
    run_hub_args, save_mod_manifest_lockfile_delta_patch_snapshot,
    serialize_mod_manifest_lockfile_snapshot_to_canonical_json,
    serialize_mod_manifest_lockfile_snapshot_to_canonical_ron,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_mmldps_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_entry(
    mod_id: &str,
    version: &str,
    lock_level: ModManifestLockfileDeltaLockLevel,
    sig_status: ModManifestLockfileDeltaSignatureStatus,
) -> ModManifestLockfileDeltaEntryRecord {
    let mut assets = BTreeMap::new();
    assets.insert(
        String::from("scripts/main.lua"),
        ModManifestLockfileDeltaAssetChecksum {
            byte_len: 2048,
            content_blake3_hex: hex64('a'),
        },
    );
    let (signer, sig) = if sig_status.requires_signature_material() {
        (Some(hex64('b')), Some(hex64('c')))
    } else {
        (None, None)
    };
    let mut tags = BTreeSet::new();
    tags.insert(String::from("lockfile"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("tier"), String::from("prod"));
    ModManifestLockfileDeltaEntryRecord {
        mod_id: mod_id.to_owned(),
        version: version.to_owned(),
        load_order: 100,
        lock_level,
        manifest_blake3_hex: hex64('1'),
        content_blake3_hex: hex64('2'),
        assets,
        source: ModManifestLockfileDeltaSourceRecord {
            source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
            source_uri: format!("https://registry.unbound.dev/mods/{mod_id}/{version}.umd"),
            signature_status: sig_status,
            signer_fingerprint_hex: signer,
            signature_blake3_hex: sig,
        },
        compat: ModManifestLockfileDeltaCompatConstraint {
            min_engine_version: String::from("0.1.0"),
            max_engine_version: Some(String::from("0.9.0")),
        },
        dependencies: vec![ModManifestLockfileDeltaDependencyRef {
            mod_id: String::from("std.runtime"),
            min_version: String::from("1.0.0"),
            optional: false,
        }],
        tags,
        metadata,
    }
}

fn make_clean_snapshot(
    patch_id: &str,
    seq: u64,
    prev: Option<String>,
    with_notes: bool,
) -> ModManifestLockfileDeltaPatchSnapshot {
    let mod_id = format!("demo.mod{seq}");
    let mut entry_deltas = BTreeMap::new();
    entry_deltas.insert(
        mod_id.clone(),
        ModManifestLockfileDeltaEntryChange {
            mod_id: mod_id.clone(),
            kind: ModManifestLockfileDeltaOpKind::Add,
            before: None,
            after: Some(make_entry(
                &mod_id,
                "1.0.0",
                ModManifestLockfileDeltaLockLevel::Standard,
                ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
            )),
        },
    );
    let mut notes = BTreeMap::new();
    if with_notes {
        notes.insert(String::from("approved_by"), String::from("sec-lead"));
    }
    ModManifestLockfileDeltaPatchSnapshot::build(ModManifestLockfileDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("ws.prod"),
        base_revision: seq,
        target_revision: seq + 1,
        base_snapshot_blake3_hex: hex64('3'),
        target_snapshot_blake3_hex: hex64('4'),
        previous_snapshot_blake3_hex: prev,
        author: String::from("mod-ops"),
        reason: String::from("sync lockfile baseline"),
        engine_version_delta: None,
        entry_deltas,
        protected_mod_deltas: BTreeMap::new(),
        approval_notes: notes,
    })
    .expect("build clean snapshot")
}

fn make_blocked_snapshot(
    patch_id: &str,
    seq: u64,
    prev: Option<String>,
) -> ModManifestLockfileDeltaPatchSnapshot {
    let before_prot = make_entry(
        "core.kernel",
        "1.0.0",
        ModManifestLockfileDeltaLockLevel::Protected,
        ModManifestLockfileDeltaSignatureStatus::PinnedKeySignature,
    );
    let mut after_prot = before_prot.clone();
    after_prot.lock_level = ModManifestLockfileDeltaLockLevel::Standard;
    after_prot.source.signature_status = ModManifestLockfileDeltaSignatureStatus::Unsigned;
    after_prot.source.signer_fingerprint_hex = None;
    after_prot.source.signature_blake3_hex = None;

    let mut entry_deltas = BTreeMap::new();
    entry_deltas.insert(
        String::from("core.kernel"),
        ModManifestLockfileDeltaEntryChange {
            mod_id: String::from("core.kernel"),
            kind: ModManifestLockfileDeltaOpKind::Update,
            before: Some(before_prot),
            after: Some(after_prot),
        },
    );
    entry_deltas.insert(
        String::from("core.pinned"),
        ModManifestLockfileDeltaEntryChange {
            mod_id: String::from("core.pinned"),
            kind: ModManifestLockfileDeltaOpKind::Remove,
            before: Some(make_entry(
                "core.pinned",
                "1.0.0",
                ModManifestLockfileDeltaLockLevel::Pinned,
                ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
            )),
            after: None,
        },
    );

    let mut protected_mod_deltas = BTreeMap::new();
    protected_mod_deltas.insert(
        String::from("core.kernel"),
        ModManifestLockfileDeltaProtectedModChange {
            mod_id: String::from("core.kernel"),
            kind: ModManifestLockfileDeltaProtectedModOpKind::Remove,
        },
    );

    ModManifestLockfileDeltaPatchSnapshot::build(ModManifestLockfileDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("ws.prod"),
        base_revision: seq,
        target_revision: seq + 1,
        base_snapshot_blake3_hex: hex64('5'),
        target_snapshot_blake3_hex: hex64('6'),
        previous_snapshot_blake3_hex: prev,
        author: String::from("mod-ops"),
        reason: String::from("emergency lock override"),
        engine_version_delta: Some(ModManifestLockfileDeltaEngineVersionChange {
            before: String::from("0.1.0"),
            after: String::from("0.2.0"),
        }),
        entry_deltas,
        protected_mod_deltas,
        approval_notes: BTreeMap::new(),
    })
    .expect("build blocked snapshot")
}

fn run_args(args: &[&str]) -> Result<String, unbound_engine_hub::HubError> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    run_hub_args(&owned)
}

#[test]
fn inspect_verify_diff_audit_prune_end_to_end_across_formats_and_out() {
    let root = fresh_temp_dir("e2e");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, true);
    let s2 = make_clean_snapshot("patch-002", 2, Some(s1.content_blake3_hex.clone()), true);
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // inspect in json / ron / text + --out
    let out_json = root.join("reports/inspect.json");
    let out_json_str = out_json.to_string_lossy().into_owned();
    let inspect_json = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "inspect",
        &store_str,
        "--json",
        "--out",
        &out_json_str,
    ])
    .expect("inspect json");
    assert!(inspect_json.contains("\"action\":\"inspect\""));
    assert!(inspect_json.contains("\"active_status\":\"valid\""));
    assert_eq!(
        fs::read_to_string(&out_json).expect("read out"),
        inspect_json
    );

    let inspect_ron = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "inspect",
        "--store",
        &store_str,
        "--ron",
    ])
    .expect("inspect ron");
    assert!(inspect_ron.contains("action: \"inspect\","));

    let inspect_text = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "inspect",
        &store_str,
        "--format",
        "text",
    ])
    .expect("inspect text");
    assert!(inspect_text.contains("history_count: 2"));

    // verify strict + require-active + contiguous + chain
    let verify_out = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--require-active",
        "--require-contiguous-sequence",
        "--require-chain",
        "--json",
    ])
    .expect("verify strict");
    assert!(verify_out.contains("\"ok\":true"));

    // diff seq 1 -> 2
    let diff_out = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff 1->2");
    assert!(diff_out.contains("\"changed\":true"));
    assert!(diff_out.contains("\"policy_ok\":true"));

    // audit strict + require-approval-notes
    let audit_out = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "audit",
        &store_str,
        "--strict",
        "--require-approval-notes",
        "--ron",
    ])
    .expect("audit strict");
    assert!(audit_out.contains("ok: true,"));

    // prune dry-run vs apply (with active seq 2 protected)
    fs::create_dir_all(store.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME))
        .expect("create quarantine dir");
    fs::write(
        store
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("broken_01.corrupt"),
        "bad",
    )
    .expect("write corrupt 1");
    fs::write(
        store
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("broken_02.corrupt"),
        "bad",
    )
    .expect("write corrupt 2");
    fs::write(store.join("stale.tmp"), "tmp").expect("write tmp");
    fs::write(store.join("stale.bak"), "bak").expect("write bak");

    let prune_dry = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "1",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--dry-run",
        "--json",
    ])
    .expect("prune dry-run");
    assert!(prune_dry.contains("\"dry_run\":true"));
    assert!(prune_dry.contains("\"deleted_files\":[]"));
    assert!(store.join("stale.tmp").exists());

    let prune_apply = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "1",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--apply",
        "--json",
    ])
    .expect("prune apply");
    assert!(prune_apply.contains("\"dry_run\":false"));
    assert!(!store.join("stale.tmp").exists());
    assert!(!store.join("stale.bak").exists());
    assert!(
        store
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_manifest_lockfile_delta_patch_history_file_name(2))
            .exists()
    );
    assert!(
        !store
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_manifest_lockfile_delta_patch_history_file_name(1))
            .exists()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_144_on_tampering_broken_chain_and_strict_residuals() {
    let root = fresh_temp_dir("exit144");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, true);
    let s2 = make_clean_snapshot("patch-002", 2, Some(hex64('f')), true);
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // 断链触发 144
    let chain_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "verify",
        &store_str,
        "--require-chain",
        "--json",
    ])
    .expect_err("broken chain must fail");
    assert_eq!(
        chain_err.exit_code(),
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert_eq!(chain_err.exit_code(), 144);

    // 严格模式残留文件触发 144
    let store_res = root.join("store_res");
    save_mod_manifest_lockfile_delta_patch_snapshot(&store_res, &s1).expect("save s1");
    fs::write(store_res.join("leftover.tmp"), "junk").expect("write leftover");
    let res_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "verify",
        &store_res.to_string_lossy(),
        "--strict",
    ])
    .expect_err("strict residual must fail");
    assert_eq!(res_err.exit_code(), 144);

    // 篡改 active 内容触发 144
    let active_path = store.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered = raw.replace("sync lockfile baseline", "tampered lockfile baseline");
    fs::write(&active_path, tampered).expect("write tampered");
    let tamper_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "verify",
        &store_str,
    ])
    .expect_err("tampered active must fail");
    assert_eq!(tamper_err.exit_code(), 144);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_145_on_diff_and_audit_policy_violations() {
    let root = fresh_temp_dir("exit145");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, true);
    let s2 = make_blocked_snapshot("patch-002", 2, Some(s1.content_blake3_hex.clone()));
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s2).expect("save s2");
    let store_str = store.to_string_lossy().into_owned();

    let diff_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-blocked",
        "--fail-on-engine-version-change",
        "--fail-on-protected-entry-downgrade",
        "--fail-on-protected-entry-removal",
        "--fail-on-protected-mod-set-removal",
        "--fail-on-unsigned-or-revoked",
        "--json",
    ])
    .expect_err("diff policy gates must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
    assert_eq!(diff_err.exit_code(), 145);

    let audit_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "audit",
        &store_str,
        "--require-approval-notes",
        "--json",
    ])
    .expect_err("audit must fail on blocked patch");
    assert_eq!(audit_err.exit_code(), 145);

    // 放行全部策略项后 audit 通过
    let audit_ok = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "audit",
        &store_str,
        "--allow-blocked",
        "--allow-engine-version-change",
        "--allow-protected-entry-downgrade",
        "--allow-protected-entry-removal",
        "--allow-protected-mod-set-removal",
        "--allow-unsigned-or-revoked",
        "--json",
    ])
    .expect("audit with explicit allow flags should pass");
    assert!(audit_ok.contains("\"ok\":true"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_146_on_io_missing_sequence_and_bad_args_and_binary_exit_codes() {
    let root = fresh_temp_dir("exit146");
    let missing_dir = root.join("does_not_exist");

    let missing_err = run_args(&[
        "mod-manifest-lockfile-delta-patch-store",
        "inspect",
        &missing_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("missing dir must return 146");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );
    assert_eq!(missing_err.exit_code(), 146);

    let bad_action = run_args(&["mod-manifest-lockfile-delta-patch-store", "invalid-action"])
        .expect_err("unknown action must return 146");
    assert_eq!(bad_action.exit_code(), 146);

    // 验证 RON/JSON 确定性往返 + 真实二进制进程退出码（0 / 144 / 145 / 146）
    let store = root.join("bin_store");
    let s1 = make_clean_snapshot("patch-bin-1", 1, None, true);
    let json_text = serialize_mod_manifest_lockfile_snapshot_to_canonical_json(&s1);
    let from_json = parse_mod_manifest_lockfile_snapshot_from_json(&json_text).expect("parse json");
    let ron_text = serialize_mod_manifest_lockfile_snapshot_to_canonical_ron(&from_json);
    let from_ron = parse_mod_manifest_lockfile_snapshot_from_ron(&ron_text).expect("parse ron");
    assert_eq!(from_ron, s1);
    save_mod_manifest_lockfile_delta_patch_snapshot(&store, &s1).expect("save s1");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let ok_output = Command::new(bin)
        .args([
            "mod-manifest-lockfile-delta-patch-store",
            "verify",
            &store.to_string_lossy(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(ok_output.status.code(), Some(0));

    let missing_seq_output = Command::new(bin)
        .args([
            "mod-manifest-lockfile-delta-patch-store",
            "diff",
            &store.to_string_lossy(),
            "--from",
            "1",
            "--to",
            "999",
            "--json",
        ])
        .output()
        .expect("run hub binary missing seq");
    assert_eq!(missing_seq_output.status.code(), Some(146));

    // 二进制 145 退出码测试（受保护条目降级审计违规）
    let blocked_store = root.join("bin_blocked");
    let sb = make_blocked_snapshot("patch-bin-blk", 1, None);
    save_mod_manifest_lockfile_delta_patch_snapshot(&blocked_store, &sb).expect("save blocked");
    let audit_fail_output = Command::new(bin)
        .args([
            "mod-manifest-lockfile-delta-patch-store",
            "audit",
            &blocked_store.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run hub binary audit fail");
    assert_eq!(audit_fail_output.status.code(), Some(145));
    let audit_stdout = String::from_utf8(audit_fail_output.stdout).expect("utf-8 stdout");
    assert!(audit_stdout.trim_start().starts_with('{'));

    // 二进制 144 退出码测试（严格模式残留）
    fs::write(store.join("junk.tmp"), "x").expect("write junk");
    let verify_fail_output = Command::new(bin)
        .args([
            "mod-manifest-lockfile-delta-patch-store",
            "verify",
            &store.to_string_lossy(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run hub binary verify fail");
    assert_eq!(verify_fail_output.status.code(), Some(144));
    let verify_stdout = String::from_utf8(verify_fail_output.stdout).expect("utf-8 stdout");
    assert!(verify_stdout.trim_start().starts_with('{'));

    let _ = fs::remove_dir_all(&root);
}

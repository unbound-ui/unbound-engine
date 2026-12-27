use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    BatchModSavePolicyReport, ChecksumKind, MOD_SAVE_POLICY_SCHEMA_VERSION, ModFingerprintEntry,
    ModHazardKind, ModQuarantineManifest, ModSaveOpenDecision, ModSavePolicyConfig,
    ModSavePolicyMode, ModStackFingerprint, ModVersionRelation, POLICY_DIAG_CORRUPTED_SLOT,
    POLICY_DIAG_MANIFEST_HASH_DRIFT, POLICY_DIAG_PROTECTED_MOD_MISSING,
    POLICY_DIAG_QUARANTINE_READ_ONLY, POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED,
    POLICY_DIAG_SOFT_DEGRADE_MISSING, POLICY_DIAG_STRICT_BLOCKED, POLICY_DIAG_VERSION_DOWNGRADE,
    POLICY_DIAG_VFS_HASH_DRIFT, PayloadEncoding, PersistError, SaveCodec, SaveSlotManager,
    SlotPreview, compare_mod_versions, evaluate_envelopes_mod_policy,
    evaluate_slot_directory_mod_policy, evaluate_slot_mod_policy, evaluate_slots_mod_policy,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicySavePayload {
    chapter: String,
    turn: u64,
    gold: u32,
}

fn sample_hash(seed: u8) -> [u8; 32] {
    *blake3::hash(&[seed, seed.wrapping_mul(41), 0x7D]).as_bytes()
}

fn mod_entry(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
    ModFingerprintEntry::new(id, version, sample_hash(seed)).expect("valid mod entry")
}

fn sample_preview(label: &str, ticks: u64) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("zone"), String::from("citadel"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: ticks,
        saved_epoch_secs: 1_736_000_000,
        tags,
    }
}

fn sample_save(chapter: &str, turn: u64, gold: u32) -> PolicySavePayload {
    PolicySavePayload {
        chapter: chapter.to_owned(),
        turn,
        gold,
    }
}

#[test]
fn exact_match_and_legacy_baseline_allow_read_write_in_all_modes() {
    let runtime = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.2.0", 1),
            mod_entry("beta.quests", "2.0.1", 2),
        ],
        sample_hash(50),
    )
    .expect("runtime fp");

    for config in [
        ModSavePolicyConfig::strict(),
        ModSavePolicyConfig::soft_degrade_missing(),
        ModSavePolicyConfig::quarantine_read_only(),
    ] {
        let eval = evaluate_slot_mod_policy("slot_exact", Some(&runtime), Some(&runtime), &config)
            .expect("exact evaluation");
        assert_eq!(eval.decision, ModSaveOpenDecision::AllowReadWrite);
        assert!(eval.is_openable());
        assert!(eval.writable);
        assert!(!eval.quarantined);
        assert!(eval.hazards.is_empty());
        assert!(eval.diagnostic_codes.is_empty());

        let legacy = evaluate_slot_mod_policy("slot_legacy", None, None, &config)
            .expect("legacy vanilla evaluation");
        assert_eq!(legacy.decision, ModSaveOpenDecision::AllowReadWrite);
        assert!(legacy.legacy_baseline);
        assert!(legacy.writable);
        assert!(!legacy.quarantined);
    }
}

#[test]
fn missing_mod_soft_degrade_respects_protected_mods_and_missing_limit() {
    let runtime =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "1.0.0", 1)], sample_hash(10))
            .expect("runtime fp");

    let saved_missing_two = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.cosmetic", "1.0.0", 2),
            mod_entry("gamma.ui", "1.0.0", 3),
        ],
        sample_hash(11),
    )
    .expect("saved fp");

    // Default soft degrade allows stripping missing optional mods (even when VFS hash shifts).
    let soft_cfg = ModSavePolicyConfig::soft_degrade_missing();
    let soft_eval = evaluate_slot_mod_policy(
        "slot_soft",
        Some(&saved_missing_two),
        Some(&runtime),
        &soft_cfg,
    )
    .expect("soft eval");
    assert_eq!(soft_eval.decision, ModSaveOpenDecision::AllowSoftDegraded);
    assert!(soft_eval.writable);
    assert!(!soft_eval.quarantined);
    assert_eq!(
        soft_eval.degraded_missing_mods,
        vec![String::from("beta.cosmetic"), String::from("gamma.ui")]
    );
    assert!(
        soft_eval
            .diagnostic_codes
            .contains(&String::from(POLICY_DIAG_SOFT_DEGRADE_MISSING))
    );

    // Protected mod missing must force BlockAndQuarantine even in SoftDegradeMissing mode.
    let mut protected_cfg = ModSavePolicyConfig::soft_degrade_missing();
    protected_cfg.protected_mod_ids = BTreeSet::from([String::from("beta.cosmetic")]);
    let protected_eval = evaluate_slot_mod_policy(
        "slot_protected",
        Some(&saved_missing_two),
        Some(&runtime),
        &protected_cfg,
    )
    .expect("protected eval");
    assert_eq!(
        protected_eval.decision,
        ModSaveOpenDecision::BlockAndQuarantine
    );
    assert!(!protected_eval.is_openable());
    assert!(protected_eval.quarantined);
    assert!(
        protected_eval
            .diagnostic_codes
            .contains(&String::from(POLICY_DIAG_PROTECTED_MOD_MISSING))
    );

    // Exceeding max_soft_degrade_missing_mods must also force BlockAndQuarantine.
    let mut limited_cfg = ModSavePolicyConfig::soft_degrade_missing();
    limited_cfg.max_soft_degrade_missing_mods = Some(1);
    let limited_eval = evaluate_slot_mod_policy(
        "slot_limited",
        Some(&saved_missing_two),
        Some(&runtime),
        &limited_cfg,
    )
    .expect("limited eval");
    assert_eq!(
        limited_eval.decision,
        ModSaveOpenDecision::BlockAndQuarantine
    );
    assert!(
        limited_eval
            .diagnostic_codes
            .contains(&String::from(POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED))
    );
}

#[test]
fn version_downgrade_and_hash_drift_block_in_strict_and_soft_modes_but_open_ro_in_quarantine_mode()
{
    assert_eq!(
        compare_mod_versions("2.1.0", "2.0.9").expect("semver"),
        ModVersionRelation::Downgraded
    );
    assert_eq!(
        compare_mod_versions("1.0.0", "1.0.0-beta.2").expect("semver"),
        ModVersionRelation::Downgraded
    );
    assert_eq!(
        compare_mod_versions("1.0.0-alpha.2", "1.0.0-alpha.10").expect("semver"),
        ModVersionRelation::Upgraded
    );

    let runtime = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.5.0", 1),
            mod_entry("beta.rules", "1.0.0", 2),
        ],
        sample_hash(200),
    )
    .expect("runtime");

    let saved_downgraded = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "2.0.0", 1),
            mod_entry("beta.rules", "1.0.0", 2),
        ],
        sample_hash(200),
    )
    .expect("downgraded");

    let saved_manifest_drift = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.5.0", 1),
            mod_entry("beta.rules", "1.0.0", 99),
        ],
        sample_hash(200),
    )
    .expect("manifest drift");

    let saved_vfs_drift = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.5.0", 1),
            mod_entry("beta.rules", "1.0.0", 2),
        ],
        sample_hash(201),
    )
    .expect("vfs drift");

    for config in [
        ModSavePolicyConfig::strict(),
        ModSavePolicyConfig::soft_degrade_missing(),
    ] {
        let dg = evaluate_slot_mod_policy(
            "s_downgrade",
            Some(&saved_downgraded),
            Some(&runtime),
            &config,
        )
        .expect("dg");
        assert_eq!(dg.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert_eq!(dg.downgraded_mods, vec![String::from("alpha.core")]);
        assert!(
            dg.diagnostic_codes
                .contains(&String::from(POLICY_DIAG_VERSION_DOWNGRADE))
        );

        let md = evaluate_slot_mod_policy(
            "s_manifest_drift",
            Some(&saved_manifest_drift),
            Some(&runtime),
            &config,
        )
        .expect("md");
        assert_eq!(md.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert_eq!(md.hash_drifted_mods, vec![String::from("beta.rules")]);
        assert!(
            md.diagnostic_codes
                .contains(&String::from(POLICY_DIAG_MANIFEST_HASH_DRIFT))
        );

        let vd = evaluate_slot_mod_policy(
            "s_vfs_drift",
            Some(&saved_vfs_drift),
            Some(&runtime),
            &config,
        )
        .expect("vd");
        assert_eq!(vd.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert!(vd.vfs_hash_drifted);
        assert!(
            vd.diagnostic_codes
                .contains(&String::from(POLICY_DIAG_VFS_HASH_DRIFT))
        );
    }

    // Under QuarantineReadOnly mode, all three open read-only and appear in quarantine manifest.
    let ro_cfg = ModSavePolicyConfig::quarantine_read_only();
    let ro_report = evaluate_slots_mod_policy(
        [
            ("s_vfs_drift", Some(&saved_vfs_drift)),
            ("s_downgrade", Some(&saved_downgraded)),
            ("s_manifest_drift", Some(&saved_manifest_drift)),
        ],
        Some(&runtime),
        &ro_cfg,
    )
    .expect("ro batch");

    assert_eq!(ro_report.schema_version, MOD_SAVE_POLICY_SCHEMA_VERSION);
    assert_eq!(ro_report.quarantine_read_only_count, 3);
    assert_eq!(ro_report.blocked_count, 0);
    assert_eq!(ro_report.quarantine_manifest.total_quarantined, 3);
    assert_eq!(ro_report.quarantine_manifest.read_only_openable_count, 3);
    assert_eq!(ro_report.quarantine_manifest.hard_blocked_count, 0);
    for entry in ro_report.quarantine_manifest.entries.values() {
        assert_eq!(entry.decision, ModSaveOpenDecision::OpenQuarantineReadOnly);
        assert!(entry.read_only_allowed);
        assert!(
            entry
                .reason_codes
                .contains(&String::from(POLICY_DIAG_QUARANTINE_READ_ONLY))
        );
    }
}

#[test]
fn multi_slot_quarantine_manifest_is_byte_identical_across_input_orders_and_buffer_reuse() {
    let runtime = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "1.2.0", 2),
        ],
        sample_hash(70),
    )
    .expect("runtime");

    let saved_ok = runtime.clone();
    let saved_missing = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "1.2.0", 2),
            mod_entry("delta.cosmetic", "1.0.0", 4),
        ],
        sample_hash(71),
    )
    .expect("missing");
    let saved_downgrade = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.combat", "2.0.0", 2),
        ],
        sample_hash(70),
    )
    .expect("downgrade");
    let saved_drift = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 88),
            mod_entry("beta.combat", "1.2.0", 2),
        ],
        sample_hash(70),
    )
    .expect("drift");

    let cfg = ModSavePolicyConfig::soft_degrade_missing();

    let report_order_1 = evaluate_slots_mod_policy(
        [
            ("slot_04_drift", Some(&saved_drift)),
            ("slot_01_ok", Some(&saved_ok)),
            ("slot_03_downgrade", Some(&saved_downgrade)),
            ("slot_02_missing", Some(&saved_missing)),
        ],
        Some(&runtime),
        &cfg,
    )
    .expect("order 1");

    let report_order_2 = evaluate_slots_mod_policy(
        [
            ("slot_02_missing", Some(&saved_missing)),
            ("slot_03_downgrade", Some(&saved_downgrade)),
            ("slot_01_ok", Some(&saved_ok)),
            ("slot_04_drift", Some(&saved_drift)),
        ],
        Some(&runtime),
        &cfg,
    )
    .expect("order 2");

    assert_eq!(report_order_1.total_slots, 4);
    assert_eq!(report_order_1.allow_read_write_count, 1);
    assert_eq!(report_order_1.allow_soft_degraded_count, 1);
    assert_eq!(report_order_1.blocked_count, 2);
    assert_eq!(report_order_1.quarantine_manifest.total_quarantined, 2);
    assert_eq!(
        report_order_1.quarantine_manifest.policy_mode,
        ModSavePolicyMode::SoftDegradeMissing
    );

    assert_eq!(report_order_1, report_order_2);
    assert_eq!(report_order_1.report_digest, report_order_2.report_digest);
    assert_eq!(
        report_order_1.quarantine_manifest.manifest_digest,
        report_order_2.quarantine_manifest.manifest_digest
    );

    // Byte-for-byte JSON & RON consistency across input orders and buffer reuse.
    let expected_report_json = report_order_1.to_canonical_json_string();
    let expected_manifest_json = report_order_1
        .quarantine_manifest
        .to_canonical_json_string();
    let expected_report_ron = report_order_1
        .to_canonical_ron_string()
        .expect("report ron");
    let expected_manifest_ron = report_order_1
        .quarantine_manifest
        .to_canonical_ron_string()
        .expect("manifest ron");

    assert!(!expected_report_json.contains('\r'));
    assert!(!expected_manifest_json.contains('\r'));
    assert!(!expected_report_ron.contains('\r'));
    assert!(!expected_manifest_ron.contains('\r'));

    assert_eq!(
        expected_report_json,
        report_order_2.to_canonical_json_string()
    );
    assert_eq!(
        expected_manifest_json,
        report_order_2
            .quarantine_manifest
            .to_canonical_json_string()
    );
    assert_eq!(
        expected_report_ron,
        report_order_2
            .to_canonical_ron_string()
            .expect("report ron 2")
    );
    assert_eq!(
        expected_manifest_ron,
        report_order_2
            .quarantine_manifest
            .to_canonical_ron_string()
            .expect("manifest ron 2")
    );

    let mut reusable_buf = String::with_capacity(4096);
    reusable_buf.push_str("garbage_prefix_that_must_be_cleared");
    let cap_before = reusable_buf.capacity();

    report_order_1.to_canonical_json_into(&mut reusable_buf);
    assert_eq!(reusable_buf, expected_report_json);

    report_order_2
        .quarantine_manifest
        .to_canonical_json_into(&mut reusable_buf);
    assert_eq!(reusable_buf, expected_manifest_json);

    report_order_1
        .to_canonical_ron_into(&mut reusable_buf)
        .expect("ron into");
    assert_eq!(reusable_buf, expected_report_ron);
    let roundtrip_report =
        BatchModSavePolicyReport::from_ron_str(&reusable_buf, "roundtrip_report")
            .expect("decode report");
    assert_eq!(roundtrip_report, report_order_1);

    report_order_2
        .quarantine_manifest
        .to_canonical_ron_into(&mut reusable_buf)
        .expect("manifest ron into");
    assert_eq!(reusable_buf, expected_manifest_ron);
    let roundtrip_manifest =
        ModQuarantineManifest::from_ron_str(&reusable_buf, "roundtrip_manifest")
            .expect("decode manifest");
    assert_eq!(roundtrip_manifest, report_order_2.quarantine_manifest);
    assert!(reusable_buf.capacity() >= cap_before);

    // Duplicate slot name in batch input must be rejected deterministically.
    let dup_err = evaluate_slots_mod_policy(
        [("dup_slot", Some(&saved_ok)), ("dup_slot", Some(&saved_ok))],
        Some(&runtime),
        &cfg,
    );
    assert!(matches!(dup_err, Err(PersistError::MalformedPayload(_))));
}

#[test]
fn directory_and_envelope_policy_audit_quarantines_corrupted_and_incompatible_slots() {
    let dir = TempDir::new().expect("tempdir");
    let mut mgr = SaveSlotManager::new(dir.path()).expect("manager");
    let codec = SaveCodec::<PolicySavePayload>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);

    let runtime =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "1.0.0", 1)], sample_hash(90))
            .expect("runtime");

    let saved_missing = ModStackFingerprint::new(
        vec![
            mod_entry("alpha.core", "1.0.0", 1),
            mod_entry("beta.extra", "1.0.0", 2),
        ],
        sample_hash(91),
    )
    .expect("missing");

    let saved_downgrade =
        ModStackFingerprint::new(vec![mod_entry("alpha.core", "2.0.0", 1)], sample_hash(90))
            .expect("downgrade");

    mgr.save_slot_with_mod_fingerprint(
        "s01_exact",
        &codec,
        &sample_save("act1", 1, 100),
        &sample_preview("Exact", 10),
        &runtime,
    )
    .expect("save exact");
    mgr.save_slot_with_mod_fingerprint(
        "s02_missing",
        &codec,
        &sample_save("act2", 2, 200),
        &sample_preview("Missing", 20),
        &saved_missing,
    )
    .expect("save missing");
    mgr.save_slot_with_mod_fingerprint(
        "s03_downgrade",
        &codec,
        &sample_save("act3", 3, 300),
        &sample_preview("Downgrade", 30),
        &saved_downgrade,
    )
    .expect("save downgrade");
    fs::write(dir.path().join("s04_corrupt.ubnd"), b"not-a-valid-ubnd").expect("write corrupt");

    // Directory evaluation under QuarantineReadOnly: corrupt slot stays BlockAndQuarantine,
    // while incompatible slots open read-only.
    let ro_report = evaluate_slot_directory_mod_policy(
        dir.path(),
        Some(&runtime),
        &ModSavePolicyConfig::quarantine_read_only(),
    )
    .expect("dir ro report");
    assert_eq!(ro_report.total_slots, 4);
    assert_eq!(ro_report.allow_read_write_count, 1);
    assert_eq!(ro_report.quarantine_read_only_count, 2);
    assert_eq!(ro_report.blocked_count, 1);
    assert_eq!(ro_report.quarantine_manifest.total_quarantined, 3);
    assert_eq!(ro_report.quarantine_manifest.read_only_openable_count, 2);
    assert_eq!(ro_report.quarantine_manifest.hard_blocked_count, 1);
    assert_eq!(
        ro_report.entries["s04_corrupt"].decision,
        ModSaveOpenDecision::BlockAndQuarantine
    );
    assert!(
        ro_report.entries["s04_corrupt"]
            .hazards
            .iter()
            .any(|h| h.kind == ModHazardKind::CorruptedEnvelope)
    );
    assert!(
        ro_report.entries["s04_corrupt"]
            .diagnostic_codes
            .contains(&String::from(POLICY_DIAG_CORRUPTED_SLOT))
    );

    // Same directory evaluated via in-memory envelopes under StrictBlock must match counts.
    let mut envelopes = BTreeMap::new();
    for slot in ["s01_exact", "s02_missing", "s03_downgrade", "s04_corrupt"] {
        let bytes = fs::read(dir.path().join(format!("{slot}.ubnd"))).expect("read slot");
        envelopes.insert(slot.to_owned(), bytes);
    }
    let strict_dir = evaluate_slot_directory_mod_policy(
        dir.path(),
        Some(&runtime),
        &ModSavePolicyConfig::strict(),
    )
    .expect("strict dir");
    let strict_mem =
        evaluate_envelopes_mod_policy(&envelopes, Some(&runtime), &ModSavePolicyConfig::strict())
            .expect("strict mem");

    assert_eq!(strict_dir.report_digest, strict_mem.report_digest);
    assert_eq!(strict_dir.allow_read_write_count, 1);
    assert_eq!(strict_dir.blocked_count, 3);
    assert!(
        strict_dir.entries["s02_missing"]
            .diagnostic_codes
            .contains(&String::from(POLICY_DIAG_STRICT_BLOCKED))
    );

    let diag = strict_dir.to_diagnostic_report();
    assert_eq!(diag.error_count(), 3);
}

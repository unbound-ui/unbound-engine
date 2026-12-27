use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, MAX_ACTIVE_MODS, ModFingerprintEntry, ModMismatchKind, ModMismatchPolicy,
    ModStackFingerprint, PayloadEncoding, PersistError, SLOT_ACTIVE_MODS_DIGEST_TAG,
    SLOT_MOD_FINGERPRINT_TAG, SaveCodec, SaveSlotManager, SlotPreview,
    check_preview_mod_compatibility, compare_mod_fingerprints, diagnose_persist_error,
    format_digest_hex_32, parse_digest_hex_32, peek_header,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleWorldSave {
    chapter: String,
    turn: u64,
    flags: BTreeMap<String, bool>,
}

fn sample_hash(seed: u8) -> [u8; 32] {
    *blake3::hash(&[seed, seed.wrapping_mul(31), 0xA5]).as_bytes()
}

fn sample_preview(label: &str) -> SlotPreview {
    let mut tags = BTreeMap::new();
    tags.insert(String::from("zone"), String::from("citadel"));
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks: 7_200,
        saved_epoch_secs: 1_735_000_000,
        tags,
    }
}

fn sample_world(chapter: &str, turn: u64) -> SampleWorldSave {
    let mut flags = BTreeMap::new();
    flags.insert(String::from("boss_cleared"), true);
    flags.insert(String::from("portal_open"), false);
    SampleWorldSave {
        chapter: chapter.to_owned(),
        turn,
        flags,
    }
}

#[test]
fn legacy_save_without_mod_fingerprint_stays_backward_compatible() {
    let codec = SaveCodec::<SampleWorldSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let data = sample_world("act_1", 42);
    let legacy_preview = sample_preview("Legacy Slot");
    let bytes = codec.encode(&data, &legacy_preview).expect("encode legacy");

    let header = peek_header(&bytes).expect("peek legacy header");
    assert!(
        header
            .preview
            .mod_fingerprint()
            .expect("parse fp")
            .is_none()
    );

    let checked_none = codec
        .decode_with_mod_check(&bytes, None, ModMismatchPolicy::Strict)
        .expect("legacy save with None runtime should pass Strict");
    assert_eq!(checked_none.loaded.data, data);
    assert!(checked_none.mod_report.legacy_baseline);
    assert!(checked_none.mod_report.is_compatible());

    let vanilla = ModStackFingerprint::vanilla(sample_hash(1));
    let checked_vanilla = codec
        .decode_with_mod_check(&bytes, Some(&vanilla), ModMismatchPolicy::Strict)
        .expect("legacy save with vanilla runtime should pass Strict");
    assert!(checked_vanilla.mod_report.legacy_baseline);
    assert!(checked_vanilla.mod_report.is_compatible());

    let modded_runtime = ModStackFingerprint::new(
        vec![ModFingerprintEntry::new("combat.rebalance", "1.0.0", sample_hash(2)).unwrap()],
        sample_hash(3),
    )
    .unwrap();
    let strict_err = codec
        .decode_with_mod_check(&bytes, Some(&modded_runtime), ModMismatchPolicy::Strict)
        .expect_err("legacy save into modded runtime must fail Strict");
    match strict_err {
        PersistError::ModStackIncompatible { ref report } => {
            assert!(report.legacy_baseline);
            assert_eq!(report.mismatch_count(), 1);
            assert!(matches!(
                &report.mismatches[0],
                ModMismatchKind::ExtraMod { mod_id, .. } if mod_id == "combat.rebalance"
            ));
            let diag = diagnose_persist_error(None, "slot_legacy", &strict_err);
            assert_eq!(diag.code, "MOD_STACK_INCOMPATIBLE");
        }
        other => panic!("unexpected error: {other}"),
    }

    let warn_loaded = codec
        .decode_with_mod_check(&bytes, Some(&modded_runtime), ModMismatchPolicy::Warn)
        .expect("legacy save into modded runtime must succeed under Warn");
    assert_eq!(warn_loaded.loaded.data, data);
    assert!(!warn_loaded.mod_report.is_compatible());
    assert_eq!(warn_loaded.mod_report.mismatch_count(), 1);
}

#[test]
fn multi_mod_fingerprint_roundtrips_bit_identically_and_syncs_slot_index() {
    let mod_a = ModFingerprintEntry::new("alpha.core", "1.2.0", sample_hash(11)).unwrap();
    let mod_b = ModFingerprintEntry::from_hex(
        "beta.graphics",
        "0.9.4-rc.1",
        &format_digest_hex_32(&sample_hash(12)),
    )
    .unwrap();
    let mod_c = ModFingerprintEntry::new("gamma.audio_hd", "3.0.0", sample_hash(13)).unwrap();
    let vfs_hash = sample_hash(99);

    let fp_from_unsorted = ModStackFingerprint::from_unsorted(
        vec![mod_c.clone(), mod_a.clone(), mod_b.clone()],
        vfs_hash,
    )
    .unwrap();
    let fp_sorted = ModStackFingerprint::new(vec![mod_a, mod_b, mod_c], vfs_hash).unwrap();
    assert_eq!(fp_from_unsorted, fp_sorted);
    assert_eq!(
        fp_from_unsorted.compute_stack_digest().unwrap(),
        fp_sorted.compute_stack_digest().unwrap()
    );

    let mut preview = sample_preview("Modded Campaign");
    preview.set_mod_fingerprint(&fp_sorted).unwrap();
    assert!(preview.tags.contains_key(SLOT_MOD_FINGERPRINT_TAG));
    assert_eq!(
        preview.tags.get(SLOT_ACTIVE_MODS_DIGEST_TAG),
        Some(&fp_sorted.compute_stack_digest_hex().unwrap())
    );

    for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
        let codec = SaveCodec::<SampleWorldSave>::new(1, encoding, ChecksumKind::Blake3);
        let data = sample_world("act_2", 128);
        let digest = codec
            .verify_deterministic_roundtrip(&data, &preview)
            .expect("bit-identical envelope roundtrip");
        let bytes_a = codec
            .encode_with_mod_fingerprint(&data, &sample_preview("Modded Campaign"), &fp_sorted)
            .unwrap();
        let bytes_b = codec.encode(&data, &preview).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(*blake3::hash(&bytes_a).as_bytes(), digest);

        let checked = codec
            .decode_with_mod_check(&bytes_a, Some(&fp_sorted), ModMismatchPolicy::Strict)
            .expect("exact mod stack passes Strict");
        assert!(checked.mod_report.is_compatible());
        assert_eq!(
            checked.loaded.header.preview.mod_fingerprint().unwrap(),
            Some(fp_sorted.clone())
        );
    }

    let dir = TempDir::new().expect("tempdir");
    let mut mgr = SaveSlotManager::new(dir.path()).expect("manager");
    let codec = SaveCodec::<SampleWorldSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let data = sample_world("act_3", 256);
    mgr.save_slot_with_mod_fingerprint(
        "slot_modded",
        &codec,
        &data,
        &sample_preview("Indexed Modded Slot"),
        &fp_sorted,
    )
    .expect("save slot with mod fingerprint");

    let metas = mgr.list_slots().expect("list slots");
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].mod_fingerprint().unwrap(), Some(fp_sorted.clone()));

    let index = mgr.load_or_rebuild_index().expect("load index");
    let entry = index
        .document
        .slots
        .get("slot_modded")
        .expect("slot in index");
    assert_eq!(
        entry.active_mods_digest,
        Some(fp_sorted.compute_stack_digest_hex().unwrap())
    );

    let mut cleared = preview.clone();
    cleared.clear_mod_fingerprint();
    assert!(cleared.mod_fingerprint().unwrap().is_none());
    assert!(!cleared.tags.contains_key(SLOT_ACTIVE_MODS_DIGEST_TAG));
}

#[test]
fn slot_manager_load_detects_all_five_mismatch_classes_under_strict_and_warn() {
    let dir = TempDir::new().expect("tempdir");
    let mut mgr = SaveSlotManager::new(dir.path()).expect("manager");
    let codec = SaveCodec::<SampleWorldSave>::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);

    let saved_fp = ModStackFingerprint::new(
        vec![
            ModFingerprintEntry::new("alpha.missing", "1.0.0", sample_hash(1)).unwrap(),
            ModFingerprintEntry::new("beta.versioned", "1.0.0", sample_hash(2)).unwrap(),
            ModFingerprintEntry::new("gamma.tampered", "1.0.0", sample_hash(3)).unwrap(),
        ],
        sample_hash(50),
    )
    .unwrap();
    let data = sample_world("act_4", 999);
    mgr.save_slot_with_mod_fingerprint(
        "slot_diag",
        &codec,
        &data,
        &sample_preview("Diagnostic Save"),
        &saved_fp,
    )
    .expect("save slot");

    let runtime_fp = ModStackFingerprint::new(
        vec![
            ModFingerprintEntry::new("beta.versioned", "1.1.0", sample_hash(2)).unwrap(),
            ModFingerprintEntry::new("delta.extra", "0.5.0", sample_hash(4)).unwrap(),
            ModFingerprintEntry::new("gamma.tampered", "1.0.0", sample_hash(30)).unwrap(),
        ],
        sample_hash(51),
    )
    .unwrap();

    let strict_err = mgr
        .load_slot_with_mod_check(
            "slot_diag",
            &codec,
            Some(&runtime_fp),
            ModMismatchPolicy::Strict,
        )
        .expect_err("Strict must reject mismatched mod stack");
    let strict_report = match strict_err {
        PersistError::ModStackIncompatible { report } => report,
        other => panic!("expected ModStackIncompatible, got {other}"),
    };
    assert_eq!(strict_report.mismatch_count(), 5);

    let warn_loaded = mgr
        .load_slot_with_mod_check(
            "slot_diag",
            &codec,
            Some(&runtime_fp),
            ModMismatchPolicy::Warn,
        )
        .expect("Warn must return data plus structured diagnostics");
    assert_eq!(warn_loaded.outcome.loaded.data, data);
    assert_eq!(warn_loaded.mod_report, *strict_report);
    assert_eq!(
        warn_loaded.mod_report.summary_lines(),
        strict_report.summary_lines()
    );
    assert!(matches!(
        &warn_loaded.mod_report.mismatches[0],
        ModMismatchKind::MissingMod { mod_id, .. } if mod_id == "alpha.missing"
    ));
    assert!(matches!(
        &warn_loaded.mod_report.mismatches[1],
        ModMismatchKind::VersionMismatch { mod_id, .. } if mod_id == "beta.versioned"
    ));
    assert!(matches!(
        &warn_loaded.mod_report.mismatches[2],
        ModMismatchKind::ExtraMod { mod_id, .. } if mod_id == "delta.extra"
    ));
    assert!(matches!(
        &warn_loaded.mod_report.mismatches[3],
        ModMismatchKind::ManifestDigestMismatch { mod_id, .. } if mod_id == "gamma.tampered"
    ));
    assert!(matches!(
        &warn_loaded.mod_report.mismatches[4],
        ModMismatchKind::VfsSnapshotHashMismatch { .. }
    ));

    let vfs_only_runtime = ModStackFingerprint::new(saved_fp.active_mods.clone(), sample_hash(77))
        .expect("same mods different vfs hash");
    let vfs_only_report =
        compare_mod_fingerprints(Some(&saved_fp), Some(&vfs_only_runtime)).unwrap();
    assert_eq!(vfs_only_report.mismatch_count(), 1);
    assert!(matches!(
        &vfs_only_report.mismatches[0],
        ModMismatchKind::VfsSnapshotHashMismatch { .. }
    ));
}

#[test]
fn validation_rejects_malformed_hex_overflow_and_corrupted_preview_tag() {
    assert!(parse_digest_hex_32("ABCD", "test").is_err());
    let upper = format_digest_hex_32(&sample_hash(1)).to_uppercase();
    assert!(parse_digest_hex_32(&upper, "test").is_err());

    let mut too_many = Vec::with_capacity(MAX_ACTIVE_MODS + 1);
    for idx in 0..=MAX_ACTIVE_MODS {
        too_many.push(
            ModFingerprintEntry::new(format!("mod_{idx:03}"), "1.0.0", sample_hash(idx as u8))
                .unwrap(),
        );
    }
    assert!(matches!(
        ModStackFingerprint::new(too_many, sample_hash(200)),
        Err(PersistError::MalformedPayload(_))
    ));

    let mut bad_preview = sample_preview("Corrupt Tag");
    bad_preview.tags.insert(
        String::from(SLOT_MOD_FINGERPRINT_TAG),
        String::from("(schema_version: 1, unknown_field: 42)"),
    );
    assert!(check_preview_mod_compatibility(&bad_preview, None, ModMismatchPolicy::Warn).is_err());
}

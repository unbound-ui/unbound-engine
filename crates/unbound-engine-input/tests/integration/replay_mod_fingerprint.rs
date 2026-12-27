use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, LayeredWorldHash};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputError, InputSourceKind,
    REPLAY_DIGEST_HEX_LEN, REPLAY_FORMAT_VERSION_V1, REPLAY_FORMAT_VERSION_V2,
    REPLAY_FORMAT_VERSION_V3, REPLAY_MAX_ACTIVE_MODS, REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION,
    ReplayFile, ReplayHeader, ReplayModEntryFingerprint, ReplayModMismatchKind,
    ReplayModMismatchPolicy, ReplayModStackFingerprint, ReplayPlayer, ReplayRecorder,
    ReplayTailWindow, check_replay_mod_compatibility, compare_replay_mod_fingerprints,
    format_digest_hex_32, format_digest_hex_32_buf, format_digest_hex_32_into, parse_digest_hex_32,
    validate_replay_mod_id, validate_replay_mod_version,
};

fn sample_hash(seed: u8) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&[seed, seed.wrapping_mul(31), seed ^ 0x5A]);
    hasher.finalize()
}

fn sample_layered_hash(seed: u8) -> LayeredWorldHash {
    LayeredWorldHash::from_layers(
        sample_hash(seed),
        sample_hash(seed.wrapping_add(1)),
        sample_hash(seed.wrapping_add(2)),
        sample_hash(seed.wrapping_add(3)),
        sample_hash(seed.wrapping_add(4)),
        sample_hash(seed.wrapping_add(5)),
    )
}

fn make_entry(id: &str, version: &str, seed: u8) -> ReplayModEntryFingerprint {
    ReplayModEntryFingerprint::new(id, version, sample_hash(seed))
        .unwrap_or_else(|err| panic!("failed to construct mod entry {id}: {err}"))
}

fn make_sample_replay(header: ReplayHeader) -> ReplayFile {
    let jump = ActionId::from_name("jump");
    let mut recorder = ReplayRecorder::new(header);
    let mut actions = BTreeMap::new();
    actions.insert(
        jump,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    recorder
        .record_tick(&ActionSnapshot {
            tick: 1,
            active_source: InputSourceKind::KeyboardMouse,
            actions,
        })
        .unwrap_or_else(|err| panic!("record_tick failed: {err}"));
    recorder
        .record_layered_checkpoint(1, sample_layered_hash(10))
        .unwrap_or_else(|err| panic!("record_layered_checkpoint failed: {err}"));
    recorder
        .finish_layered(2, sample_layered_hash(20))
        .unwrap_or_else(|err| panic!("finish_layered failed: {err}"))
}

#[test]
fn legacy_v1_and_v2_replays_decode_without_mod_fingerprint_and_stay_byte_identical() {
    let v1_header = ReplayHeader {
        format_version: REPLAY_FORMAT_VERSION_V1,
        ..ReplayHeader::new(42, "0.1.0", "legacy_v1", 60, 0x1111, 30)
    };
    let v1_replay = ReplayRecorder::new(v1_header).finish(10, 0x2222);
    let v1_bytes = v1_replay.to_bytes();
    let v1_decoded =
        ReplayFile::from_bytes(&v1_bytes).unwrap_or_else(|err| panic!("v1 decode failed: {err}"));
    assert_eq!(v1_decoded.header.format_version, REPLAY_FORMAT_VERSION_V1);
    assert_eq!(v1_decoded.header.mod_fingerprint, None);
    assert_eq!(v1_decoded.to_bytes(), v1_bytes);

    let v2_header =
        ReplayHeader::new_layered(77, "0.2.0", "golden_arena", 60, sample_layered_hash(1), 10);
    let v2_replay = make_sample_replay(v2_header);
    assert_eq!(v2_replay.header.format_version, REPLAY_FORMAT_VERSION_V2);
    assert_eq!(v2_replay.header.mod_fingerprint, None);

    let v2_bytes_first = v2_replay.to_bytes();
    let v2_bytes_second = v2_replay.to_bytes();
    assert_eq!(v2_bytes_first, v2_bytes_second);
    assert_eq!(
        u16::from_le_bytes([v2_bytes_first[8], v2_bytes_first[9]]),
        REPLAY_FORMAT_VERSION_V2
    );

    let v2_decoded = ReplayFile::from_bytes(&v2_bytes_first)
        .unwrap_or_else(|err| panic!("v2 decode failed: {err}"));
    assert_eq!(v2_decoded, v2_replay);
    assert_eq!(v2_decoded.header.mod_fingerprint, None);
    assert_eq!(v2_decoded.to_bytes(), v2_bytes_first);
}

#[test]
fn multi_mod_fingerprint_roundtrips_bit_deterministically_across_codec_slice_and_tail() {
    let mod_b = make_entry("beta.overhaul", "2.1.0-rc.1+build.7", 2);
    let mod_a = make_entry("alpha.core", "1.0.0", 1);
    let mod_c = make_entry("gamma_fx", "0.9.4", 3);
    let fingerprint = ReplayModStackFingerprint::new(
        vec![mod_b.clone(), mod_a.clone(), mod_c.clone()],
        sample_hash(99),
    )
    .unwrap_or_else(|err| panic!("fingerprint construction failed: {err}"));

    let header = ReplayHeader::new_layered(
        1337,
        "0.3.0",
        "modded_arena",
        60,
        sample_layered_hash(3),
        10,
    )
    .with_mod_fingerprint(fingerprint.clone());
    assert_eq!(header.format_version, REPLAY_FORMAT_VERSION_V3);

    let replay = make_sample_replay(header.clone());
    let encoded_a = replay.to_bytes();
    let encoded_b = replay.to_bytes();
    assert_eq!(encoded_a, encoded_b);
    assert_eq!(
        u16::from_le_bytes([encoded_a[8], encoded_a[9]]),
        REPLAY_FORMAT_VERSION_V3
    );

    let decoded =
        ReplayFile::from_bytes(&encoded_a).unwrap_or_else(|err| panic!("v3 decode failed: {err}"));
    assert_eq!(decoded, replay);
    assert_eq!(decoded.header.format_version, REPLAY_FORMAT_VERSION_V3);
    assert_eq!(decoded.header.mod_fingerprint, Some(fingerprint.clone()));
    assert_eq!(decoded.to_bytes(), encoded_a);

    let sliced = decoded
        .slice_repro_window(1, 1, 1)
        .unwrap_or_else(|err| panic!("slice_repro_window failed: {err}"));
    assert_eq!(sliced.header.format_version, REPLAY_FORMAT_VERSION_V3);
    assert_eq!(sliced.header.mod_fingerprint, Some(fingerprint.clone()));
    let sliced_bytes = sliced.to_bytes();
    let sliced_decoded = ReplayFile::from_bytes(&sliced_bytes)
        .unwrap_or_else(|err| panic!("sliced v3 decode failed: {err}"));
    assert_eq!(
        sliced_decoded.header.mod_fingerprint,
        Some(fingerprint.clone())
    );

    let mut tail = ReplayTailWindow::new(header, 16, 64 * 1024)
        .unwrap_or_else(|err| panic!("tail window init failed: {err}"));
    tail.record_tick(&ActionSnapshot {
        tick: 1,
        active_source: InputSourceKind::KeyboardMouse,
        actions: BTreeMap::new(),
    })
    .unwrap_or_else(|err| panic!("tail record_tick failed: {err}"));
    let tail_export = tail
        .export_tail_replay(1, 0, Some(sample_layered_hash(30)))
        .unwrap_or_else(|err| panic!("tail export failed: {err}"));
    assert_eq!(
        tail_export.replay.header.format_version,
        REPLAY_FORMAT_VERSION_V3
    );
    assert_eq!(tail_export.replay.header.mod_fingerprint, Some(fingerprint));
    let tail_bytes = tail_export.replay.to_bytes();
    let tail_decoded = ReplayFile::from_bytes(&tail_bytes)
        .unwrap_or_else(|err| panic!("tail v3 decode failed: {err}"));
    assert_eq!(tail_decoded, tail_export.replay);
}

#[test]
fn hex_helpers_and_stack_digest_are_deterministic_and_order_sensitive() {
    let raw = sample_hash(42);
    let hex_owned = format_digest_hex_32(&raw);
    assert_eq!(hex_owned.len(), REPLAY_DIGEST_HEX_LEN);

    let hex_buf = format_digest_hex_32_buf(&raw);
    assert_eq!(hex_buf.as_slice(), hex_owned.as_bytes());

    let mut reused = String::with_capacity(REPLAY_DIGEST_HEX_LEN);
    let initial_cap = reused.capacity();
    format_digest_hex_32_into(&raw, &mut reused);
    assert_eq!(reused, hex_owned);
    assert_eq!(reused.capacity(), initial_cap);

    let parsed = parse_digest_hex_32(&hex_owned, "test")
        .unwrap_or_else(|err| panic!("hex parse failed: {err}"));
    assert_eq!(parsed, raw);

    let entry_a = ReplayModEntryFingerprint::from_hex("alpha.mod", "1.0.0", &hex_owned)
        .unwrap_or_else(|err| panic!("from_hex entry failed: {err}"));
    let entry_b = make_entry("beta.mod", "2.0.0", 7);
    assert_eq!(entry_a.manifest_sha256_hex(), hex_owned);
    assert_eq!(entry_a.manifest_sha256_hex_buf(), hex_buf);

    let vfs_hex = format_digest_hex_32(&sample_hash(88));
    let fp_ab =
        ReplayModStackFingerprint::from_hex(vec![entry_a.clone(), entry_b.clone()], &vfs_hex)
            .unwrap_or_else(|err| panic!("fp_ab failed: {err}"));
    let fp_ba =
        ReplayModStackFingerprint::from_hex(vec![entry_b.clone(), entry_a.clone()], &vfs_hex)
            .unwrap_or_else(|err| panic!("fp_ba failed: {err}"));

    let digest_ab = fp_ab
        .compute_stack_digest()
        .unwrap_or_else(|err| panic!("digest_ab failed: {err}"));
    let digest_ba = fp_ba
        .compute_stack_digest()
        .unwrap_or_else(|err| panic!("digest_ba failed: {err}"));
    assert_ne!(digest_ab, digest_ba);

    let digest_ab_hex = fp_ab
        .compute_stack_digest_hex()
        .unwrap_or_else(|err| panic!("digest_ab_hex failed: {err}"));
    assert!(
        fp_ab
            .verify_stack_digest(&digest_ab)
            .unwrap_or_else(|err| panic!("verify_stack_digest failed: {err}"))
    );
    assert!(
        fp_ab
            .verify_stack_digest_hex(&digest_ab_hex)
            .unwrap_or_else(|err| panic!("verify_stack_digest_hex failed: {err}"))
    );
    assert!(
        !fp_ba
            .verify_stack_digest(&digest_ab)
            .unwrap_or_else(|err| panic!("verify_stack_digest mismatch check failed: {err}"))
    );

    let canonical = ReplayModStackFingerprint::canonicalize_sorted_by_id(
        vec![entry_b, entry_a],
        sample_hash(88),
    )
    .unwrap_or_else(|err| panic!("canonicalize failed: {err}"));
    assert_eq!(canonical, fp_ab);
}

#[test]
fn mismatch_detection_covers_all_six_categories_and_strict_vs_warn_policies() {
    let recorded = ReplayModStackFingerprint::new(
        vec![
            make_entry("alpha.missing", "1.0.0", 1),
            make_entry("beta.order", "1.0.0", 2),
            make_entry("gamma.version", "1.0.0", 3),
            make_entry("delta.digest", "1.0.0", 4),
            make_entry("epsilon.order", "1.0.0", 5),
        ],
        sample_hash(100),
    )
    .unwrap_or_else(|err| panic!("recorded fp failed: {err}"));

    let current = ReplayModStackFingerprint::new(
        vec![
            make_entry("epsilon.order", "1.0.0", 5),
            make_entry("gamma.version", "2.0.0", 3),
            make_entry("delta.digest", "1.0.0", 44),
            make_entry("beta.order", "1.0.0", 2),
            make_entry("zeta.extra", "0.5.0", 6),
        ],
        sample_hash(200),
    )
    .unwrap_or_else(|err| panic!("current fp failed: {err}"));

    let report = compare_replay_mod_fingerprints(Some(&recorded), Some(&current))
        .unwrap_or_else(|err| panic!("compare failed: {err}"));
    assert!(!report.is_compatible());
    assert!(!report.legacy_baseline);
    assert_eq!(report.mismatch_count(), 7);
    assert_eq!(report.summary_lines().len(), 7);

    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::MissingMod {
            mod_id,
            expected_rank: 0,
            ..
        } if mod_id == "alpha.missing"
    )));
    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::ExtraMod { mod_id, actual_rank: 4, .. } if mod_id == "zeta.extra"
    )));
    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::VersionMismatch { mod_id, expected_version, actual_version }
        if mod_id == "gamma.version" && expected_version == "1.0.0" && actual_version == "2.0.0"
    )));
    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::ManifestDigestMismatch { mod_id, .. } if mod_id == "delta.digest"
    )));
    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::LoadOrderMismatch { mod_id, expected_rank: 1, actual_rank: 3 }
        if mod_id == "beta.order"
    )));
    assert!(report.mismatches.iter().any(|m| matches!(
        m,
        ReplayModMismatchKind::LoadOrderMismatch { mod_id, expected_rank: 4, actual_rank: 0 }
        if mod_id == "epsilon.order"
    )));
    assert!(
        report
            .mismatches
            .iter()
            .any(|m| matches!(m, ReplayModMismatchKind::VfsSnapshotHashMismatch { .. }))
    );

    let strict_err = report.enforce(ReplayModMismatchPolicy::Strict);
    assert!(matches!(
        strict_err,
        Err(InputError::ModStackMismatch { ref report }) if report.mismatch_count() == 7
    ));
    assert!(report.enforce(ReplayModMismatchPolicy::Warn).is_ok());

    let replay = make_sample_replay(
        ReplayHeader::new_layered(7, "0.3.0", "arena", 60, sample_layered_hash(5), 10)
            .with_mod_fingerprint(recorded.clone()),
    );
    let strict_player = ReplayPlayer::new_checked(
        replay.clone(),
        Some(&current),
        ReplayModMismatchPolicy::Strict,
    );
    assert!(matches!(
        strict_player,
        Err(InputError::ModStackMismatch { .. })
    ));

    let (warn_player, warn_report) = ReplayPlayer::new_checked(
        replay.clone(),
        Some(&current),
        ReplayModMismatchPolicy::Warn,
    )
    .unwrap_or_else(|err| panic!("warn player failed: {err}"));
    assert_eq!(warn_report, report);
    assert!(
        warn_player
            .check_mod_compatibility(Some(&recorded), ReplayModMismatchPolicy::Strict)
            .is_ok()
    );
}

#[test]
fn removing_or_adding_unrelated_mod_does_not_emit_false_load_order_mismatch() {
    let recorded = ReplayModStackFingerprint::new(
        vec![
            make_entry("alpha.removed", "1.0.0", 1),
            make_entry("beta.kept", "1.0.0", 2),
            make_entry("gamma.kept", "1.0.0", 3),
        ],
        sample_hash(50),
    )
    .unwrap_or_else(|err| panic!("recorded fp failed: {err}"));
    let current = ReplayModStackFingerprint::new(
        vec![
            make_entry("beta.kept", "1.0.0", 2),
            make_entry("delta.added", "1.0.0", 4),
            make_entry("gamma.kept", "1.0.0", 3),
        ],
        sample_hash(50),
    )
    .unwrap_or_else(|err| panic!("current fp failed: {err}"));

    let report = compare_replay_mod_fingerprints(Some(&recorded), Some(&current))
        .unwrap_or_else(|err| panic!("compare failed: {err}"));
    assert_eq!(report.mismatch_count(), 2);
    assert!(
        !report
            .mismatches
            .iter()
            .any(|m| matches!(m, ReplayModMismatchKind::LoadOrderMismatch { .. }))
    );
}

#[test]
fn legacy_replay_and_vanilla_runtime_are_compatible_while_modded_mismatch_is_flagged() {
    let legacy_replay = make_sample_replay(ReplayHeader::new_layered(
        99,
        "0.2.0",
        "vanilla_map",
        60,
        sample_layered_hash(2),
        10,
    ));

    let report_none = legacy_replay
        .check_mod_compatibility(None, ReplayModMismatchPolicy::Strict)
        .unwrap_or_else(|err| panic!("legacy vs none failed: {err}"));
    assert!(report_none.is_compatible());
    assert!(report_none.legacy_baseline);

    let vanilla = ReplayModStackFingerprint::vanilla(sample_hash(77));
    assert!(vanilla.is_vanilla());
    let report_vanilla = legacy_replay
        .check_mod_compatibility(Some(&vanilla), ReplayModMismatchPolicy::Strict)
        .unwrap_or_else(|err| panic!("legacy vs vanilla failed: {err}"));
    assert!(report_vanilla.is_compatible());
    assert!(report_vanilla.legacy_baseline);

    let modded =
        ReplayModStackFingerprint::new(vec![make_entry("extra.mod", "1.0.0", 9)], sample_hash(77))
            .unwrap_or_else(|err| panic!("modded fp failed: {err}"));
    let strict_legacy_vs_modded =
        legacy_replay.check_mod_compatibility(Some(&modded), ReplayModMismatchPolicy::Strict);
    assert!(matches!(
        strict_legacy_vs_modded,
        Err(InputError::ModStackMismatch { ref report })
        if report.legacy_baseline && report.mismatch_count() == 1
    ));

    let modded_vs_none =
        check_replay_mod_compatibility(Some(&modded), None, ReplayModMismatchPolicy::Strict);
    assert!(matches!(
        modded_vs_none,
        Err(InputError::ModStackMismatch { ref report })
        if !report.legacy_baseline
            && matches!(
                &report.mismatches[0],
                ReplayModMismatchKind::MissingMod { mod_id, .. } if mod_id == "extra.mod"
            )
    ));
}

#[test]
fn validation_and_corrupted_v3_payloads_fail_fast() {
    assert!(validate_replay_mod_id("core.balance-v1_0").is_ok());
    assert!(validate_replay_mod_id("ab").is_ok());
    assert!(matches!(
        validate_replay_mod_id("a"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_id("UpperCase"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_id("-leading"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_id("has space"),
        Err(InputError::InvalidModFingerprint(_))
    ));

    assert!(validate_replay_mod_version("1.2.3").is_ok());
    assert!(validate_replay_mod_version("0.0.1-alpha.1+build.42").is_ok());
    assert!(matches!(
        validate_replay_mod_version("1.2"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_version("01.2.3"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_version("v1.2.3"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    assert!(matches!(
        validate_replay_mod_version("1.2.3-"),
        Err(InputError::InvalidModFingerprint(_))
    ));

    assert!(matches!(
        parse_digest_hex_32("deadbeef", "short"),
        Err(InputError::InvalidModFingerprint(_))
    ));
    let upper_hex = "A".repeat(REPLAY_DIGEST_HEX_LEN);
    assert!(matches!(
        parse_digest_hex_32(&upper_hex, "upper"),
        Err(InputError::InvalidModFingerprint(_))
    ));

    let dup = ReplayModStackFingerprint::new(
        vec![
            make_entry("dup.mod", "1.0.0", 1),
            make_entry("dup.mod", "2.0.0", 2),
        ],
        sample_hash(1),
    );
    assert!(matches!(dup, Err(InputError::InvalidModFingerprint(_))));

    let max_entries: Vec<ReplayModEntryFingerprint> = (0..REPLAY_MAX_ACTIVE_MODS)
        .map(|idx| make_entry(&format!("mod-{idx:03}"), "1.0.0", idx as u8))
        .collect();
    assert!(ReplayModStackFingerprint::new(max_entries.clone(), sample_hash(1)).is_ok());

    let mut overflow_entries = max_entries;
    overflow_entries.push(make_entry("mod-overflow", "1.0.0", 255));
    assert!(matches!(
        ReplayModStackFingerprint::new(overflow_entries, sample_hash(1)),
        Err(InputError::InvalidModFingerprint(_))
    ));

    let bad_schema = ReplayModStackFingerprint {
        schema_version: REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION + 1,
        active_mods: Vec::new(),
        vfs_snapshot_blake3: sample_hash(1),
    };
    assert!(matches!(
        bad_schema.validate(),
        Err(InputError::InvalidModFingerprint(_))
    ));

    let bad_replay = make_sample_replay(
        ReplayHeader::new_layered(5, "0.3.0", "bad_schema", 60, sample_layered_hash(1), 10)
            .with_mod_fingerprint(bad_schema),
    );
    let bad_bytes = bad_replay.to_bytes();
    assert!(matches!(
        ReplayFile::from_bytes(&bad_bytes),
        Err(InputError::InvalidModFingerprint(_))
    ));

    let mut v4_bytes = bad_bytes;
    let payload_len = v4_bytes.len() - 8;
    let v4 = (REPLAY_FORMAT_VERSION_V3 + 1).to_le_bytes();
    v4_bytes[8] = v4[0];
    v4_bytes[9] = v4[1];
    let mut hasher = DeterministicHasher::new();
    hasher.write_bytes(&v4_bytes[..payload_len]);
    let checksum = hasher.finish().to_le_bytes();
    v4_bytes[payload_len..].copy_from_slice(&checksum);
    assert!(matches!(
        ReplayFile::from_bytes(&v4_bytes),
        Err(InputError::UnsupportedReplayVersion {
            found: 4,
            expected: REPLAY_FORMAT_VERSION_V3,
        })
    ));
}

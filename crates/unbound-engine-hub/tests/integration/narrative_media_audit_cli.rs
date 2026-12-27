use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    LipSyncCue, LipSyncViseme, MountLayerOrigin, MountLayerTier, NarrativeFallbackPolicy,
    NarrativeLineSpec, NarrativeMediaAuditReport, NarrativeMediaBindingEntry,
    NarrativeMediaBundleManifest, SubtitleCue,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_NARRATIVE_MEDIA_AUDIT_FAILED, EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED,
    EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING, EXIT_OK, HubError, NarrativeMediaAuditCliOptions,
    NarrativeMediaAuditOutputFormat, NarrativeMediaResolveCliOptions, audit_narrative_media_cli,
    parse_narrative_media_manifest_str, resolve_narrative_media_cli, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn sample_digest(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn base_origin() -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from("base"),
        tier: MountLayerTier::Base,
        priority: 0,
    }
}

fn mod_origin(mount_id: &str, prio: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(mount_id),
        tier: MountLayerTier::Mod(prio),
        priority: prio,
    }
}

fn build_clean_manifest() -> NarrativeMediaBundleManifest {
    let line_intro = NarrativeLineSpec::new(
        "ch01.intro.greeting",
        "scene.ch01.intro",
        "dialogue.ch01.greeting",
    )
    .expect("line intro")
    .with_speaker_id("npc.elder");

    let line_farewell = NarrativeLineSpec::new(
        "ch01.intro.farewell",
        "scene.ch01.intro",
        "dialogue.ch01.farewell",
    )
    .expect("line farewell")
    .with_speaker_id("npc.elder");

    let en_intro = NarrativeMediaBindingEntry::new(
        "ch01.intro.greeting",
        "en-US",
        base_origin(),
        Some(String::from("audio/vo/en-US/ch01_greeting.ogg")),
        Some(sample_digest(0x11)),
        4096,
        2400,
        Some(String::from("dialogue.ch01.greeting")),
        vec![
            SubtitleCue {
                start_ms: 0,
                end_ms: 1100,
                subtitle_key: String::from("dialogue.ch01.greeting.p1"),
            },
            SubtitleCue {
                start_ms: 1100,
                end_ms: 2300,
                subtitle_key: String::from("dialogue.ch01.greeting.p2"),
            },
        ],
        vec![
            LipSyncCue {
                at_ms: 50,
                duration_ms: 250,
                viseme: LipSyncViseme::AA,
                weight_permille: 850,
            },
            LipSyncCue {
                at_ms: 350,
                duration_ms: 200,
                viseme: LipSyncViseme::OH,
                weight_permille: 600,
            },
        ],
    )
    .expect("en intro");

    let zh_intro = NarrativeMediaBindingEntry::new(
        "ch01.intro.greeting",
        "zh-Hans",
        mod_origin("mod.zh_pack", 10),
        Some(String::from("audio/vo/zh-Hans/ch01_greeting.ogg")),
        Some(sample_digest(0x22)),
        4600,
        2500,
        Some(String::from("dialogue.ch01.greeting")),
        vec![SubtitleCue {
            start_ms: 0,
            end_ms: 2400,
            subtitle_key: String::from("dialogue.ch01.greeting"),
        }],
        vec![LipSyncCue {
            at_ms: 80,
            duration_ms: 300,
            viseme: LipSyncViseme::EE,
            weight_permille: 900,
        }],
    )
    .expect("zh intro");

    let en_farewell = NarrativeMediaBindingEntry::new(
        "ch01.intro.farewell",
        "en-US",
        base_origin(),
        Some(String::from("audio/vo/en-US/ch01_farewell.ogg")),
        Some(sample_digest(0x33)),
        3200,
        1800,
        Some(String::from("dialogue.ch01.farewell")),
        vec![SubtitleCue {
            start_ms: 0,
            end_ms: 1700,
            subtitle_key: String::from("dialogue.ch01.farewell"),
        }],
        vec![],
    )
    .expect("en farewell");

    let zh_farewell = NarrativeMediaBindingEntry::new(
        "ch01.intro.farewell",
        "zh-Hans",
        mod_origin("mod.zh_pack", 10),
        Some(String::from("audio/vo/zh-Hans/ch01_farewell.ogg")),
        Some(sample_digest(0x44)),
        3400,
        1900,
        Some(String::from("dialogue.ch01.farewell")),
        vec![SubtitleCue {
            start_ms: 0,
            end_ms: 1850,
            subtitle_key: String::from("dialogue.ch01.farewell"),
        }],
        vec![],
    )
    .expect("zh farewell");

    NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/ch01_greeting.ogg",
            "audio/vo/zh-Hans/ch01_greeting.ogg",
            "audio/vo/en-US/ch01_farewell.ogg",
            "audio/vo/zh-Hans/ch01_farewell.ogg",
        ])
        .register_lines([line_intro, line_farewell])
        .add_bindings([en_intro, zh_intro, en_farewell, zh_farewell])
        .build()
        .expect("build clean manifest")
}

#[test]
fn audit_and_resolve_full_green_paths_and_fallback_provenance() {
    let dir = TempDir::new("narrative_media_green");
    let manifest = build_clean_manifest();

    let manifest_path = dir.path().join("narrative.manifest.ron");
    let audit_out_json = dir.path().join("reports/audit.json");
    let audit_out_ron = dir.path().join("reports/audit.ron");
    let resolve_out_json = dir.path().join("reports/resolve.json");

    write_file(
        &manifest_path,
        manifest
            .to_canonical_ron()
            .expect("manifest ron")
            .as_bytes(),
    );

    let manifest_s = manifest_path.to_string_lossy().into_owned();
    let audit_json_s = audit_out_json.to_string_lossy().into_owned();
    let audit_ron_s = audit_out_ron.to_string_lossy().into_owned();
    let resolve_json_s = resolve_out_json.to_string_lossy().into_owned();

    // 1. Audit -> JSON + --out
    let audit_stdout = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &manifest_s,
        "--locale",
        "en-US",
        "--locale",
        "zh-Hans",
        "--strict",
        "--format",
        "json",
        "--out",
        &audit_json_s,
    ])
    .expect("clean audit must pass");

    let exported_json = fs::read_to_string(&audit_out_json).expect("read audit json");
    assert!(!exported_json.contains('\r'));
    assert!(exported_json.ends_with('\n'));
    assert_eq!(exported_json.trim_end(), audit_stdout.trim_end());

    let parsed = parse_json(&audit_stdout);
    let obj = parsed.as_object().expect("audit json object");
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(
        obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_OK))
    );
    assert_eq!(
        obj.get("registered_line_count")
            .and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        obj.get("total_voiceover_exact_hits")
            .and_then(|v| v.as_u64().ok()),
        Some(4)
    );
    assert_eq!(
        obj.get("total_subtitle_exact_hits")
            .and_then(|v| v.as_u64().ok()),
        Some(4)
    );
    assert_eq!(
        obj.get("timecode_error_count")
            .and_then(|v| v.as_u64().ok()),
        Some(0)
    );

    // 2. Audit via compiled binary -> RON roundtrip with NarrativeMediaAuditReport::from_ron_str
    let audit_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "narrative-media-audit",
            "--manifest",
            &manifest_s,
            "--format",
            "ron",
            "--out",
            &audit_ron_s,
        ])
        .output()
        .expect("spawn hub binary audit");
    assert!(
        audit_bin.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&audit_bin.stderr)
    );
    let ron_text = fs::read_to_string(&audit_out_ron).expect("read audit ron");
    assert!(!ron_text.contains('\r'));
    assert!(ron_text.ends_with('\n'));
    let roundtrip_report =
        NarrativeMediaAuditReport::from_ron_str(&ron_text).expect("roundtrip audit report RON");
    assert!(roundtrip_report.verify_self_digest());
    assert!(!roundtrip_report.has_errors());
    assert_eq!(roundtrip_report.registered_line_count, 2);

    // 3. Resolve by --scene with explicit --fallback-chain showing regional fallback provenance
    let resolve_stdout = run_hub_args([
        "narrative-media-audit",
        "resolve",
        "--manifest",
        &manifest_s,
        "--scene",
        "scene.ch01.intro",
        "--fallback-chain",
        "zh-HK,zh-Hans,en-US",
        "--policy",
        "require-language",
        "--format",
        "json",
        "--out",
        &resolve_json_s,
    ])
    .expect("resolve scene with fallback chain must pass");

    let parsed_resolve = parse_json(&resolve_stdout);
    let r_obj = parsed_resolve.as_object().expect("resolve json object");
    assert_eq!(
        r_obj.get("status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );
    assert_eq!(
        r_obj.get("missing_count").and_then(|v| v.as_u64().ok()),
        Some(0)
    );
    let entries = r_obj
        .get("entries")
        .and_then(|v| v.as_array().ok())
        .expect("entries array");
    assert_eq!(entries.len(), 2);

    let first = entries[0].as_object().expect("entry 0 object");
    assert_eq!(
        first.get("line_key").and_then(|v| v.as_str().ok()),
        Some("ch01.intro.farewell")
    );
    assert_eq!(
        first
            .get("voiceover_matched_locale")
            .and_then(|v| v.as_str().ok()),
        Some("zh-Hans")
    );
    assert_eq!(
        first
            .get("voiceover_fallback_depth")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert_eq!(
        first
            .get("voiceover_audio_path")
            .and_then(|v| v.as_str().ok()),
        Some("audio/vo/zh-Hans/ch01_farewell.ogg")
    );
    assert_eq!(
        first.get("subtitle_key").and_then(|v| v.as_str().ok()),
        Some("dialogue.ch01.farewell")
    );
    assert_eq!(
        first
            .get("voiceover_hit_default_locale")
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );
}

#[test]
fn audit_and_resolve_rejections_map_to_dedicated_exit_codes_72_73_74() {
    let dir = TempDir::new("narrative_media_errors");

    // A. Timecode out-of-bounds + overlapping subtitle cue -> EXIT 72
    let line = NarrativeLineSpec::new("ch02.boss.roar", "scene.ch02.boss", "dialogue.ch02.roar")
        .expect("line spec");
    let bad_tc_binding = NarrativeMediaBindingEntry::new(
        "ch02.boss.roar",
        "en-US",
        base_origin(),
        Some(String::from("audio/vo/en-US/boss_roar.ogg")),
        Some(sample_digest(0x55)),
        2048,
        1000,
        Some(String::from("dialogue.ch02.roar")),
        vec![
            SubtitleCue {
                start_ms: 0,
                end_ms: 700,
                subtitle_key: String::from("dialogue.ch02.roar.a"),
            },
            SubtitleCue {
                start_ms: 600,
                end_ms: 1400,
                subtitle_key: String::from("dialogue.ch02.roar.b"),
            },
        ],
        vec![],
    )
    .expect("bad timecode binding");

    let bad_tc_manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_asset("audio/vo/en-US/boss_roar.ogg")
        .register_line(line)
        .add_binding(bad_tc_binding)
        .build()
        .expect("build bad timecode manifest");

    let bad_tc_path = dir.path().join("bad_timecode.ron");
    write_file(
        &bad_tc_path,
        bad_tc_manifest
            .to_canonical_ron()
            .expect("bad tc ron")
            .as_bytes(),
    );
    let bad_tc_s = bad_tc_path.to_string_lossy().into_owned();

    let tc_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &bad_tc_s,
        "--json",
    ])
    .expect_err("timecode violation must fail");
    assert_eq!(tc_err.exit_code(), EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED);
    assert!(matches!(
        tc_err,
        HubError::NarrativeMediaAuditRejected { .. }
    ));
    let tc_json = parse_json(&tc_err.to_string());
    let tc_obj = tc_json.as_object().expect("tc json");
    assert_eq!(
        tc_obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(72)
    );
    assert!(
        tc_obj
            .get("timecode_error_count")
            .and_then(|v| v.as_u64().ok())
            .unwrap_or(0)
            >= 2
    );

    // Verify compiled binary returns exit code 72 for timecode rejection
    let tc_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "narrative-media-audit",
            "audit",
            "--manifest",
            &bad_tc_s,
            "--json",
        ])
        .output()
        .expect("run hub binary exit 72");
    assert_eq!(
        tc_bin.status.code(),
        Some(i32::from(EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED))
    );

    // B. Tampered manifest digest -> EXIT 72
    let clean = build_clean_manifest();
    let clean_ron = clean.to_canonical_ron().expect("clean ron");
    let tampered_ron = clean_ron.replacen(&clean.manifest_digest_hex(), &"0".repeat(64), 1);
    let tampered_path = dir.path().join("tampered.ron");
    write_file(&tampered_path, tampered_ron.as_bytes());
    let tampered_s = tampered_path.to_string_lossy().into_owned();

    let tamper_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &tampered_s,
        "--json",
    ])
    .expect_err("tampered manifest must fail");
    assert_eq!(tamper_err.exit_code(), EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED);

    // C. Reserved path -> EXIT 72
    let reserved_ron = clean_ron.replacen(
        "audio/vo/en-US/ch01_greeting.ogg",
        "engine/internal/secret.ogg",
        2,
    );
    let reserved_path = dir.path().join("reserved.ron");
    write_file(&reserved_path, reserved_ron.as_bytes());
    let reserved_s = reserved_path.to_string_lossy().into_owned();

    let reserved_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &reserved_s,
        "--json",
    ])
    .expect_err("reserved path must be rejected");
    assert_eq!(
        reserved_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED
    );

    // D. Missing locale track under require-exact -> EXIT 72
    let clean_path = dir.path().join("clean.ron");
    write_file(&clean_path, clean_ron.as_bytes());
    let clean_s = clean_path.to_string_lossy().into_owned();

    let missing_locale_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &clean_s,
        "--locale",
        "fr-FR",
        "--policy",
        "require-exact",
        "--json",
    ])
    .expect_err("missing locale track under require-exact must fail");
    assert_eq!(
        missing_locale_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED
    );

    // E. Same-priority mod conflict with --fail-on-conflict -> EXIT 72
    let conflict_manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets(["audio/vo/en-US/a.ogg", "audio/vo/en-US/b.ogg"])
        .register_line(
            NarrativeLineSpec::new("ch03.conflict", "scene.ch03", "dialogue.ch03.conflict")
                .expect("line"),
        )
        .add_bindings([
            NarrativeMediaBindingEntry::new(
                "ch03.conflict",
                "en-US",
                mod_origin("mod.alpha", 10),
                Some(String::from("audio/vo/en-US/a.ogg")),
                Some(sample_digest(0xaa)),
                1000,
                1000,
                Some(String::from("dialogue.ch03.conflict")),
                vec![],
                vec![],
            )
            .expect("alpha"),
            NarrativeMediaBindingEntry::new(
                "ch03.conflict",
                "en-US",
                mod_origin("mod.beta", 10),
                Some(String::from("audio/vo/en-US/b.ogg")),
                Some(sample_digest(0xbb)),
                1000,
                1000,
                Some(String::from("dialogue.ch03.conflict")),
                vec![],
                vec![],
            )
            .expect("beta"),
        ])
        .build()
        .expect("conflict manifest");
    let conflict_path = dir.path().join("conflict.ron");
    write_file(
        &conflict_path,
        conflict_manifest
            .to_canonical_ron()
            .expect("conflict ron")
            .as_bytes(),
    );
    let conflict_s = conflict_path.to_string_lossy().into_owned();

    let conflict_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &conflict_s,
        "--fail-on-conflict",
        "--json",
    ])
    .expect_err("same-priority conflict with --fail-on-conflict must fail");
    assert_eq!(
        conflict_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_AUDIT_REJECTED
    );

    // F. Resolve missing line / missing scene / policy fallback failure -> EXIT 73
    let resolve_missing_line = run_hub_args([
        "narrative-media-audit",
        "resolve",
        "--manifest",
        &clean_s,
        "--line",
        "ch99.nonexistent.line",
        "--locale",
        "en-US",
        "--json",
    ])
    .expect_err("resolving missing line must fail with 73");
    assert_eq!(
        resolve_missing_line.exit_code(),
        EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING
    );
    assert!(matches!(
        resolve_missing_line,
        HubError::NarrativeMediaResolveMissing { .. }
    ));

    let resolve_missing_scene = run_hub_args([
        "narrative-media-audit",
        "resolve",
        "--manifest",
        &clean_s,
        "--scene",
        "scene.unknown",
        "--locale",
        "en-US",
        "--json",
    ])
    .expect_err("resolving unknown scene must fail with 73");
    assert_eq!(
        resolve_missing_scene.exit_code(),
        EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING
    );

    let resolve_policy_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "narrative-media-audit",
            "resolve",
            "--manifest",
            &clean_s,
            "--line",
            "ch01.intro.greeting",
            "--fallback-chain",
            "ja-JP,en-US",
            "--policy",
            "require-language",
            "--json",
        ])
        .output()
        .expect("run hub binary exit 73");
    assert_eq!(
        resolve_policy_bin.status.code(),
        Some(i32::from(EXIT_NARRATIVE_MEDIA_RESOLVE_MISSING))
    );

    // G. I/O error & malformed manifest -> EXIT 74
    let missing_file_s = dir
        .path()
        .join("does_not_exist.ron")
        .to_string_lossy()
        .into_owned();
    let io_err = run_hub_args([
        "narrative-media-audit",
        "audit",
        "--manifest",
        &missing_file_s,
        "--json",
    ])
    .expect_err("missing manifest file must fail with 74");
    assert_eq!(io_err.exit_code(), EXIT_NARRATIVE_MEDIA_AUDIT_FAILED);
    assert!(matches!(io_err, HubError::NarrativeMediaAuditFailed { .. }));

    let broken_path = dir.path().join("broken.json");
    write_file(&broken_path, b"{not valid json");
    let broken_s = broken_path.to_string_lossy().into_owned();
    let parse_bin = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "narrative-media-audit",
            "audit",
            "--manifest",
            &broken_s,
            "--json",
        ])
        .output()
        .expect("run hub binary exit 74");
    assert_eq!(
        parse_bin.status.code(),
        Some(i32::from(EXIT_NARRATIVE_MEDIA_AUDIT_FAILED))
    );
}

#[test]
fn ron_json_roundtrip_cross_order_crlf_and_into_zero_extra_alloc_determinism() {
    let dir = TempDir::new("narrative_media_det");

    let base_manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_asset("audio/vo/en-US/ch01_greeting.ogg")
        .register_line(
            NarrativeLineSpec::new(
                "ch01.intro.greeting",
                "scene.ch01.intro",
                "dialogue.ch01.greeting",
            )
            .expect("line"),
        )
        .add_binding(
            NarrativeMediaBindingEntry::new(
                "ch01.intro.greeting",
                "en-US",
                base_origin(),
                Some(String::from("audio/vo/en-US/ch01_greeting.ogg")),
                Some(sample_digest(0x11)),
                4096,
                2400,
                Some(String::from("dialogue.ch01.greeting")),
                vec![SubtitleCue {
                    start_ms: 0,
                    end_ms: 2100,
                    subtitle_key: String::from("dialogue.ch01.greeting"),
                }],
                vec![],
            )
            .expect("en binding"),
        )
        .build()
        .expect("base manifest");

    let mod_manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_asset("audio/vo/zh-Hans/ch01_greeting.ogg")
        .register_line(
            NarrativeLineSpec::new(
                "ch01.intro.greeting",
                "scene.ch01.intro",
                "dialogue.ch01.greeting",
            )
            .expect("line"),
        )
        .add_binding(
            NarrativeMediaBindingEntry::new(
                "ch01.intro.greeting",
                "zh-Hans",
                mod_origin("mod.zh", 10),
                Some(String::from("audio/vo/zh-Hans/ch01_greeting.ogg")),
                Some(sample_digest(0x22)),
                4200,
                2500,
                Some(String::from("dialogue.ch01.greeting")),
                vec![SubtitleCue {
                    start_ms: 0,
                    end_ms: 2300,
                    subtitle_key: String::from("dialogue.ch01.greeting"),
                }],
                vec![],
            )
            .expect("zh binding"),
        )
        .build()
        .expect("mod manifest");

    // Write LF RON vs CRLF JSON
    let base_ron_lf = dir.path().join("base_lf.ron");
    let mod_ron_lf = dir.path().join("mod_lf.ron");
    let base_json_crlf = dir.path().join("base_crlf.json");
    let mod_json_crlf = dir.path().join("mod_crlf.json");

    write_file(
        &base_ron_lf,
        base_manifest
            .to_canonical_ron()
            .expect("base ron")
            .as_bytes(),
    );
    write_file(
        &mod_ron_lf,
        mod_manifest.to_canonical_ron().expect("mod ron").as_bytes(),
    );
    write_file(
        &base_json_crlf,
        base_manifest
            .to_deterministic_json(true)
            .replace('\n', "\r\n")
            .as_bytes(),
    );
    write_file(
        &mod_json_crlf,
        mod_manifest
            .to_deterministic_json(true)
            .replace('\n', "\r\n")
            .as_bytes(),
    );

    // Verify parse_narrative_media_manifest_str RON/JSON/CRLF roundtrip
    assert_eq!(
        parse_narrative_media_manifest_str(
            &fs::read_to_string(&base_json_crlf).expect("read base json crlf")
        )
        .expect("parse base json crlf"),
        base_manifest
    );
    assert_eq!(
        parse_narrative_media_manifest_str(
            &fs::read_to_string(&base_ron_lf).expect("read base ron lf")
        )
        .expect("parse base ron lf"),
        base_manifest
    );

    let base_ron_s = base_ron_lf.to_string_lossy().into_owned();
    let mod_ron_s = mod_ron_lf.to_string_lossy().into_owned();
    let base_json_s = base_json_crlf.to_string_lossy().into_owned();
    let mod_json_s = mod_json_crlf.to_string_lossy().into_owned();

    // Cross-order + RON LF vs JSON CRLF byte-for-byte determinism for audit & resolve
    for fmt in ["text", "json", "ron"] {
        let audit_a = run_hub_args([
            "narrative-media-audit",
            "audit",
            "--manifest",
            &base_ron_s,
            "--manifest",
            &mod_ron_s,
            "--locale",
            "en-US",
            "--locale",
            "zh-Hans",
            "--format",
            fmt,
        ])
        .expect("audit A");

        let audit_b = run_hub_args([
            "narrative-media-audit",
            "audit",
            "--manifest",
            &mod_json_s,
            "--manifest",
            &base_json_s,
            "--locale",
            "zh-Hans",
            "--locale",
            "en-US",
            "--format",
            fmt,
        ])
        .expect("audit B");

        assert_eq!(
            audit_a.as_bytes(),
            audit_b.as_bytes(),
            "audit output mismatch for format `{fmt}`"
        );

        let resolve_a = run_hub_args([
            "narrative-media-audit",
            "resolve",
            "--manifest",
            &base_ron_s,
            "--manifest",
            &mod_ron_s,
            "--line",
            "ch01.intro.greeting",
            "--fallback-chain",
            "zh-TW,zh-Hans,en-US",
            "--format",
            fmt,
        ])
        .expect("resolve A");

        let resolve_b = run_hub_args([
            "narrative-media-audit",
            "resolve",
            "--manifest",
            &mod_json_s,
            "--manifest",
            &base_json_s,
            "--line",
            "ch01.intro.greeting",
            "--fallback-chain",
            "zh-TW,zh-Hans,en-US",
            "--format",
            fmt,
        ])
        .expect("resolve B");

        assert_eq!(
            resolve_a.as_bytes(),
            resolve_b.as_bytes(),
            "resolve output mismatch for format `{fmt}`"
        );
    }

    // Verify `*_into(&mut String)` writes byte-identically without reallocating a pre-sized buffer
    let audit_report = audit_narrative_media_cli(&NarrativeMediaAuditCliOptions {
        manifest_paths: vec![base_ron_lf.clone(), mod_ron_lf.clone()],
        format: NarrativeMediaAuditOutputFormat::Json,
        ..NarrativeMediaAuditCliOptions::default()
    })
    .expect("audit report");

    let resolve_report = resolve_narrative_media_cli(&NarrativeMediaResolveCliOptions {
        manifest_paths: vec![base_ron_lf, mod_ron_lf],
        line_keys: vec![String::from("ch01.intro.greeting")],
        fallback_chain: vec![
            String::from("zh-TW"),
            String::from("zh-Hans"),
            String::from("en-US"),
        ],
        policy: NarrativeFallbackPolicy::AllowFallback,
        format: NarrativeMediaAuditOutputFormat::Json,
        ..NarrativeMediaResolveCliOptions::default()
    })
    .expect("resolve report");

    let mut reusable = String::with_capacity(16 * 1024);
    let initial_cap = reusable.capacity();
    let initial_ptr = reusable.as_ptr();

    audit_report.to_plain_text_into(&mut reusable);
    assert_eq!(reusable.as_bytes(), audit_report.to_plain_text().as_bytes());
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    audit_report.to_deterministic_json_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        audit_report.to_deterministic_json().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    audit_report
        .to_canonical_ron_into(&mut reusable)
        .expect("audit ron into");
    assert_eq!(
        reusable.as_bytes(),
        audit_report
            .to_canonical_ron()
            .expect("audit ron")
            .as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    resolve_report.to_plain_text_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        resolve_report.to_plain_text().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    resolve_report.to_deterministic_json_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        resolve_report.to_deterministic_json().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);

    resolve_report.to_canonical_ron_into(&mut reusable);
    assert_eq!(
        reusable.as_bytes(),
        resolve_report.to_canonical_ron().as_bytes()
    );
    assert_eq!(reusable.capacity(), initial_cap);
    assert_eq!(reusable.as_ptr(), initial_ptr);
}

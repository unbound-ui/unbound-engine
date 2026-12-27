use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_core::HashLayer;
use unbound_engine_hub::{
    EXIT_INVALID_ARGS, EXIT_IO, EXIT_OK, EXIT_REPLAY_DIVERGED, EXIT_REPLAY_FAILED,
    EXIT_REPLAY_MOD_MISMATCH, REPLAY_DIFF_JSON_SCHEMA_VERSION, REPLAY_INSPECT_JSON_SCHEMA_VERSION,
    REPLAY_MOD_AUDIT_JSON_SCHEMA_VERSION,
};
use unbound_engine_input::{
    ReplayFile, ReplayHeader, ReplayModEntryFingerprint, ReplayModStackFingerprint, ReplayRecorder,
};

use super::{ParsedJson, TempDir, parse_json, sample_layered_hash};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn normalize_root(text: &str, root: &Path) -> String {
    let raw_root = root.to_string_lossy();
    let posix_root = raw_root.replace('\\', "/");
    let json_escaped_root = raw_root.replace('\\', "\\\\").replace('"', "\\\"");
    let json_posix_root = posix_root.replace('"', "\\\"");
    text.replace(&json_escaped_root, "<ROOT>")
        .replace(&json_posix_root, "<ROOT>")
        .replace(raw_root.as_ref(), "<ROOT>")
        .replace(&posix_root, "<ROOT>")
        .replace("\\\\", "/")
        .replace('\\', "/")
}

fn sample_mod(id: &str, version: &str, fill: u8) -> ReplayModEntryFingerprint {
    ReplayModEntryFingerprint::new(id, version, [fill; 32]).expect("valid sample mod entry")
}

fn build_replay_with_mods(
    seed: u64,
    mod_fp: Option<ReplayModStackFingerprint>,
    tick60_salt: u64,
) -> ReplayFile {
    let initial = sample_layered_hash(1);
    let mut header = ReplayHeader::new_layered(seed, "0.1.0", "diorama_slice", 60, initial, 30);
    if let Some(fp) = mod_fp {
        header = header.with_mod_fingerprint(fp);
    }
    let mut recorder = ReplayRecorder::new(header);
    recorder
        .record_layered_checkpoint(30, sample_layered_hash(30))
        .expect("record checkpoint 30");
    recorder
        .record_layered_checkpoint(60, sample_layered_hash(tick60_salt))
        .expect("record checkpoint 60");
    recorder
        .finish_layered(90, sample_layered_hash(90))
        .expect("finish replay")
}

fn write_baseline_json(path: &Path, fp: &ReplayModStackFingerprint) {
    let mods_json: Vec<String> = fp
        .active_mods
        .iter()
        .map(|entry| {
            format!(
                "    {{\n      \"mod_id\": \"{}\",\n      \"version\": \"{}\",\n      \"manifest_sha256\": \"{}\"\n    }}",
                entry.mod_id,
                entry.version,
                entry.manifest_sha256_hex()
            )
        })
        .collect();
    let content = format!(
        "{{\n  \"schema_version\": {},\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n{}\n  ]\n}}\n",
        fp.schema_version,
        fp.vfs_snapshot_blake3_hex(),
        mods_json.join(",\n")
    );
    fs::write(path, content).expect("write mod baseline json");
}

#[test]
fn replay_inspect_outputs_mod_fingerprint_and_audits_against_baseline_deterministically() {
    let dir = TempDir::new("replay_mod_inspect");
    let fp = ReplayModStackFingerprint::new(
        vec![
            sample_mod("core.balance", "1.2.0", 0x11),
            sample_mod("ui.minimal", "0.9.1", 0x22),
        ],
        [0xab; 32],
    )
    .expect("valid mod stack");

    let replay = build_replay_with_mods(0x1001, Some(fp.clone()), 60);
    let replay_path = dir.path().join("modded.replay");
    fs::write(&replay_path, replay.to_bytes()).expect("write modded replay");

    let baseline_path = dir.path().join("baseline.json");
    write_baseline_json(&baseline_path, &fp);

    let replay_str = replay_path.to_string_lossy().into_owned();
    let baseline_str = baseline_path.to_string_lossy().into_owned();

    // Plain inspect includes mod fingerprint summary
    let plain_out = Command::new(hub_bin())
        .args(["replay-inspect", &replay_str])
        .output()
        .expect("spawn replay-inspect plain");
    assert_eq!(plain_out.status.code(), Some(i32::from(EXIT_OK)));
    let plain = String::from_utf8(plain_out.stdout).expect("utf-8 plain");
    assert!(plain.contains("format_version: 3"), "plain: {plain}");
    assert!(
        plain.contains("mod_fingerprint_active_mod_count: 2"),
        "plain: {plain}"
    );
    assert!(plain.contains("core.balance@1.2.0"), "plain: {plain}");
    assert!(plain.contains("ui.minimal@0.9.1"), "plain: {plain}");

    // JSON inspect with matching baseline -> EXIT_OK and byte-for-byte deterministic
    let out_1 = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &replay_str,
            "--mod-baseline",
            &baseline_str,
            "--json",
        ])
        .output()
        .expect("spawn replay-inspect #1");
    let out_2 = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &replay_str,
            &format!("--mod-baseline={baseline_str}"),
            "--mod-policy=strict",
            "--json",
        ])
        .output()
        .expect("spawn replay-inspect #2");
    assert_eq!(out_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(out_2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(out_1.stdout, out_2.stdout);

    let stdout = String::from_utf8(out_1.stdout).expect("utf-8 json");
    let parsed = parse_json(stdout.trim());
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("u64"),
        REPLAY_INSPECT_JSON_SCHEMA_VERSION
    );
    assert_eq!(
        obj.get("status").expect("status").as_str().expect("str"),
        "ok"
    );
    assert_eq!(
        obj.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("u64"),
        u64::from(EXIT_OK)
    );

    let fp_obj = obj
        .get("mod_fingerprint")
        .expect("mod_fingerprint")
        .as_object()
        .expect("mod_fingerprint object");
    assert_eq!(
        fp_obj
            .get("active_mod_count")
            .expect("active_mod_count")
            .as_u64()
            .expect("u64"),
        2
    );
    assert_eq!(
        fp_obj
            .get("stack_digest")
            .expect("stack_digest")
            .as_str()
            .expect("str"),
        fp.compute_stack_digest_hex().expect("stack digest")
    );

    let audit_obj = obj
        .get("mod_audit")
        .expect("mod_audit")
        .as_object()
        .expect("mod_audit object");
    assert_eq!(
        audit_obj
            .get("schema_version")
            .expect("audit schema_version")
            .as_u64()
            .expect("u64"),
        REPLAY_MOD_AUDIT_JSON_SCHEMA_VERSION
    );
    assert!(
        audit_obj
            .get("compatible")
            .expect("compatible")
            .as_bool()
            .expect("bool")
    );
    assert_eq!(
        audit_obj
            .get("mismatch_count")
            .expect("mismatch_count")
            .as_u64()
            .expect("u64"),
        0
    );

    // Inspect JSON output itself can be fed back as --mod-baseline!
    let roundtrip_baseline = dir.path().join("inspect_export.json");
    fs::write(&roundtrip_baseline, &stdout).expect("write inspect export");
    let rt_out = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &replay_str,
            "--mod-baseline",
            &roundtrip_baseline.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn roundtrip replay-inspect");
    assert_eq!(rt_out.status.code(), Some(i32::from(EXIT_OK)));
}

#[test]
fn replay_diff_reports_all_mod_stack_mismatch_kinds_and_respects_policy() {
    let dir = TempDir::new("replay_mod_diff_mismatch");

    let expected_fp = ReplayModStackFingerprint::new(
        vec![
            sample_mod("alpha.core", "1.0.0", 0x11),
            sample_mod("beta.balance", "1.2.0", 0x22),
            sample_mod("gamma.ui", "2.0.0", 0x33),
        ],
        [0xaa; 32],
    )
    .expect("expected fp");

    let actual_fp = ReplayModStackFingerprint::new(
        vec![
            sample_mod("beta.balance", "1.3.0", 0x29),
            sample_mod("alpha.core", "1.0.0", 0x11),
            sample_mod("delta.extra", "0.5.0", 0x44),
        ],
        [0xbb; 32],
    )
    .expect("actual fp");

    // Identical ticks, different mod stack
    let exp_replay = build_replay_with_mods(0x2002, Some(expected_fp), 60);
    let act_replay = build_replay_with_mods(0x2002, Some(actual_fp), 60);

    let exp_path = dir.path().join("expected.replay");
    let act_path = dir.path().join("actual.replay");
    fs::write(&exp_path, exp_replay.to_bytes()).expect("write expected");
    fs::write(&act_path, act_replay.to_bytes()).expect("write actual");

    let exp_str = exp_path.to_string_lossy().into_owned();
    let act_str = act_path.to_string_lossy().into_owned();

    // Strict mode (default) -> EXIT_REPLAY_MOD_MISMATCH
    let strict_out = Command::new(hub_bin())
        .args(["replay-diff", &exp_str, &act_str, "--json"])
        .output()
        .expect("spawn replay-diff strict");
    assert_eq!(
        strict_out.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH)),
        "stderr={}",
        String::from_utf8_lossy(&strict_out.stderr)
    );
    let strict_stdout = String::from_utf8(strict_out.stdout).expect("utf-8");
    let parsed = parse_json(strict_stdout.trim());
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("u64"),
        REPLAY_DIFF_JSON_SCHEMA_VERSION
    );
    assert_eq!(
        obj.get("status").expect("status").as_str().expect("str"),
        "mod_mismatch"
    );
    assert_eq!(
        obj.get("divergence_kind")
            .expect("divergence_kind")
            .as_str()
            .expect("str"),
        "mod_stack_mismatch"
    );
    assert!(
        !obj.get("matched")
            .expect("matched")
            .as_bool()
            .expect("bool")
    );
    assert_eq!(
        obj.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("u64"),
        u64::from(EXIT_REPLAY_MOD_MISMATCH)
    );

    let mod_audit = obj
        .get("mod_audit")
        .expect("mod_audit")
        .as_object()
        .expect("mod_audit object");
    assert!(
        !mod_audit
            .get("compatible")
            .expect("compatible")
            .as_bool()
            .expect("bool")
    );
    let mismatches = mod_audit
        .get("mismatches")
        .expect("mismatches")
        .as_array()
        .expect("mismatches array");
    let kinds: Vec<&str> = mismatches
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("mismatch obj")
                .get("kind")
                .expect("kind")
                .as_str()
                .expect("str")
        })
        .collect();
    for expected_kind in [
        "missing_mod",
        "extra_mod",
        "version_mismatch",
        "manifest_digest_mismatch",
        "load_order_mismatch",
        "vfs_snapshot_hash_mismatch",
    ] {
        assert!(
            kinds.contains(&expected_kind),
            "missing expected mismatch kind `{expected_kind}` in {kinds:?}"
        );
    }

    // Warn mode -> EXIT_OK while still reporting mod_audit.compatible == false
    let warn_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &exp_str,
            &act_str,
            "--mod-policy",
            "warn",
            "--json",
        ])
        .output()
        .expect("spawn replay-diff warn");
    assert_eq!(warn_out.status.code(), Some(i32::from(EXIT_OK)));
    let warn_json = parse_json(String::from_utf8(warn_out.stdout).expect("utf-8").trim());
    let warn_obj = warn_json.as_object().expect("warn obj");
    assert!(
        warn_obj
            .get("matched")
            .expect("matched")
            .as_bool()
            .expect("bool")
    );
    assert!(
        !warn_obj
            .get("mod_audit")
            .expect("mod_audit")
            .as_object()
            .expect("mod_audit obj")
            .get("compatible")
            .expect("compatible")
            .as_bool()
            .expect("bool")
    );
}

#[test]
fn replay_diff_preserves_mod_audit_when_ticks_also_diverge() {
    let dir = TempDir::new("replay_mod_and_tick_diverge");
    let fp_a =
        ReplayModStackFingerprint::new(vec![sample_mod("core.a", "1.0.0", 0x11)], [0x10; 32])
            .expect("fp_a");
    let fp_b =
        ReplayModStackFingerprint::new(vec![sample_mod("core.a", "2.0.0", 0x11)], [0x10; 32])
            .expect("fp_b");

    let initial = sample_layered_hash(1);
    let cp_30 = sample_layered_hash(30);
    let cp_60_exp = sample_layered_hash(60);
    let cp_60_act = cp_60_exp.with_layer(HashLayer::Physics, [0xfe; 32]);
    let final_90 = sample_layered_hash(90);

    let mut rec_a = ReplayRecorder::new(
        ReplayHeader::new_layered(0x3003, "0.1.0", "diorama_slice", 60, initial, 30)
            .with_mod_fingerprint(fp_a),
    );
    rec_a.record_layered_checkpoint(30, cp_30).expect("cp30 a");
    rec_a
        .record_layered_checkpoint(60, cp_60_exp)
        .expect("cp60 a");
    let rep_a = rec_a.finish_layered(90, final_90).expect("finish a");

    let mut rec_b = ReplayRecorder::new(
        ReplayHeader::new_layered(0x3003, "0.1.0", "diorama_slice", 60, initial, 30)
            .with_mod_fingerprint(fp_b),
    );
    rec_b.record_layered_checkpoint(30, cp_30).expect("cp30 b");
    rec_b
        .record_layered_checkpoint(60, cp_60_act)
        .expect("cp60 b");
    let rep_b = rec_b.finish_layered(90, final_90).expect("finish b");

    let path_a = dir.path().join("a.replay");
    let path_b = dir.path().join("b.replay");
    fs::write(&path_a, rep_a.to_bytes()).expect("write a");
    fs::write(&path_b, rep_b.to_bytes()).expect("write b");

    let out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &path_a.to_string_lossy(),
            &path_b.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn replay-diff both diverge");
    assert_eq!(out.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));

    let parsed = parse_json(String::from_utf8(out.stdout).expect("utf-8").trim());
    let obj = parsed.as_object().expect("json obj");
    assert_eq!(
        obj.get("divergence_kind")
            .expect("divergence_kind")
            .as_str()
            .expect("str"),
        "hash_mismatch"
    );
    let mod_audit = obj
        .get("mod_audit")
        .expect("mod_audit")
        .as_object()
        .expect("mod_audit obj");
    assert!(
        !mod_audit
            .get("compatible")
            .expect("compatible")
            .as_bool()
            .expect("bool")
    );
    assert_eq!(
        mod_audit
            .get("mismatch_count")
            .expect("mismatch_count")
            .as_u64()
            .expect("u64"),
        1
    );
}

#[test]
fn legacy_v2_replay_backward_compatibility_and_mod_baseline_override() {
    let dir = TempDir::new("replay_mod_legacy");

    let legacy_replay = build_replay_with_mods(0x4004, None, 60);
    let vanilla_fp = ReplayModStackFingerprint::vanilla([0x77; 32]);
    let v3_vanilla_replay = build_replay_with_mods(0x4004, Some(vanilla_fp.clone()), 60);
    let modded_fp =
        ReplayModStackFingerprint::new(vec![sample_mod("extra.mod", "1.0.0", 0x99)], [0x77; 32])
            .expect("modded fp");
    let v3_modded_replay = build_replay_with_mods(0x4004, Some(modded_fp.clone()), 60);

    let legacy_path = dir.path().join("legacy_v2.replay");
    let vanilla_path = dir.path().join("v3_vanilla.replay");
    let modded_path = dir.path().join("v3_modded.replay");
    let vanilla_baseline = dir.path().join("vanilla_baseline.json");
    let modded_baseline = dir.path().join("modded_baseline.json");

    fs::write(&legacy_path, legacy_replay.to_bytes()).expect("write legacy");
    fs::write(&vanilla_path, v3_vanilla_replay.to_bytes()).expect("write vanilla");
    fs::write(&modded_path, v3_modded_replay.to_bytes()).expect("write modded");
    write_baseline_json(&vanilla_baseline, &vanilla_fp);
    write_baseline_json(&modded_baseline, &modded_fp);

    // 1. replay-inspect legacy v2 without baseline -> mod_fingerprint is null, EXIT_OK
    let inspect_legacy = Command::new(hub_bin())
        .args(["replay-inspect", &legacy_path.to_string_lossy(), "--json"])
        .output()
        .expect("spawn inspect legacy");
    assert_eq!(inspect_legacy.status.code(), Some(i32::from(EXIT_OK)));
    let legacy_json = parse_json(
        String::from_utf8(inspect_legacy.stdout)
            .expect("utf-8")
            .trim(),
    );
    let legacy_obj = legacy_json.as_object().expect("legacy obj");
    assert_eq!(
        legacy_obj.get("mod_fingerprint").expect("mod_fingerprint"),
        &ParsedJson::Null
    );

    // 2. replay-inspect legacy v2 vs vanilla baseline -> compatible, EXIT_OK
    let inspect_legacy_vanilla = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &legacy_path.to_string_lossy(),
            "--mod-baseline",
            &vanilla_baseline.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn inspect legacy vs vanilla");
    assert_eq!(
        inspect_legacy_vanilla.status.code(),
        Some(i32::from(EXIT_OK))
    );

    // 3. replay-inspect legacy v2 vs modded baseline -> EXIT_REPLAY_MOD_MISMATCH
    let inspect_legacy_modded = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &legacy_path.to_string_lossy(),
            "--mod-baseline",
            &modded_baseline.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn inspect legacy vs modded");
    assert_eq!(
        inspect_legacy_modded.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );

    // 4. replay-diff legacy v2 vs legacy v2 -> EXIT_OK, mod_audit is null
    let diff_legacy_pair = Command::new(hub_bin())
        .args([
            "replay-diff",
            &legacy_path.to_string_lossy(),
            &legacy_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff legacy pair");
    assert_eq!(diff_legacy_pair.status.code(), Some(i32::from(EXIT_OK)));
    let diff_legacy_json = parse_json(
        String::from_utf8(diff_legacy_pair.stdout)
            .expect("utf-8")
            .trim(),
    );
    assert_eq!(
        diff_legacy_json
            .as_object()
            .expect("obj")
            .get("mod_audit")
            .expect("mod_audit"),
        &ParsedJson::Null
    );

    // 5. replay-diff legacy v2 vs v3 vanilla -> EXIT_OK, legacy_baseline == true
    let diff_legacy_vanilla = Command::new(hub_bin())
        .args([
            "replay-diff",
            &legacy_path.to_string_lossy(),
            &vanilla_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff legacy vs vanilla");
    assert_eq!(diff_legacy_vanilla.status.code(), Some(i32::from(EXIT_OK)));

    // 6. replay-diff legacy v2 vs v3 modded -> EXIT_REPLAY_MOD_MISMATCH
    let diff_legacy_modded = Command::new(hub_bin())
        .args([
            "replay-diff",
            &legacy_path.to_string_lossy(),
            &modded_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff legacy vs modded");
    assert_eq!(
        diff_legacy_modded.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );

    // 7. replay-diff v3_modded vs v3_modded WITH --mod-baseline vanilla_baseline -> EXIT_REPLAY_MOD_MISMATCH
    let diff_with_baseline = Command::new(hub_bin())
        .args([
            "replay-diff",
            &modded_path.to_string_lossy(),
            &modded_path.to_string_lossy(),
            "--mod-baseline",
            &vanilla_baseline.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff with explicit baseline");
    assert_eq!(
        diff_with_baseline.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );
}

#[test]
fn replay_mod_audit_json_is_cross_platform_path_deterministic_and_handles_faults() {
    let dir_a = TempDir::new("replay_mod_det_a");
    let dir_b = TempDir::new("replay_mod_det_b");

    let fp_exp =
        ReplayModStackFingerprint::new(vec![sample_mod("core.sim", "1.0.0", 0x31)], [0x41; 32])
            .expect("fp_exp");
    let fp_act =
        ReplayModStackFingerprint::new(vec![sample_mod("core.sim", "1.1.0", 0x31)], [0x41; 32])
            .expect("fp_act");

    let rep_exp = build_replay_with_mods(0x5005, Some(fp_exp.clone()), 60);
    let rep_act = build_replay_with_mods(0x5005, Some(fp_act), 60);

    for root in [dir_a.path(), dir_b.path()] {
        fs::create_dir_all(root.join("sub")).expect("mkdir sub");
        fs::write(root.join("sub/expected.replay"), rep_exp.to_bytes()).expect("write exp");
        fs::write(root.join("sub/actual.replay"), rep_act.to_bytes()).expect("write act");
        write_baseline_json(&root.join("sub/baseline.json"), &fp_exp);
    }

    let diff_a = Command::new(hub_bin())
        .args([
            "replay-diff",
            &dir_a.path().join("sub/expected.replay").to_string_lossy(),
            &dir_a.path().join("sub/actual.replay").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff a");
    let diff_b = Command::new(hub_bin())
        .args([
            "replay-diff",
            &dir_b.path().join("sub/expected.replay").to_string_lossy(),
            &dir_b.path().join("sub/actual.replay").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diff b");

    assert_eq!(
        diff_a.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );
    assert_eq!(
        diff_b.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );

    let text_a = String::from_utf8(diff_a.stdout).expect("utf-8 a");
    let text_b = String::from_utf8(diff_b.stdout).expect("utf-8 b");
    assert_eq!(
        normalize_root(&text_a, dir_a.path()),
        normalize_root(&text_b, dir_b.path()),
        "replay-diff mod mismatch JSON must be identical after root normalization"
    );

    let inspect_a = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &dir_a.path().join("sub/actual.replay").to_string_lossy(),
            "--mod-baseline",
            &dir_a.path().join("sub/baseline.json").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn inspect a");
    let inspect_b = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &dir_b.path().join("sub/actual.replay").to_string_lossy(),
            "--mod-baseline",
            &dir_b.path().join("sub/baseline.json").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn inspect b");

    assert_eq!(
        inspect_a.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );
    assert_eq!(
        inspect_b.status.code(),
        Some(i32::from(EXIT_REPLAY_MOD_MISMATCH))
    );
    let insp_text_a = String::from_utf8(inspect_a.stdout).expect("utf-8 inspect a");
    let insp_text_b = String::from_utf8(inspect_b.stdout).expect("utf-8 inspect b");
    assert_eq!(
        normalize_root(&insp_text_a, dir_a.path()),
        normalize_root(&insp_text_b, dir_b.path()),
        "replay-inspect mod mismatch JSON must be identical after root normalization"
    );

    // Fault injection: invalid --mod-policy -> EXIT_INVALID_ARGS
    let bad_policy = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &dir_a.path().join("sub/actual.replay").to_string_lossy(),
            "--mod-policy",
            "bogus",
        ])
        .output()
        .expect("spawn bad policy");
    assert_eq!(bad_policy.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));

    // Fault injection: missing baseline file -> EXIT_IO
    let missing_baseline = Command::new(hub_bin())
        .args([
            "replay-inspect",
            &dir_a.path().join("sub/actual.replay").to_string_lossy(),
            "--mod-baseline",
            &dir_a
                .path()
                .join("sub/does_not_exist.json")
                .to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn missing baseline");
    assert_eq!(missing_baseline.status.code(), Some(i32::from(EXIT_IO)));

    // Fault injection: corrupt baseline JSON -> EXIT_REPLAY_FAILED
    let corrupt_baseline = dir_a.path().join("sub/corrupt.json");
    fs::write(&corrupt_baseline, "{ not valid json").expect("write corrupt baseline");
    let corrupt_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &dir_a.path().join("sub/expected.replay").to_string_lossy(),
            &dir_a.path().join("sub/actual.replay").to_string_lossy(),
            "--mod-baseline",
            &corrupt_baseline.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn corrupt baseline");
    assert_eq!(
        corrupt_out.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );
}

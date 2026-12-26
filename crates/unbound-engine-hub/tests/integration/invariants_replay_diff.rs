use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, HashLayer, LayeredWorldHash, hash_to_hex};
use unbound_engine_hub::{
    EXIT_DOCTOR_FAILED, EXIT_INVALID_ARGS, EXIT_IO, EXIT_OK, EXIT_REPLAY_DIVERGED,
    EXIT_REPLAY_FAILED, REPLAY_DIFF_JSON_SCHEMA_VERSION, diff_replay_files, format_hash_log_line,
};
use unbound_engine_input::{ReplayFile, ReplayHeader, ReplayRecorder};

use super::{ParsedJson, TempDir, create_healthy_workspace, parse_json, sample_layered_hash};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn build_layered_replay(
    seed: u64,
    cp_30: LayeredWorldHash,
    cp_60: LayeredWorldHash,
    final_90: LayeredWorldHash,
) -> ReplayFile {
    let initial = sample_layered_hash(1);
    let header = ReplayHeader::new_layered(seed, "0.1.0", "diorama_slice", 60, initial, 30);
    let mut recorder = ReplayRecorder::new(header);
    recorder
        .record_layered_checkpoint(30, cp_30)
        .expect("record checkpoint 30");
    recorder
        .record_layered_checkpoint(60, cp_60)
        .expect("record checkpoint 60");
    recorder
        .finish_layered(90, final_90)
        .expect("finish layered replay")
}

fn perturbed_digest(tag: &[u8], salt: u64) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(tag);
    hasher.write_u64(salt);
    hasher.finalize()
}

#[test]
fn replay_diff_identical_binary_replays_and_hash_logs_exit_ok_deterministically() {
    let dir = TempDir::new("replay_diff_match");
    let cp_30 = sample_layered_hash(30);
    let cp_60 = sample_layered_hash(60);
    let final_90 = sample_layered_hash(90);

    let replay_a = build_layered_replay(0xabcd_1234, cp_30, cp_60, final_90);
    let replay_b = build_layered_replay(0xabcd_1234, cp_30, cp_60, final_90);

    let lib_report = diff_replay_files(&replay_a, &replay_b);
    assert!(lib_report.is_match());
    assert_eq!(lib_report.exit_code, EXIT_OK);
    assert_eq!(lib_report.first_divergent_tick, None);
    assert_eq!(lib_report.last_matched_tick, Some(90));
    assert_eq!(lib_report.compared_ticks, 3);

    let path_a = dir.path().join("baseline.replay");
    let path_b = dir.path().join("candidate.replay");
    fs::write(&path_a, replay_a.to_bytes()).expect("write baseline replay");
    fs::write(&path_b, replay_b.to_bytes()).expect("write candidate replay");

    let str_a = path_a.to_string_lossy().into_owned();
    let str_b = path_b.to_string_lossy().into_owned();

    let out_1 = Command::new(hub_bin())
        .args(["replay-diff", &str_a, &str_b, "--json"])
        .output()
        .expect("spawn replay-diff #1");
    let out_2 = Command::new(hub_bin())
        .args(["replay-diff", &str_a, &str_b, "--json"])
        .output()
        .expect("spawn replay-diff #2");

    assert_eq!(out_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(out_2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        out_1.stdout, out_2.stdout,
        "replay-diff --json must be byte-for-byte deterministic"
    );

    let stdout = String::from_utf8(out_1.stdout).expect("utf-8 stdout");
    let parsed = parse_json(stdout.trim());
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("json u64"),
        REPLAY_DIFF_JSON_SCHEMA_VERSION
    );
    assert_eq!(
        map.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "replay-diff"
    );
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert!(
        map.get("matched")
            .expect("matched")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_OK)
    );
    assert_eq!(
        map.get("divergence_kind")
            .expect("divergence_kind")
            .as_str()
            .expect("json str"),
        "none"
    );
    assert_eq!(
        map.get("first_divergent_tick")
            .expect("first_divergent_tick"),
        &ParsedJson::Null
    );
    assert_eq!(
        map.get("layered_diff").expect("layered_diff"),
        &ParsedJson::Null
    );
    assert_eq!(
        map.get("compared_ticks")
            .expect("compared_ticks")
            .as_u64()
            .expect("json u64"),
        3
    );

    let kv_log = [
        "# canonical deterministic hash log",
        &format_hash_log_line(30, &cp_30),
        &format_hash_log_line(60, &cp_60),
        &format_hash_log_line(90, &final_90),
    ]
    .join("\n");
    let jsonl_log = [
        (30_u64, &cp_30),
        (60_u64, &cp_60),
        (90_u64, &final_90),
    ]
    .iter()
    .map(|(tick, h)| {
        format!(
            "{{\"tick\": {tick}, \"world_hash\": \"{}\", \"ecs\": \"{}\", \"physics\": \"{}\", \"nav\": \"{}\", \"input\": \"{}\", \"rng_clock\": \"{}\", \"animation\": \"{}\"}}",
            hash_to_hex(&h.world_hash),
            hash_to_hex(&h.ecs_hash),
            hash_to_hex(&h.physics_hash),
            hash_to_hex(&h.nav_hash),
            hash_to_hex(&h.input_hash),
            hash_to_hex(&h.rng_clock_hash),
            hash_to_hex(&h.animation_hash),
        )
    })
    .collect::<Vec<_>>()
    .join("\n");

    let kv_path = dir.path().join("baseline.hashlog");
    let jsonl_path = dir.path().join("candidate.jsonl");
    fs::write(&kv_path, kv_log).expect("write kv hash log");
    fs::write(&jsonl_path, jsonl_log).expect("write jsonl hash log");

    let log_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &kv_path.to_string_lossy(),
            &jsonl_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn replay-diff on hash logs");
    assert_eq!(log_out.status.code(), Some(i32::from(EXIT_OK)));
    let log_json = parse_json(String::from_utf8(log_out.stdout).expect("utf-8").trim());
    assert!(
        log_json
            .as_object()
            .expect("json object")
            .get("matched")
            .expect("matched")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        log_json
            .as_object()
            .expect("json object")
            .get("expected_format")
            .expect("expected_format")
            .as_str()
            .expect("json str"),
        "hash_log"
    );

    let cross_out = Command::new(hub_bin())
        .args(["replay-diff", &str_a, &kv_path.to_string_lossy(), "--json"])
        .output()
        .expect("spawn cross-format replay-diff");
    assert_eq!(cross_out.status.code(), Some(i32::from(EXIT_OK)));
}

#[test]
fn replay_diff_pinpoints_first_divergent_tick_and_layered_world_hash_diff() {
    let dir = TempDir::new("replay_diff_diverge");
    let cp_30 = sample_layered_hash(30);
    let cp_60_expected = sample_layered_hash(60);
    let cp_60_actual = cp_60_expected
        .with_layer(HashLayer::Physics, perturbed_digest(b"physics_drift", 60))
        .with_layer(HashLayer::Nav, perturbed_digest(b"nav_drift", 60));
    let final_90_expected = sample_layered_hash(90);
    let final_90_actual =
        final_90_expected.with_layer(HashLayer::Ecs, perturbed_digest(b"ecs_late_drift", 90));

    let expected_replay = build_layered_replay(0x7777, cp_30, cp_60_expected, final_90_expected);
    let actual_replay = build_layered_replay(0x7777, cp_30, cp_60_actual, final_90_actual);

    let exp_path = dir.path().join("expected.replay");
    let act_path = dir.path().join("actual.replay");
    fs::write(&exp_path, expected_replay.to_bytes()).expect("write expected replay");
    fs::write(&act_path, actual_replay.to_bytes()).expect("write actual replay");

    let exp_str = exp_path.to_string_lossy().into_owned();
    let act_str = act_path.to_string_lossy().into_owned();

    let run_a = Command::new(hub_bin())
        .args(["replay-diff", &exp_str, &act_str, "--json"])
        .output()
        .expect("spawn divergent replay-diff #1");
    let run_b = Command::new(hub_bin())
        .args(["replay-diff", &exp_str, &act_str, "--json"])
        .output()
        .expect("spawn divergent replay-diff #2");

    assert_eq!(run_a.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    assert_eq!(run_b.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    assert_eq!(
        run_a.stdout, run_b.stdout,
        "divergent replay-diff --json must be byte-for-byte deterministic"
    );

    let stdout = String::from_utf8(run_a.stdout).expect("utf-8 stdout");
    let parsed = parse_json(stdout.trim());
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "diverged"
    );
    assert!(
        !map.get("matched")
            .expect("matched")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_REPLAY_DIVERGED)
    );
    assert_eq!(
        map.get("divergence_kind")
            .expect("divergence_kind")
            .as_str()
            .expect("json str"),
        "hash_mismatch"
    );
    assert_eq!(
        map.get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64()
            .expect("json u64"),
        60
    );
    assert_eq!(
        map.get("last_matched_tick")
            .expect("last_matched_tick")
            .as_u64()
            .expect("json u64"),
        30
    );

    let layered = map
        .get("layered_diff")
        .expect("layered_diff")
        .as_object()
        .expect("json object");
    assert!(
        layered
            .get("expected_valid")
            .expect("expected_valid")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        layered
            .get("actual_valid")
            .expect("actual_valid")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        !layered
            .get("world_hash_matches")
            .expect("world_hash_matches")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        layered
            .get("first_divergent_layer")
            .expect("first_divergent_layer")
            .as_str()
            .expect("json str"),
        "physics"
    );
    assert_eq!(
        layered
            .get("divergent_mask")
            .expect("divergent_mask")
            .as_str()
            .expect("json str"),
        "0x06"
    );

    let divergent_names: Vec<&str> = layered
        .get("divergent_layers")
        .expect("divergent_layers")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("layer")
                .expect("layer")
                .as_str()
                .expect("json str")
        })
        .collect();
    assert_eq!(divergent_names, vec!["physics", "nav"]);

    let matching_names: Vec<&str> = layered
        .get("matching_layers")
        .expect("matching_layers")
        .as_array()
        .expect("json array")
        .iter()
        .map(|v| v.as_str().expect("json str"))
        .collect();
    assert_eq!(
        matching_names,
        vec!["ecs", "input", "rng_clock", "animation"]
    );

    let full_log = [
        format_hash_log_line(30, &cp_30),
        format_hash_log_line(60, &cp_60_expected),
    ]
    .join("\n");
    let short_log = format_hash_log_line(30, &cp_30);
    let full_path = dir.path().join("full.log");
    let short_path = dir.path().join("short.log");
    fs::write(&full_path, full_log).expect("write full log");
    fs::write(&short_path, short_log).expect("write short log");

    let missing_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &full_path.to_string_lossy(),
            &short_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn missing-tick replay-diff");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_REPLAY_DIVERGED))
    );
    let missing_json = parse_json(String::from_utf8(missing_out.stdout).expect("utf-8").trim());
    let missing_map = missing_json.as_object().expect("json object");
    assert_eq!(
        missing_map
            .get("divergence_kind")
            .expect("divergence_kind")
            .as_str()
            .expect("json str"),
        "missing_tick_in_actual"
    );
    assert_eq!(
        missing_map
            .get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64()
            .expect("json u64"),
        60
    );
}

#[test]
fn replay_diff_handles_missing_and_corrupt_inputs_with_semantic_exit_codes() {
    let dir = TempDir::new("replay_diff_errors");
    let valid_replay = build_layered_replay(
        0x1111,
        sample_layered_hash(30),
        sample_layered_hash(60),
        sample_layered_hash(90),
    );
    let valid_path = dir.path().join("valid.replay");
    fs::write(&valid_path, valid_replay.to_bytes()).expect("write valid replay");
    let valid_str = valid_path.to_string_lossy().into_owned();

    let missing_path = dir.path().join("does_not_exist.replay");
    let out_missing = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &missing_path.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with missing file");
    assert_eq!(out_missing.status.code(), Some(i32::from(EXIT_IO)));

    let corrupt_replay = dir.path().join("corrupt.replay");
    fs::write(&corrupt_replay, b"UBRPLY01_corrupted_payload").expect("write corrupt replay");
    let out_corrupt = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &corrupt_replay.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with corrupt replay");
    assert_eq!(
        out_corrupt.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );

    let bad_log = dir.path().join("non_monotonic.log");
    fs::write(
        &bad_log,
        format!(
            "{}\n{}\n",
            format_hash_log_line(60, &sample_layered_hash(60)),
            format_hash_log_line(30, &sample_layered_hash(30)),
        ),
    )
    .expect("write non-monotonic log");
    let out_bad_log = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &bad_log.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with bad hash log");
    assert_eq!(
        out_bad_log.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );

    let empty_log = dir.path().join("empty.log");
    fs::write(&empty_log, "# only comments\n\n").expect("write empty log");
    let out_empty = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &empty_log.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with empty hash log");
    assert_eq!(out_empty.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));

    let out_args = Command::new(hub_bin())
        .args(["replay-diff", &valid_str])
        .output()
        .expect("spawn replay-diff with missing arg");
    assert_eq!(out_args.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));
}

#[test]
fn doctor_validates_glam_single_version_and_zero_gameplay_coupling_invariants() {
    let dir = TempDir::new("doctor_invariants");
    let root = dir.path();
    create_healthy_workspace(root);

    fs::create_dir_all(root.join("crates/unbound-engine-core/src")).expect("mkdir core src");
    fs::create_dir_all(root.join("crates/unbound-engine-physics/src")).expect("mkdir physics src");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\nglam = { version = \"0.33\", features = [\"bytemuck\", \"serde\"] }\n",
    )
    .expect("write root Cargo.toml");
    fs::write(
        root.join("crates/unbound-engine-core/Cargo.toml"),
        "[package]\nname = \"unbound-engine-core\"\nversion = \"0.1.0\"\n\n[dependencies]\nglam = { workspace = true }\n",
    )
    .expect("write core Cargo.toml");
    fs::write(
        root.join("crates/unbound-engine-physics/Cargo.toml"),
        "[package]\nname = \"unbound-engine-physics\"\nversion = \"0.1.0\"\n\n[dependencies]\nglam = { workspace = true }\n",
    )
    .expect("write physics Cargo.toml");
    fs::write(
        root.join("crates/unbound-engine-core/src/lib.rs"),
        "pub fn clean_engine_fn() -> u32 { 42 }\n",
    )
    .expect("write clean core lib.rs");

    let healthy_lock = r#"version = 4

[[package]]
name = "glam"
version = "0.29.3"

[[package]]
name = "glam"
version = "0.33.12"

[[package]]
name = "third-party-nav"
version = "0.9.3"
dependencies = [
 "glam 0.29.3",
]

[[package]]
name = "unbound-engine-core"
version = "0.1.0"
dependencies = [
 "glam 0.33.12",
]

[[package]]
name = "unbound-engine-physics"
version = "0.1.0"
dependencies = [
 "glam 0.33.12",
]
"#;
    fs::write(root.join("Cargo.lock"), healthy_lock).expect("write healthy Cargo.lock");

    let allowed_example_symbol = concat!("Swarm", "Unit");
    fs::write(
        root.join("crates/unbound-engine/examples/swarm_slice.rs"),
        format!("struct {allowed_example_symbol};\nfn main() {{}}\n"),
    )
    .expect("write swarm_slice example");

    let root_str = root.to_string_lossy().into_owned();
    let ok_out = Command::new(hub_bin())
        .args(["doctor", &root_str, "--json"])
        .output()
        .expect("spawn doctor on healthy invariant workspace");
    assert_eq!(ok_out.status.code(), Some(i32::from(EXIT_OK)));
    let ok_json = parse_json(String::from_utf8(ok_out.stdout).expect("utf-8").trim());
    let ok_map = ok_json.as_object().expect("json object");
    assert!(
        ok_map
            .get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    let inv = ok_map
        .get("invariants")
        .expect("invariants")
        .as_object()
        .expect("json object");
    assert!(
        inv.get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        inv.get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        inv.get("workspace_glam_manifest_version")
            .expect("workspace_glam_manifest_version")
            .as_str()
            .expect("json str"),
        "0.33"
    );
    let lock_versions: Vec<&str> = inv
        .get("workspace_glam_lock_versions")
        .expect("workspace_glam_lock_versions")
        .as_array()
        .expect("json array")
        .iter()
        .map(|v| v.as_str().expect("json str"))
        .collect();
    assert_eq!(lock_versions, vec!["0.33.12"]);

    let conflicted_lock = r#"version = 4

[[package]]
name = "glam"
version = "0.33.12"

[[package]]
name = "glam"
version = "0.34.0"

[[package]]
name = "unbound-engine-core"
version = "0.1.0"
dependencies = [
 "glam 0.33.12",
]

[[package]]
name = "unbound-engine-physics"
version = "0.1.0"
dependencies = [
 "glam 0.34.0",
]
"#;
    fs::write(root.join("Cargo.lock"), conflicted_lock).expect("write conflicted Cargo.lock");
    let forbidden_dep = concat!("survivor", "-demo");
    fs::write(
        root.join("crates/unbound-engine-physics/Cargo.toml"),
        format!(
            "[package]\nname = \"unbound-engine-physics\"\nversion = \"0.1.0\"\n\n[dependencies]\nglam = \"0.34\"\n{forbidden_dep} = {{ path = \"../demo\" }}\n"
        ),
    )
    .expect("write bad physics Cargo.toml");
    let leaked_symbol = concat!("DashCooldown", "Hud");
    fs::write(
        root.join("crates/unbound-engine-core/src/leaked.rs"),
        format!("pub struct {leaked_symbol};\n"),
    )
    .expect("write leaked.rs");

    let fail_a = Command::new(hub_bin())
        .args(["doctor", &root_str, "--json"])
        .output()
        .expect("spawn failing doctor #1");
    let fail_b = Command::new(hub_bin())
        .args(["doctor", &root_str, "--json"])
        .output()
        .expect("spawn failing doctor #2");

    assert_eq!(fail_a.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    assert_eq!(fail_b.status.code(), Some(i32::from(EXIT_DOCTOR_FAILED)));
    assert_eq!(
        fail_a.stdout, fail_b.stdout,
        "failing doctor --json with invariant violations must be byte-deterministic"
    );

    let fail_stdout = String::from_utf8(fail_a.stdout).expect("utf-8");
    let fail_json = parse_json(fail_stdout.trim());
    let fail_map = fail_json.as_object().expect("json object");
    assert!(
        !fail_map
            .get("healthy")
            .expect("healthy")
            .as_bool()
            .expect("json bool")
    );
    let fail_inv = fail_map
        .get("invariants")
        .expect("invariants")
        .as_object()
        .expect("json object");
    assert!(
        !fail_inv
            .get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        !fail_inv
            .get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
            .expect("json bool")
    );

    let diag_codes: Vec<&str> = fail_map
        .get("diagnostics")
        .expect("diagnostics")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("code")
                .expect("code")
                .as_str()
                .expect("json str")
        })
        .collect();
    for expected in [
        "GLAM_VERSION_CONFLICT",
        "GLAM_VERSION_MISMATCH",
        "GAMEPLAY_COUPLING_VIOLATION",
    ] {
        assert!(
            diag_codes.contains(&expected),
            "expected `{expected}` in {diag_codes:?}\nfull json:\n{fail_stdout}"
        );
    }

    let real_repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let real_out = Command::new(hub_bin())
        .args(["doctor", &real_repo_root.to_string_lossy(), "--json"])
        .output()
        .expect("spawn doctor on real repo root");
    assert_eq!(real_out.status.code(), Some(i32::from(EXIT_OK)));
    let real_json = parse_json(String::from_utf8(real_out.stdout).expect("utf-8").trim());
    let real_inv = real_json
        .as_object()
        .expect("json object")
        .get("invariants")
        .expect("invariants")
        .as_object()
        .expect("json object");
    assert!(
        real_inv
            .get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        real_inv
            .get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
            .expect("json bool")
    );
}

fn build_long_layered_replay(seed: u64, count: u64, diverge_tick: Option<u64>) -> ReplayFile {
    let initial = sample_layered_hash(1);
    let header = ReplayHeader::new_layered(seed, "0.1.0", "diorama_slice", 60, initial, 10);
    let mut recorder = ReplayRecorder::new(header);
    for idx in 1..count {
        let tick = idx * 10;
        let mut h = sample_layered_hash(tick);
        if diverge_tick.is_some_and(|dt| tick >= dt) {
            h.set_layer(HashLayer::Physics, perturbed_digest(b"tm_phys", tick));
        }
        recorder
            .record_layered_checkpoint(tick, h)
            .expect("record long checkpoint");
    }
    let final_tick = count * 10;
    let mut final_h = sample_layered_hash(final_tick);
    if diverge_tick.is_some_and(|dt| final_tick >= dt) {
        final_h.set_layer(HashLayer::Physics, perturbed_digest(b"tm_phys", final_tick));
    }
    recorder
        .finish_layered(final_tick, final_h)
        .expect("finish long layered replay")
}

#[test]
fn replay_diff_uses_time_machine_binary_and_linear_strategies_on_long_timelines() {
    let dir = TempDir::new("replay_diff_strategies");
    let baseline = build_long_layered_replay(0x7777, 64, None);
    let candidate = build_long_layered_replay(0x7777, 64, Some(430));

    let base_path = dir.path().join("base.replay");
    let cand_path = dir.path().join("cand.replay");
    fs::write(&base_path, baseline.to_bytes()).expect("write base replay");
    fs::write(&cand_path, candidate.to_bytes()).expect("write cand replay");
    let base_str = base_path.to_string_lossy().into_owned();
    let cand_str = cand_path.to_string_lossy().into_owned();

    let bin_out = Command::new(hub_bin())
        .args(["replay-diff", &base_str, &cand_str, "--json"])
        .output()
        .expect("spawn binary strategy replay-diff");
    assert_eq!(bin_out.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    let bin_json = parse_json(String::from_utf8(bin_out.stdout).expect("utf-8").trim());
    let bin_map = bin_json.as_object().expect("json object");
    assert_eq!(
        bin_map
            .get("search_strategy")
            .expect("search_strategy")
            .as_str()
            .expect("json str"),
        "binary"
    );
    assert_eq!(
        bin_map
            .get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64()
            .expect("json u64"),
        430
    );
    assert_eq!(
        bin_map
            .get("last_matched_tick")
            .expect("last_matched_tick")
            .as_u64()
            .expect("json u64"),
        420
    );
    let bin_probes = bin_map
        .get("probes")
        .expect("probes")
        .as_u64()
        .expect("json u64");
    assert!(
        bin_probes > 0 && bin_probes < 20,
        "binary probes={bin_probes}"
    );
    assert_eq!(
        bin_map
            .get("layered_diff")
            .expect("layered_diff")
            .as_object()
            .expect("json object")
            .get("first_divergent_layer")
            .expect("first_divergent_layer")
            .as_str()
            .expect("json str"),
        "physics"
    );

    let lin_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &base_str,
            &cand_str,
            "--strategy",
            "linear",
            "--json",
        ])
        .output()
        .expect("spawn linear strategy replay-diff");
    assert_eq!(lin_out.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    let lin_json = parse_json(String::from_utf8(lin_out.stdout).expect("utf-8").trim());
    let lin_map = lin_json.as_object().expect("json object");
    assert_eq!(
        lin_map
            .get("search_strategy")
            .expect("search_strategy")
            .as_str()
            .expect("json str"),
        "linear"
    );
    assert_eq!(
        lin_map
            .get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64()
            .expect("json u64"),
        430
    );
    let lin_probes = lin_map
        .get("probes")
        .expect("probes")
        .as_u64()
        .expect("json u64");
    assert_eq!(lin_probes, 43);
    assert!(bin_probes < lin_probes);

    let text_out = Command::new(hub_bin())
        .args(["replay-diff", &base_str, &cand_str, "--strategy=binary"])
        .output()
        .expect("spawn text replay-diff");
    assert_eq!(
        text_out.status.code(),
        Some(i32::from(EXIT_REPLAY_DIVERGED))
    );
    let text = format!(
        "{}{}",
        String::from_utf8(text_out.stdout).expect("utf-8"),
        String::from_utf8(text_out.stderr).expect("utf-8"),
    );
    assert!(text.contains("strategy=binary"), "text:\n{text}");
    assert!(text.contains("probes="), "text:\n{text}");
    assert!(text.contains("first_divergent_tick: 430"), "text:\n{text}");
    assert!(
        text.contains("first_divergent_layer: physics"),
        "text:\n{text}"
    );

    let bad_strategy = Command::new(hub_bin())
        .args(["replay-diff", &base_str, &cand_str, "--strategy", "random"])
        .output()
        .expect("spawn invalid strategy replay-diff");
    assert_eq!(
        bad_strategy.status.code(),
        Some(i32::from(EXIT_INVALID_ARGS))
    );
}

fn format_timeline_checkpoint_entry(tick: u64, h: &LayeredWorldHash, nested: bool) -> String {
    let world = hash_to_hex(&h.world_hash);
    let ecs = hash_to_hex(&h.layer_hash(HashLayer::Ecs));
    let physics = hash_to_hex(&h.layer_hash(HashLayer::Physics));
    let nav = hash_to_hex(&h.layer_hash(HashLayer::Nav));
    let input = hash_to_hex(&h.layer_hash(HashLayer::Input));
    let rng_clock = hash_to_hex(&h.layer_hash(HashLayer::RngClock));
    let animation = hash_to_hex(&h.layer_hash(HashLayer::Animation));
    if nested {
        format!(
            "{{\"tick\":{tick},\"layered_hash\":{{\"world_hash\":\"{world}\",\"ecs\":\"{ecs}\",\"physics\":\"{physics}\",\"nav\":\"{nav}\",\"input\":\"{input}\",\"rng_clock\":\"{rng_clock}\",\"animation\":\"{animation}\"}}}}"
        )
    } else {
        format!(
            "{{\"tick\":{tick},\"world_hash\":\"{world}\",\"ecs\":\"{ecs}\",\"physics\":\"{physics}\",\"nav\":\"{nav}\",\"input\":\"{input}\",\"rng_clock\":\"{rng_clock}\",\"animation\":\"{animation}\"}}"
        )
    }
}

#[test]
fn replay_diff_supports_timeline_checkpoint_json_and_fail_fast_on_corrupt_files() {
    let dir = TempDir::new("replay_diff_timeline_json");
    let cp_30 = sample_layered_hash(30);
    let cp_60 = sample_layered_hash(60);
    let final_90 = sample_layered_hash(90);

    let replay = build_layered_replay(0xabcd_1234, cp_30, cp_60, final_90);
    let replay_path = dir.path().join("baseline.replay");
    fs::write(&replay_path, replay.to_bytes()).expect("write baseline replay");

    let matching_timeline_json = format!(
        "{{\"seed\":{},\"map_id\":\"diorama_slice\",\"engine_version\":\"0.1.0\",\"tick_hz\":60,\"checkpoints\":[{},{},{}]}}",
        0xabcd_1234_u64,
        format_timeline_checkpoint_entry(30, &cp_30, true),
        format_timeline_checkpoint_entry(60, &cp_60, true),
        format_timeline_checkpoint_entry(90, &final_90, true),
    );
    let matching_json_path = dir.path().join("candidate.timeline.json");
    fs::write(&matching_json_path, &matching_timeline_json).expect("write matching timeline json");

    let cross_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &replay_path.to_string_lossy(),
            &matching_json_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn cross-format replay-diff");
    assert_eq!(cross_out.status.code(), Some(i32::from(EXIT_OK)));
    let cross_json = parse_json(String::from_utf8(cross_out.stdout).expect("utf-8").trim());
    let cross_map = cross_json.as_object().expect("json object");
    assert!(
        cross_map
            .get("matched")
            .expect("matched")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        cross_map
            .get("actual_format")
            .expect("actual_format")
            .as_str()
            .expect("json str"),
        "timeline_checkpoint"
    );

    let mut cp_60_diverged = cp_60;
    cp_60_diverged.set_layer(HashLayer::Nav, perturbed_digest(b"nav_timeline_diff", 60));
    let diverged_timeline_json = format!(
        "{{\"ticks\":[{},{},{}]}}",
        format_timeline_checkpoint_entry(30, &cp_30, false),
        format_timeline_checkpoint_entry(60, &cp_60_diverged, false),
        format_timeline_checkpoint_entry(90, &final_90, false),
    );
    let diverged_json_path = dir.path().join("diverged.timeline.json");
    fs::write(&diverged_json_path, &diverged_timeline_json).expect("write diverged timeline json");

    let div_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &matching_json_path.to_string_lossy(),
            &diverged_json_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn diverged timeline json replay-diff");
    assert_eq!(div_out.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    let div_json = parse_json(String::from_utf8(div_out.stdout).expect("utf-8").trim());
    let div_map = div_json.as_object().expect("json object");
    assert_eq!(
        div_map
            .get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64()
            .expect("json u64"),
        60
    );
    assert_eq!(
        div_map
            .get("layered_diff")
            .expect("layered_diff")
            .as_object()
            .expect("json object")
            .get("first_divergent_layer")
            .expect("first_divergent_layer")
            .as_str()
            .expect("json str"),
        "nav"
    );

    let corrupt_json_path = dir.path().join("corrupt.timeline.json");
    fs::write(&corrupt_json_path, "{\"checkpoints\": [").expect("write corrupt json");
    let corrupt_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &matching_json_path.to_string_lossy(),
            &corrupt_json_path.to_string_lossy(),
        ])
        .output()
        .expect("spawn corrupt timeline json");
    assert_eq!(
        corrupt_out.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );

    let empty_json_path = dir.path().join("empty.timeline.json");
    fs::write(&empty_json_path, "{\"checkpoints\": []}").expect("write empty timeline json");
    let empty_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &matching_json_path.to_string_lossy(),
            &empty_json_path.to_string_lossy(),
        ])
        .output()
        .expect("spawn empty timeline json");
    assert_eq!(empty_out.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));

    let non_mono_path = dir.path().join("non_mono.timeline.json");
    fs::write(
        &non_mono_path,
        format!(
            "{{\"checkpoints\":[{},{}]}}",
            format_timeline_checkpoint_entry(60, &cp_60, true),
            format_timeline_checkpoint_entry(30, &cp_30, true),
        ),
    )
    .expect("write non-monotonic timeline json");
    let non_mono_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &matching_json_path.to_string_lossy(),
            &non_mono_path.to_string_lossy(),
        ])
        .output()
        .expect("spawn non-monotonic timeline json");
    assert_eq!(
        non_mono_out.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );
}

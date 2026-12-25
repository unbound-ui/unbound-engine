//! End-to-end CLI integration tests for workspace invariant checks in `doctor`
//! (`glam` single-version lock & zero-gameplay-coupling boundary) and `replay-diff`
//! deterministic divergence localization.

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

    // Reusable library API should report an exact match.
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
    let map = parsed.as_object();
    assert_eq!(
        map.get("schema_version").expect("schema_version").as_u64(),
        REPLAY_DIFF_JSON_SCHEMA_VERSION
    );
    assert_eq!(map.get("command").expect("command").as_str(), "replay-diff");
    assert_eq!(map.get("status").expect("status").as_str(), "ok");
    assert!(map.get("matched").expect("matched").as_bool());
    assert_eq!(
        map.get("exit_code").expect("exit_code").as_u64(),
        u64::from(EXIT_OK)
    );
    assert_eq!(
        map.get("divergence_kind")
            .expect("divergence_kind")
            .as_str(),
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
        map.get("compared_ticks").expect("compared_ticks").as_u64(),
        3
    );

    // Key-value hash log vs JSONL hash log representing the same timeline must also match.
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
            .get("matched")
            .expect("matched")
            .as_bool()
    );
    assert_eq!(
        log_json
            .as_object()
            .get("expected_format")
            .expect("expected_format")
            .as_str(),
        "hash_log"
    );

    // Cross-format comparison: binary `.replay` vs text hash log must also succeed cleanly.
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
    let map = parsed.as_object();
    assert_eq!(map.get("status").expect("status").as_str(), "diverged");
    assert!(!map.get("matched").expect("matched").as_bool());
    assert_eq!(
        map.get("exit_code").expect("exit_code").as_u64(),
        u64::from(EXIT_REPLAY_DIVERGED)
    );
    assert_eq!(
        map.get("divergence_kind")
            .expect("divergence_kind")
            .as_str(),
        "hash_mismatch"
    );
    assert_eq!(
        map.get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64(),
        60
    );
    assert_eq!(
        map.get("last_matched_tick")
            .expect("last_matched_tick")
            .as_u64(),
        30
    );

    let layered = map.get("layered_diff").expect("layered_diff").as_object();
    assert!(
        layered
            .get("expected_valid")
            .expect("expected_valid")
            .as_bool()
    );
    assert!(layered.get("actual_valid").expect("actual_valid").as_bool());
    assert!(
        !layered
            .get("world_hash_matches")
            .expect("world_hash_matches")
            .as_bool()
    );
    assert_eq!(
        layered
            .get("first_divergent_layer")
            .expect("first_divergent_layer")
            .as_str(),
        "physics"
    );
    assert_eq!(
        layered
            .get("divergent_mask")
            .expect("divergent_mask")
            .as_str(),
        "0x06"
    );

    let divergent_names: Vec<&str> = layered
        .get("divergent_layers")
        .expect("divergent_layers")
        .as_array()
        .iter()
        .map(|entry| entry.as_object().get("layer").expect("layer").as_str())
        .collect();
    assert_eq!(divergent_names, vec!["physics", "nav"]);

    let matching_names: Vec<&str> = layered
        .get("matching_layers")
        .expect("matching_layers")
        .as_array()
        .iter()
        .map(ParsedJson::as_str)
        .collect();
    assert_eq!(
        matching_names,
        vec!["ecs", "input", "rng_clock", "animation"]
    );

    // Missing tick in candidate hash log must be classified as `missing_tick_in_actual`.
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
    let missing_map = missing_json.as_object();
    assert_eq!(
        missing_map
            .get("divergence_kind")
            .expect("divergence_kind")
            .as_str(),
        "missing_tick_in_actual"
    );
    assert_eq!(
        missing_map
            .get("first_divergent_tick")
            .expect("first_divergent_tick")
            .as_u64(),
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

    // 1. Missing file -> EXIT_IO (3).
    let missing_path = dir.path().join("does_not_exist.replay");
    let out_missing = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &missing_path.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with missing file");
    assert_eq!(out_missing.status.code(), Some(i32::from(EXIT_IO)));

    // 2. Corrupt/truncated binary `.replay` -> EXIT_REPLAY_FAILED (7).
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

    // 3. Malformed hash log (non-monotonic ticks) -> EXIT_REPLAY_FAILED (7).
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

    // 4. Empty hash log -> EXIT_REPLAY_FAILED (7).
    let empty_log = dir.path().join("empty.log");
    fs::write(&empty_log, "# only comments\n\n").expect("write empty log");
    let out_empty = Command::new(hub_bin())
        .args(["replay-diff", &valid_str, &empty_log.to_string_lossy()])
        .output()
        .expect("spawn replay-diff with empty hash log");
    assert_eq!(out_empty.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));

    // 5. Missing CLI argument -> EXIT_INVALID_ARGS (2).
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

    // Populate realistic Cargo.toml, member manifests, Cargo.lock, and clean engine src.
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

    // Lockfile with single glam 0.33.12 for engine crates + private transitive glam 0.29.3 for 3p crate.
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

    // Examples are allowed to contain vertical-slice gameplay structs without triggering violations.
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
    let ok_map = ok_json.as_object();
    assert!(ok_map.get("healthy").expect("healthy").as_bool());
    let inv = ok_map.get("invariants").expect("invariants").as_object();
    assert!(
        inv.get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
    );
    assert!(
        inv.get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
    );
    assert_eq!(
        inv.get("workspace_glam_manifest_version")
            .expect("workspace_glam_manifest_version")
            .as_str(),
        "0.33"
    );
    let lock_versions: Vec<&str> = inv
        .get("workspace_glam_lock_versions")
        .expect("workspace_glam_lock_versions")
        .as_array()
        .iter()
        .map(ParsedJson::as_str)
        .collect();
    assert_eq!(lock_versions, vec!["0.33.12"]);

    // Inject three invariant violations simultaneously:
    // 1. Conflicting `glam` versions in Cargo.lock (0.33.12 vs 0.34.0)
    // 2. Direct non-workspace `glam` override in member Cargo.toml
    // 3. Forbidden gameplay symbol leaked into engine crate `src/` + forbidden gameplay crate dep.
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
    let fail_map = fail_json.as_object();
    assert!(!fail_map.get("healthy").expect("healthy").as_bool());
    let fail_inv = fail_map.get("invariants").expect("invariants").as_object();
    assert!(
        !fail_inv
            .get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
    );
    assert!(
        !fail_inv
            .get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
    );

    let diag_codes: Vec<&str> = fail_map
        .get("diagnostics")
        .expect("diagnostics")
        .as_array()
        .iter()
        .map(|entry| entry.as_object().get("code").expect("code").as_str())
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

    // Verify real repository root passes both new invariants cleanly.
    let real_repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let real_out = Command::new(hub_bin())
        .args(["doctor", &real_repo_root.to_string_lossy(), "--json"])
        .output()
        .expect("spawn doctor on real repo root");
    assert_eq!(real_out.status.code(), Some(i32::from(EXIT_OK)));
    let real_json = parse_json(String::from_utf8(real_out.stdout).expect("utf-8").trim());
    let real_inv = real_json
        .as_object()
        .get("invariants")
        .expect("invariants")
        .as_object();
    assert!(
        real_inv
            .get("glam_single_version_ok")
            .expect("glam_single_version_ok")
            .as_bool()
    );
    assert!(
        real_inv
            .get("zero_gameplay_coupling_ok")
            .expect("zero_gameplay_coupling_ok")
            .as_bool()
    );
}

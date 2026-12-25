//! Wave-5 headless integration tests for `unbound-engine-hub` scaffold guardrails,
//! `--dry-run` determinism, project-name sanitization, batch replay directory diagnostics,
//! non-UTF-8 / over-limit argument zero-panic handling, and `--json` byte determinism.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, DeterministicHasher, HashLayer, LayeredWorldHash};
use unbound_engine_hub::{
    EXIT_DOCTOR_FAILED, EXIT_INVALID_ARGS, EXIT_IO, EXIT_OK, EXIT_REPLAY_DIVERGED,
    EXIT_REPLAY_FAILED, EXIT_SCAFFOLD_FAILED, MAX_CLI_ARG_BYTES, MAX_CLI_ARGS,
    PROJECT_MANIFEST_FILE, REPLAY_DIFF_JSON_SCHEMA_VERSION, REPLAY_INSPECT_JSON_SCHEMA_VERSION,
    run_hub_args, sanitize_project_name,
};
use unbound_engine_input::{ReplayFile, ReplayHeader, ReplayRecorder};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("unbound_hub_w5_{prefix}_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn sample_layered_hash(salt: u64) -> LayeredWorldHash {
    let hash_with = |tag: &[u8]| {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(tag);
        hasher.write_u64(salt);
        hasher.finalize()
    };
    LayeredWorldHash::from_layers(
        hash_with(b"ecs"),
        hash_with(b"physics"),
        hash_with(b"nav"),
        hash_with(b"input"),
        hash_with(b"rng_clock"),
        hash_with(b"animation"),
    )
}

fn build_sample_replay(seed: u64, drift_physics: bool) -> ReplayFile {
    let initial = sample_layered_hash(1);
    let cp_30 = sample_layered_hash(30);
    let mut final_60 = sample_layered_hash(60);
    if drift_physics {
        let mut h = Blake3Hasher::new();
        h.write_bytes(b"w5_physics_drift");
        h.write_u64(seed);
        final_60 = final_60.with_layer(HashLayer::Physics, h.finalize());
    }
    let header = ReplayHeader::new_layered(seed, "0.1.0", "diorama_slice", 60, initial, 30);
    let mut recorder = ReplayRecorder::new(header);
    recorder
        .record_layered_checkpoint(30, cp_30)
        .expect("record checkpoint 30");
    recorder
        .finish_layered(60, final_60)
        .expect("finish layered replay")
}

#[test]
fn scaffold_name_sanitization_traversal_non_empty_and_idempotent_generation() {
    // 1. Unit checks for deterministic project name sanitization.
    assert_eq!(
        sanitize_project_name("my game.v1!"),
        Some(String::from("my_game_v1"))
    );
    assert_eq!(
        sanitize_project_name("---alpha   beta---"),
        Some(String::from("alpha_beta"))
    );
    assert_eq!(sanitize_project_name("!!!___---"), None);
    let overlong_name = "a".repeat(80);
    assert_eq!(sanitize_project_name(&overlong_name), Some("a".repeat(64)));

    let dir = TempDir::new("scaffold_guardrails");

    // 2. Implicit directory name with spaces/dots is sanitized deterministically.
    let messy_target = dir.path().join("my demo.v2!");
    let messy_str = messy_target.to_string_lossy().into_owned();
    let dry_1 = Command::new(hub_bin())
        .args(["scaffold", &messy_str, "--dry-run", "--json"])
        .output()
        .expect("spawn scaffold dry-run #1");
    let dry_2 = Command::new(hub_bin())
        .args(["init", &messy_str, "--dry-run", "--json"])
        .output()
        .expect("spawn init dry-run #2");
    assert_eq!(dry_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(dry_2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        dry_1.stdout, dry_2.stdout,
        "scaffold --dry-run --json must be byte-for-byte identical across runs"
    );
    assert!(
        !messy_target.exists(),
        "--dry-run must not create target directory on disk"
    );

    let dry_stdout = String::from_utf8(dry_1.stdout).expect("utf-8 dry-run stdout");
    assert!(dry_stdout.contains("\"dry_run\": true"));
    assert!(dry_stdout.contains("\"project_name\": \"my_demo_v2\""));
    assert!(dry_stdout.contains("\"status\": \"ok\""));

    // 3. Explicit invalid `--name` (including path-escape attempts) is rejected cleanly.
    for bad_name in [
        "-bad_leading",
        "../escape",
        "/etc/passwd",
        "a".repeat(65).as_str(),
    ] {
        let target = dir.path().join("should_not_create");
        let out = Command::new(hub_bin())
            .args([
                "scaffold",
                &target.to_string_lossy(),
                "--name",
                bad_name,
                "--json",
            ])
            .output()
            .expect("spawn scaffold with bad explicit name");
        assert_eq!(out.status.code(), Some(i32::from(EXIT_SCAFFOLD_FAILED)));
        let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
        assert!(
            stdout.contains("\"code\": \"INVALID_PROJECT_NAME\""),
            "expected INVALID_PROJECT_NAME for `{bad_name}`, got:\n{stdout}"
        );
        assert!(
            !target.exists(),
            "failed scaffold must not create directory for bad name `{bad_name}`"
        );
    }

    // 4. Path traversal (`..`, backslash `..`, root `/`, trailing `.`) rejected non-destructively.
    let traversal_posix = format!("{}/../escape_posix", dir.path().to_string_lossy());
    let traversal_backslash = format!("{}\\..\\escape_win", dir.path().to_string_lossy());
    let trailing_dot = format!("{}/.", dir.path().to_string_lossy());
    for bad_target in [
        traversal_posix.as_str(),
        traversal_backslash.as_str(),
        trailing_dot.as_str(),
        "/",
        ".",
    ] {
        let out = Command::new(hub_bin())
            .args(["scaffold", bad_target, "--name", "safe_name", "--json"])
            .output()
            .expect("spawn scaffold with illegal target path");
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_SCAFFOLD_FAILED)),
            "expected EXIT_SCAFFOLD_FAILED for `{bad_target}`"
        );
        let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
        assert!(
            stdout.contains("\"code\": \"INVALID_TARGET_PATH\""),
            "expected INVALID_TARGET_PATH for `{bad_target}`, got:\n{stdout}"
        );
    }

    // 5. Non-empty directory containing only a hidden dotfile is still rejected non-destructively.
    let dotfile_dir = dir.path().join("hidden_occupied");
    fs::create_dir_all(&dotfile_dir).expect("mkdir hidden_occupied");
    fs::write(dotfile_dir.join(".keep"), b"keep").expect("write .keep");
    let out_dot = Command::new(hub_bin())
        .args([
            "scaffold",
            &dotfile_dir.to_string_lossy(),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("spawn scaffold on dotfile-occupied dir");
    assert_eq!(out_dot.status.code(), Some(i32::from(EXIT_SCAFFOLD_FAILED)));
    let dot_stdout = String::from_utf8(out_dot.stdout).expect("utf-8 stdout");
    assert!(dot_stdout.contains("\"code\": \"TARGET_NOT_EMPTY\""));

    // 6. Idempotent generation into two clean directories produces identical sorted files & bytes,
    //    and re-running against an already-scaffolded directory is refused cleanly.
    let gen_a = dir.path().join("idem_a");
    let gen_b = dir.path().join("idem_b");
    for target in [&gen_a, &gen_b] {
        let out = Command::new(hub_bin())
            .args([
                "scaffold",
                &target.to_string_lossy(),
                "--name",
                "idem_game",
                "--template",
                "diorama",
                "--json",
            ])
            .output()
            .expect("spawn scaffold for idempotency check");
        assert_eq!(out.status.code(), Some(i32::from(EXIT_OK)));
        let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
        assert!(stdout.contains("\"dry_run\": false"));
    }

    // Re-scaffolding into `gen_a` must refuse without mutating existing files.
    let manifest_before = fs::read(gen_a.join(PROJECT_MANIFEST_FILE)).expect("read manifest");
    let rerun = Command::new(hub_bin())
        .args([
            "scaffold",
            &gen_a.to_string_lossy(),
            "--name",
            "idem_game",
            "--template",
            "diorama",
            "--json",
        ])
        .output()
        .expect("spawn re-scaffold on existing project");
    assert_eq!(rerun.status.code(), Some(i32::from(EXIT_SCAFFOLD_FAILED)));
    assert_eq!(
        fs::read(gen_a.join(PROJECT_MANIFEST_FILE)).expect("re-read manifest"),
        manifest_before
    );

    // Every generated file in `gen_a` and `gen_b` must match byte-for-byte.
    for rel in [
        "assets/audio/click.wav",
        "assets/audio/click.wav.meta",
        "assets/config/game.ron",
        "assets/config/game.ron.meta",
        "assets/prefabs/player.prefab.ron",
        "assets/prefabs/player.prefab.ron.meta",
        "assets/prefabs/prop.prefab.ron",
        "assets/prefabs/prop.prefab.ron.meta",
        "assets/scenes/main.scene.ron",
        "assets/scenes/main.scene.ron.meta",
        "assets/textures/placeholder.png",
        "assets/textures/placeholder.png.meta",
        PROJECT_MANIFEST_FILE,
    ] {
        assert_eq!(
            fs::read(gen_a.join(rel)).expect("read gen_a file"),
            fs::read(gen_b.join(rel)).expect("read gen_b file"),
            "scaffold output `{rel}` must be byte-identical across runs"
        );
    }
}

#[test]
fn doctor_and_replay_inspect_error_paths_are_byte_deterministic_json() {
    let dir = TempDir::new("diag_determinism");

    // 1. `doctor --json` on an empty directory and a nonexistent path: zero panic, byte-deterministic.
    let empty_dir = dir.path().join("empty_workspace");
    fs::create_dir_all(&empty_dir).expect("mkdir empty_workspace");
    let empty_str = empty_dir.to_string_lossy().into_owned();
    let doc_empty_1 = Command::new(hub_bin())
        .args(["doctor", &empty_str, "--json"])
        .output()
        .expect("spawn doctor on empty dir #1");
    let doc_empty_2 = Command::new(hub_bin())
        .args(["doctor", &empty_str, "--json"])
        .output()
        .expect("spawn doctor on empty dir #2");
    assert_eq!(
        doc_empty_1.status.code(),
        Some(i32::from(EXIT_DOCTOR_FAILED))
    );
    assert_eq!(
        doc_empty_2.status.code(),
        Some(i32::from(EXIT_DOCTOR_FAILED))
    );
    assert_eq!(
        doc_empty_1.stdout, doc_empty_2.stdout,
        "doctor --json on empty dir must be byte-deterministic"
    );

    let missing_dir = dir.path().join("nonexistent_root");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let doc_miss_1 = Command::new(hub_bin())
        .args(["doctor", &missing_str, "--json"])
        .output()
        .expect("spawn doctor on nonexistent dir #1");
    let doc_miss_2 = Command::new(hub_bin())
        .args(["doctor", &missing_str, "--json"])
        .output()
        .expect("spawn doctor on nonexistent dir #2");
    assert_eq!(
        doc_miss_1.status.code(),
        Some(i32::from(EXIT_DOCTOR_FAILED))
    );
    assert_eq!(doc_miss_1.stdout, doc_miss_2.stdout);
    let doc_miss_stdout = String::from_utf8(doc_miss_1.stdout).expect("utf-8 stdout");
    assert!(doc_miss_stdout.contains("\"code\": \"ROOT_NOT_FOUND\""));

    // 2. `replay-inspect --json` error paths: missing, directory, empty, bad checksum, bad header, truncated.
    let missing_replay = dir.path().join("missing.replay");
    let empty_replay = dir.path().join("empty.replay");
    let bad_checksum_replay = dir.path().join("bad_checksum.replay");
    let bad_header_replay = dir.path().join("bad_header.replay");
    let truncated_replay = dir.path().join("truncated.replay");

    fs::write(&empty_replay, b"").expect("write empty replay");
    fs::write(&bad_checksum_replay, b"NOTMAGIC_corrupt_checksum_bytes")
        .expect("write bad checksum");
    let mut bad_header_bytes = b"BADMAGIC_PAYLOAD".to_vec();
    let mut hasher = DeterministicHasher::new();
    hasher.write_bytes(&bad_header_bytes);
    bad_header_bytes.extend_from_slice(&hasher.finish().to_le_bytes());
    fs::write(&bad_header_replay, &bad_header_bytes).expect("write bad header");
    let valid_bytes = build_sample_replay(0x55aa, false).to_bytes();
    fs::write(&truncated_replay, &valid_bytes[..12]).expect("write truncated replay");

    let cases: [(&Path, u8, &str); 6] = [
        (&missing_replay, EXIT_IO, "IO_ERROR"),
        (&empty_dir, EXIT_IO, "TARGET_IS_DIRECTORY"),
        (&empty_replay, EXIT_REPLAY_FAILED, "EMPTY_REPLAY"),
        (
            &bad_checksum_replay,
            EXIT_REPLAY_FAILED,
            "CHECKSUM_MISMATCH",
        ),
        (
            &bad_header_replay,
            EXIT_REPLAY_FAILED,
            "INVALID_REPLAY_HEADER",
        ),
        (&truncated_replay, EXIT_REPLAY_FAILED, "TRUNCATED_REPLAY"),
    ];

    for (path, expected_exit, expected_code) in cases {
        let path_str = path.to_string_lossy().into_owned();
        let run_a = Command::new(hub_bin())
            .args(["replay-inspect", &path_str, "--json"])
            .output()
            .expect("spawn replay-inspect error #1");
        let run_b = Command::new(hub_bin())
            .args(["replay-inspect", &path_str, "--json"])
            .output()
            .expect("spawn replay-inspect error #2");
        assert_eq!(
            run_a.status.code(),
            Some(i32::from(expected_exit)),
            "unexpected exit code for {}",
            path.display()
        );
        assert_eq!(run_b.status.code(), Some(i32::from(expected_exit)));
        assert_eq!(
            run_a.stdout,
            run_b.stdout,
            "replay-inspect --json error output must be byte-deterministic for {}",
            path.display()
        );
        let stdout = String::from_utf8(run_a.stdout).expect("utf-8 stdout");
        assert!(
            stdout.contains(&format!("\"error_code\": \"{expected_code}\"")),
            "expected error_code `{expected_code}` for {}, got:\n{stdout}",
            path.display()
        );
        assert!(stdout.contains(&format!(
            "\"schema_version\": {REPLAY_INSPECT_JSON_SCHEMA_VERSION}"
        )));
    }
}

#[test]
fn replay_diff_batch_directories_empty_dir_and_corrupt_entries_are_deterministic() {
    let dir = TempDir::new("replay_batch");

    // 1. Two empty directories -> EXIT_REPLAY_FAILED with EMPTY_REPLAY_DIR.
    let empty_a = dir.path().join("empty_a");
    let empty_b = dir.path().join("empty_b");
    fs::create_dir_all(&empty_a).expect("mkdir empty_a");
    fs::create_dir_all(&empty_b).expect("mkdir empty_b");

    let empty_run_1 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &empty_a.to_string_lossy(),
            &empty_b.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn empty batch replay-diff #1");
    let empty_run_2 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &empty_a.to_string_lossy(),
            &empty_b.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn empty batch replay-diff #2");
    assert_eq!(
        empty_run_1.status.code(),
        Some(i32::from(EXIT_REPLAY_FAILED))
    );
    assert_eq!(empty_run_1.stdout, empty_run_2.stdout);
    let empty_stdout = String::from_utf8(empty_run_1.stdout).expect("utf-8 stdout");
    assert!(empty_stdout.contains("\"error_code\": \"EMPTY_REPLAY_DIR\""));
    assert!(empty_stdout.contains(&format!(
        "\"schema_version\": {REPLAY_DIFF_JSON_SCHEMA_VERSION}"
    )));

    // 2. Directory vs file mismatch -> EXIT_REPLAY_FAILED with OPERAND_KIND_MISMATCH.
    let single_file = dir.path().join("single.replay");
    fs::write(&single_file, build_sample_replay(1, false).to_bytes()).expect("write single.replay");
    let mixed = Command::new(hub_bin())
        .args([
            "replay-diff",
            &empty_a.to_string_lossy(),
            &single_file.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn mixed operand replay-diff");
    assert_eq!(mixed.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));
    let mixed_stdout = String::from_utf8(mixed.stdout).expect("utf-8 stdout");
    assert!(mixed_stdout.contains("\"error_code\": \"OPERAND_KIND_MISMATCH\""));

    // 3. Matching batch directories -> EXIT_OK, byte-deterministic JSON.
    let batch_exp = dir.path().join("batch_exp");
    let batch_act = dir.path().join("batch_act");
    fs::create_dir_all(&batch_exp).expect("mkdir batch_exp");
    fs::create_dir_all(&batch_act).expect("mkdir batch_act");

    let r1 = build_sample_replay(0x1001, false).to_bytes();
    let r2 = build_sample_replay(0x2002, false).to_bytes();
    fs::write(batch_exp.join("a_slice.replay"), &r1).expect("write exp a");
    fs::write(batch_exp.join("b_slice.replay"), &r2).expect("write exp b");
    fs::write(batch_act.join("a_slice.replay"), &r1).expect("write act a");
    fs::write(batch_act.join("b_slice.replay"), &r2).expect("write act b");

    let ok_1 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &batch_exp.to_string_lossy(),
            &batch_act.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn matching batch replay-diff #1");
    let ok_2 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &batch_exp.to_string_lossy(),
            &batch_act.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn matching batch replay-diff #2");
    assert_eq!(ok_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(ok_1.stdout, ok_2.stdout);
    let ok_stdout = String::from_utf8(ok_1.stdout).expect("utf-8 stdout");
    assert!(ok_stdout.contains("\"mode\": \"batch\""));
    assert!(ok_stdout.contains("\"matched_count\": 2"));

    // 4. Divergent file inside batch directory -> EXIT_REPLAY_DIVERGED.
    fs::write(
        batch_act.join("b_slice.replay"),
        build_sample_replay(0x2002, true).to_bytes(),
    )
    .expect("write divergent b");
    let div_out = Command::new(hub_bin())
        .args([
            "replay-diff",
            &batch_exp.to_string_lossy(),
            &batch_act.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn divergent batch replay-diff");
    assert_eq!(div_out.status.code(), Some(i32::from(EXIT_REPLAY_DIVERGED)));
    let div_stdout = String::from_utf8(div_out.stdout).expect("utf-8 stdout");
    assert!(div_stdout.contains("\"diverged_count\": 1"));

    // 5. Corrupt/truncated file inside batch directory -> EXIT_REPLAY_FAILED (zero panic).
    fs::write(batch_act.join("a_slice.replay"), b"UBRPLY01_cut").expect("write corrupt a");
    let fail_1 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &batch_exp.to_string_lossy(),
            &batch_act.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn corrupt batch replay-diff #1");
    let fail_2 = Command::new(hub_bin())
        .args([
            "replay-diff",
            &batch_exp.to_string_lossy(),
            &batch_act.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn corrupt batch replay-diff #2");
    assert_eq!(fail_1.status.code(), Some(i32::from(EXIT_REPLAY_FAILED)));
    assert_eq!(fail_1.stdout, fail_2.stdout);
    let fail_stdout = String::from_utf8(fail_1.stdout).expect("utf-8 stdout");
    assert!(fail_stdout.contains("\"failed_count\": 1"));
}

#[test]
fn invalid_argument_combinations_over_limit_and_non_utf8_enforce_exit_code_contract() {
    // 1. Over-limit argument length -> EXIT_INVALID_ARGS (2).
    let huge_arg = "x".repeat(MAX_CLI_ARG_BYTES + 1);
    let err_len = run_hub_args(["replay-inspect", huge_arg.as_str()])
        .expect_err("over-limit argument must fail");
    assert_eq!(err_len.exit_code(), EXIT_INVALID_ARGS);

    // 2. Over-limit argument count -> EXIT_INVALID_ARGS (2).
    let mut too_many: Vec<String> = vec![String::from("doctor")];
    for i in 0..=MAX_CLI_ARGS {
        too_many.push(format!("arg_{i}"));
    }
    let err_count = run_hub_args(too_many).expect_err("too many arguments must fail");
    assert_eq!(err_count.exit_code(), EXIT_INVALID_ARGS);

    // 3. Invalid flag / empty path combinations across subcommands -> EXIT_INVALID_ARGS (2).
    let invalid_invocations: [&[&str]; 7] = [
        &["doctor", "--project", "--workspace"],
        &["preflight", "--workspace"],
        &["scaffold", "--dry-run"],
        &["replay-inspect", ""],
        &["replay-diff", "", "other.replay"],
        &["replay-inspect", "a.replay", "extra.replay"],
        &["unknown-subcmd", "--json"],
    ];
    for argv in invalid_invocations {
        let out = Command::new(hub_bin())
            .args(argv)
            .output()
            .expect("spawn invalid cli args");
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_INVALID_ARGS)),
            "expected EXIT_INVALID_ARGS for {argv:?}"
        );
    }

    // 4. Non-UTF-8 CLI path argument on Unix -> zero panic, EXIT_INVALID_ARGS (2), deterministic JSON.
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_os = OsString::from_vec(vec![b'b', b'a', b'd', 0xff, b'.', b'r', b'e', b'p']);
        let run_a = Command::new(hub_bin())
            .arg("replay-inspect")
            .arg(&bad_os)
            .arg("--json")
            .output()
            .expect("spawn binary with non-utf8 arg #1");
        let run_b = Command::new(hub_bin())
            .arg("replay-inspect")
            .arg(&bad_os)
            .arg("--json")
            .output()
            .expect("spawn binary with non-utf8 arg #2");
        assert_eq!(run_a.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));
        assert_eq!(run_b.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));
        assert_eq!(
            run_a.stdout, run_b.stdout,
            "non-UTF-8 argument JSON error must be byte-deterministic"
        );
        let stdout = String::from_utf8(run_a.stdout).expect("utf-8 json stdout");
        assert!(stdout.contains("\"error_code\": \"NON_UTF8_ARGUMENT\""));
    }
}

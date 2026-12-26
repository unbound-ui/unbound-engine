use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::SceneAsset;
use unbound_engine_core::{blake3_hash, hash_to_hex};
use unbound_engine_hub::{
    CRASH_DIAGNOSTIC_FILE_NAME, DivergenceKind, EXIT_CRASH_INSPECT_MISMATCH, EXIT_PACKAGE_FAILED,
    EXIT_PACKAGE_TAMPERED, EXIT_REPLAY_DIVERGED, EXIT_REPLAY_FAILED, HubError, ReplayDiffOptions,
    SYMBOL_BUNDLE_MANIFEST_FILE, diff_replay_files_with_options, run_hub_args,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayHeader,
    ReplayRecorder, ReplayTailWindow,
};

use super::{
    TempDir, minimal_png_bytes, minimal_wav_bytes, parse_json, sample_layered_hash, write_meta_for,
};

fn build_sample_assets(root: &Path) -> PathBuf {
    let assets_dir = root.join("src_assets");
    fs::create_dir_all(assets_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(assets_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(assets_dir.join("scenes")).expect("mkdir scenes");

    fs::write(
        assets_dir.join("textures/albedo.png"),
        minimal_png_bytes(16, 16),
    )
    .expect("write albedo.png");
    fs::write(assets_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write hit.wav");
    let scene_ron = SceneAsset::new("e5_scene")
        .to_ron_pretty()
        .expect("serialize scene");
    fs::write(assets_dir.join("scenes/main.scene.ron"), scene_ron).expect("write scene");

    for rel in [
        "textures/albedo.png",
        "audio/hit.wav",
        "scenes/main.scene.ron",
    ] {
        write_meta_for(&assets_dir, rel);
    }
    assets_dir
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn build_full_and_evicted_replays(
    diverge_tick_180: bool,
) -> (
    unbound_engine_input::ReplayFile,
    unbound_engine_input::ReplayFile,
    u64,
) {
    let seed = 0x55aa_1234_5678_9abc;
    let init = sample_layered_hash(0);
    let header = ReplayHeader::new_layered(seed, "0.2.0", "survivor_arena", 60, init, 60);

    let mut full_rec = ReplayRecorder::new(header.clone());
    let mut tail_win = ReplayTailWindow::new(header, 120, 1024 * 1024).expect("create tail window");
    let move_action = ActionId::from_name("move_right");

    for tick in 1_u64..=240 {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        snap.actions.insert(
            move_action,
            ActionValue::Digital(DigitalState {
                pressed: tick % 2 == 0,
                just_pressed: tick % 2 == 0,
                just_released: tick % 2 == 1,
            }),
        );
        full_rec.record_tick(&snap).expect("record full tick");
        tail_win.record_tick(&snap).expect("record tail tick");

        if tick % 60 == 0 {
            let full_hash = sample_layered_hash(tick);
            let tail_hash = if diverge_tick_180 && tick == 180 {
                sample_layered_hash(999_180)
            } else {
                full_hash
            };
            full_rec
                .record_layered_checkpoint(tick, full_hash)
                .expect("record full checkpoint");
            tail_win
                .record_layered_checkpoint(tick, tail_hash)
                .expect("record tail checkpoint");
        }
    }

    let final_hash = sample_layered_hash(240);
    let full_replay = full_rec
        .finish_layered(240, final_hash)
        .expect("finish full replay");
    let tail_export = tail_win
        .export_tail_replay(240, 0, Some(final_hash))
        .expect("export tail replay");
    assert!(
        tail_export.anchor_tick > 0,
        "tail replay must have evicted older ticks (anchor_tick > 0)"
    );
    (full_replay, tail_export.replay, tail_export.anchor_tick)
}

fn write_crash_diagnostic_json(
    bundle_dir: &Path,
    build_id: &str,
    target_triple: &str,
    binary_blake3: &str,
    tail_bytes: &[u8],
    anchor_tick: u64,
    last_tick: u64,
) {
    let tail_blake3 = encode_hex(&blake3_hash(tail_bytes));
    let layered = sample_layered_hash(last_tick);
    let doc = format!(
        r#"{{
  "active_scene": "survivor_arena",
  "build_id": "{build_id}",
  "engine_version": "0.2.0",
  "input_devices": [
    {{
      "active": true,
      "connected": true,
      "device_id": "keyboard_mouse",
      "family": "generic",
      "kind": "keyboard_mouse",
      "name": "Keyboard & Mouse"
    }}
  ],
  "last_tick": {last_tick},
  "layered_world_hash": {{
    "animation_hash": "{}",
    "ecs_hash": "{}",
    "input_hash": "{}",
    "nav_hash": "{}",
    "physics_hash": "{}",
    "rng_clock_hash": "{}",
    "world_hash": "{}"
  }},
  "panic_summary": "index out of bounds in enemy wave spawner",
  "schema_version": 1,
  "symbolization_input": {{
    "binary_blake3": "{binary_blake3}",
    "build_id": "{build_id}",
    "frames": [
      {{
        "index": 0,
        "instruction_addr": "0x0000555555601234",
        "module_base_addr": "0x0000555555554000",
        "module_name": "survivor_demo",
        "relative_offset": "0xad234"
      }},
      {{
        "index": 1,
        "instruction_addr": "0x0000555555602800",
        "module_base_addr": "0x0000555555554000",
        "module_name": "survivor_demo",
        "relative_offset": "0xae800"
      }}
    ],
    "target_triple": "{target_triple}"
  }},
  "tail_replay": {{
    "anchor_tick": {anchor_tick},
    "blake3": "{tail_blake3}",
    "bytes": {},
    "dropped_frames": 60,
    "first_tick": {anchor_tick},
    "frame_count": 120,
    "last_tick": {last_tick},
    "path": "tail.replay"
  }},
  "target_triple": "{target_triple}"
}}
"#,
        hash_to_hex(&layered.animation_hash),
        hash_to_hex(&layered.ecs_hash),
        hash_to_hex(&layered.input_hash),
        hash_to_hex(&layered.nav_hash),
        hash_to_hex(&layered.physics_hash),
        hash_to_hex(&layered.rng_clock_hash),
        hash_to_hex(&layered.world_hash),
        tail_bytes.len()
    );
    fs::write(bundle_dir.join(CRASH_DIAGNOSTIC_FILE_NAME), doc)
        .expect("write crash-diagnostic.json");
}

#[test]
fn crash_inspect_end_to_end_verifies_bundle_tail_replay_and_symbol_triple() {
    let dir = TempDir::new("e5_crash_inspect_e2e");
    let root = dir.path();
    let assets_dir = build_sample_assets(root);

    let inputs_dir = root.join("inputs");
    fs::create_dir_all(&inputs_dir).expect("mkdir inputs");
    let bin_path = inputs_dir.join("survivor_demo");
    let bin_payload = b"\x7fELF-survivor-demo-e5-release-binary";
    fs::write(&bin_path, bin_payload).expect("write bin");
    let debug_sym = inputs_dir.join("survivor_demo.debug");
    fs::write(&debug_sym, b"ELF-DWARF-SYMBOLS-V1").expect("write debug symbol");

    let release_out = root.join("release");
    let symbols_out = root.join("release-symbols");
    let build_id = "build-e5-20261226-001";
    let target_triple = "x86_64-unknown-linux-gnu";

    run_hub_args([
        "package",
        "--out",
        &release_out.to_string_lossy(),
        "--symbols-out",
        &symbols_out.to_string_lossy(),
        "--bin",
        &bin_path.to_string_lossy(),
        "--assets-dir",
        &assets_dir.to_string_lossy(),
        "--app-name",
        "survivor-demo",
        "--app-version",
        "0.2.0",
        "--build-id",
        build_id,
        "--target-triple",
        target_triple,
        "--symbol",
        &debug_sym.to_string_lossy(),
    ])
    .expect("hub package should succeed");

    let (_, tail_replay, anchor_tick) = build_full_and_evicted_replays(false);
    let tail_bytes = tail_replay.to_bytes();

    let crash_bundle_dir = root.join("crash-bundle");
    fs::create_dir_all(&crash_bundle_dir).expect("mkdir crash-bundle");
    fs::write(crash_bundle_dir.join("tail.replay"), &tail_bytes).expect("write tail.replay");
    let binary_blake3 = encode_hex(&blake3_hash(bin_payload));
    write_crash_diagnostic_json(
        &crash_bundle_dir,
        build_id,
        target_triple,
        &binary_blake3,
        &tail_bytes,
        anchor_tick,
        240,
    );

    let bundle_str = crash_bundle_dir.to_string_lossy().into_owned();
    let sym_str = symbols_out.to_string_lossy().into_owned();

    let json_out = run_hub_args([
        "crash-inspect",
        &bundle_str,
        "--symbols-dir",
        &sym_str,
        "--json",
    ])
    .expect("crash-inspect --json should succeed");
    let parsed = parse_json(&json_out);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("status").expect("status").as_str().expect("str"),
        "ok"
    );
    assert!(
        obj.get("tail_replay_verified")
            .expect("tail_replay_verified")
            .as_bool()
            .expect("bool")
    );
    assert!(
        obj.get("symbol_bundle_verified")
            .expect("symbol_bundle_verified")
            .as_bool()
            .expect("bool")
    );
    let sym_cmds = obj
        .get("symbolization_commands")
        .expect("symbolization_commands")
        .as_array()
        .expect("array");
    assert!(
        sym_cmds.iter().any(|item| {
            let cmd = item
                .as_object()
                .expect("obj")
                .get("command")
                .expect("command")
                .as_str()
                .expect("str");
            cmd.contains("llvm-symbolizer")
                && cmd.contains("survivor_demo.debug")
                && cmd.contains("0xad234")
        }),
        "expected llvm-symbolizer command with relative offset, got: {json_out}"
    );
    let repro_cmds = obj
        .get("repro_commands")
        .expect("repro_commands")
        .as_array()
        .expect("array");
    assert!(
        repro_cmds.iter().any(|item| {
            let cmd = item.as_str().expect("str");
            cmd.contains("replay-diff") && cmd.contains("--window-overlap")
        }),
        "expected replay-diff --window-overlap repro command, got: {json_out}"
    );

    let plain_out = run_hub_args(["crash-inspect", &bundle_str, "--symbols-dir", &sym_str])
        .expect("crash-inspect plain text should succeed");
    assert!(plain_out.contains("crash-inspect: status=ok"));
    assert!(plain_out.contains("offset=0xad234"));
    assert!(plain_out.contains("addr2line"));

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let cli_ok = Command::new(bin)
        .args(["crash-inspect", &bundle_str, "--symbols-dir", &sym_str])
        .output()
        .expect("spawn hub binary");
    assert_eq!(cli_ok.status.code(), Some(0));

    let mut tampered_tail = tail_bytes.clone();
    tampered_tail[12] ^= 0x55;
    fs::write(crash_bundle_dir.join("tail.replay"), &tampered_tail).expect("tamper tail.replay");
    let err_tampered = run_hub_args([
        "crash-inspect",
        &bundle_str,
        "--symbols-dir",
        &sym_str,
        "--json",
    ])
    .expect_err("tampered tail.replay must fail crash-inspect");
    assert_eq!(err_tampered.exit_code(), EXIT_CRASH_INSPECT_MISMATCH);
    assert!(matches!(
        err_tampered,
        HubError::CrashInspectMismatch {
            code: "TAIL_REPLAY_HASH_MISMATCH",
            ..
        }
    ));
    fs::write(crash_bundle_dir.join("tail.replay"), &tail_bytes).expect("restore tail.replay");

    let sym_manifest_path = symbols_out.join(SYMBOL_BUNDLE_MANIFEST_FILE);
    let orig_sym_manifest = fs::read_to_string(&sym_manifest_path).expect("read symbol manifest");
    let wrong_sym_manifest = orig_sym_manifest.replace(build_id, "build-e5-mismatched");
    fs::write(&sym_manifest_path, wrong_sym_manifest).expect("write mismatched symbol manifest");
    let err_triple = run_hub_args(["crash-inspect", &bundle_str, "--symbols-dir", &sym_str])
        .expect_err("mismatched symbol bundle triple must fail crash-inspect");
    assert_eq!(err_triple.exit_code(), EXIT_CRASH_INSPECT_MISMATCH);
    assert!(matches!(
        err_triple,
        HubError::CrashInspectMismatch {
            code: "SYMBOL_TRIPLE_MISMATCH",
            ..
        }
    ));
}

#[test]
fn replay_diff_supports_sliding_window_overlap_for_evicted_tail_replay() {
    let dir = TempDir::new("e5_replay_diff_window");
    let root = dir.path();

    let (full_replay, tail_replay, anchor_tick) = build_full_and_evicted_replays(false);
    let full_path = root.join("full.replay");
    let tail_path = root.join("tail.replay");
    fs::write(&full_path, full_replay.to_bytes()).expect("write full.replay");
    fs::write(&tail_path, tail_replay.to_bytes()).expect("write tail.replay");

    let full_str = full_path.to_string_lossy().into_owned();
    let tail_str = tail_path.to_string_lossy().into_owned();

    let auto_out = run_hub_args(["replay-diff", &full_str, &tail_str, "--json"])
        .expect("evicted tail.replay should auto-align against full.replay");
    let auto_parsed = parse_json(&auto_out);
    let auto_obj = auto_parsed.as_object().expect("json object");
    assert_eq!(
        auto_obj
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
    assert!(
        auto_obj
            .get("window_aligned")
            .expect("window_aligned")
            .as_bool()
            .expect("bool")
    );
    let win_obj = auto_obj
        .get("overlap_window")
        .expect("overlap_window")
        .as_object()
        .expect("window obj");
    assert_eq!(
        win_obj
            .get("start_tick")
            .expect("start_tick")
            .as_u64()
            .expect("u64"),
        anchor_tick
    );
    assert_eq!(
        win_obj
            .get("end_tick")
            .expect("end_tick")
            .as_u64()
            .expect("u64"),
        240
    );

    let explicit_out = run_hub_args([
        "replay-diff",
        &full_str,
        &tail_str,
        "--window-overlap",
        "--json",
    ])
    .expect("explicit --window-overlap should succeed");
    assert_eq!(auto_out, explicit_out);

    let (full_div, tail_div, _) = build_full_and_evicted_replays(true);
    let tail_div_path = root.join("tail_diverged.replay");
    fs::write(&tail_div_path, tail_div.to_bytes()).expect("write diverged tail");
    let err_div = run_hub_args([
        "replay-diff",
        &full_str,
        &tail_div_path.to_string_lossy(),
        "--window-overlap",
    ])
    .expect_err("diverged overlap window must fail with ReplayDiverged");
    assert_eq!(err_div.exit_code(), EXIT_REPLAY_DIVERGED);
    assert!(matches!(
        err_div,
        HubError::ReplayDiverged {
            first_divergent_tick: Some(180),
            ..
        }
    ));

    let early_header = ReplayHeader::new_layered(
        0x55aa_1234_5678_9abc,
        "0.2.0",
        "survivor_arena",
        60,
        sample_layered_hash(0),
        30,
    );
    let mut early_rec = ReplayRecorder::new(early_header);
    early_rec
        .record_layered_checkpoint(30, sample_layered_hash(30))
        .expect("record cp 30");
    let early_replay = early_rec
        .finish_layered(60, sample_layered_hash(60))
        .expect("finish early replay");

    let no_overlap_report = diff_replay_files_with_options(
        &early_replay,
        &tail_div,
        ReplayDiffOptions {
            window_overlap: true,
            ..ReplayDiffOptions::default()
        },
    );
    assert!(!no_overlap_report.is_match());
    assert_eq!(
        no_overlap_report.divergence_kind,
        DivergenceKind::NoOverlappingWindow
    );
    assert_eq!(no_overlap_report.exit_code, EXIT_REPLAY_FAILED);

    let early_path = root.join("early.replay");
    fs::write(&early_path, early_replay.to_bytes()).expect("write early.replay");
    let err_no_overlap = run_hub_args([
        "replay-diff",
        &early_path.to_string_lossy(),
        &tail_str,
        "--window-overlap",
        "--json",
    ])
    .expect_err("disjoint windows must fail with EXIT_REPLAY_FAILED");
    assert_eq!(err_no_overlap.exit_code(), EXIT_REPLAY_FAILED);
    assert!(matches!(
        err_no_overlap,
        HubError::ReplayFailed {
            code: "NO_OVERLAPPING_WINDOW",
            ..
        }
    ));
    let _ = full_div;
}

#[test]
fn package_supports_unix_exec_bit_recursive_dsym_bundles_and_idempotent_out_cleanup() {
    let dir = TempDir::new("e5_package_hardening");
    let root = dir.path();
    let assets_dir = build_sample_assets(root);

    let inputs_dir = root.join("inputs");
    fs::create_dir_all(&inputs_dir).expect("mkdir inputs");
    let bin_path = inputs_dir.join("survivor_demo");
    fs::write(&bin_path, b"\x7fELF-survivor-demo-exec-test").expect("write bin");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644))
            .expect("strip exec bit from input binary");
    }

    let dsym_dir = inputs_dir.join("survivor_demo.dSYM");
    fs::create_dir_all(dsym_dir.join("Contents/Resources/DWARF")).expect("mkdir dsym tree");
    fs::write(
        dsym_dir.join("Contents/Info.plist"),
        b"<?xml version=\"1.0\"?><plist/>",
    )
    .expect("write Info.plist");
    fs::write(
        dsym_dir.join("Contents/Resources/DWARF/survivor_demo"),
        b"MACH-O-DWARF-INNER-BINARY",
    )
    .expect("write DWARF inner file");

    let out_dir = root.join("release");
    let sym_dir = root.join("release-symbols");
    fs::create_dir_all(out_dir.join("stale_dir")).expect("mkdir stale_dir");
    fs::write(out_dir.join("stale_dir/old.txt"), b"stale").expect("write stale file");
    fs::write(out_dir.join("leaked_old.tmp"), b"stale").expect("write stale root file");
    fs::create_dir_all(&sym_dir).expect("mkdir stale sym dir");
    fs::write(sym_dir.join("old_stale.pdb"), b"stale-sym").expect("write stale sym");

    let run_pkg = || {
        run_hub_args([
            "package",
            "--out",
            &out_dir.to_string_lossy(),
            "--symbols-out",
            &sym_dir.to_string_lossy(),
            "--bin",
            &bin_path.to_string_lossy(),
            "--assets-dir",
            &assets_dir.to_string_lossy(),
            "--app-name",
            "survivor-demo",
            "--app-version",
            "0.2.0",
            "--build-id",
            "build-e5-macos-001",
            "--target-triple",
            "aarch64-apple-darwin",
            "--symbol",
            &dsym_dir.to_string_lossy(),
            "--json",
        ])
    };

    let first_json = run_pkg().expect("first package over dirty out_dir must succeed");
    let second_json = run_pkg().expect("repeated package over existing out_dir must be idempotent");
    assert_eq!(first_json, second_json);

    assert!(!out_dir.join("stale_dir").exists());
    assert!(!out_dir.join("leaked_old.tmp").exists());
    assert!(!sym_dir.join("old_stale.pdb").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(out_dir.join("bin/survivor_demo"))
            .expect("stat packaged binary")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o755,
            "packaged binary must have 0o755 executable permissions on Unix"
        );
    }

    let sym_manifest_raw =
        fs::read_to_string(sym_dir.join(SYMBOL_BUNDLE_MANIFEST_FILE)).expect("read sym manifest");
    let sym_parsed = parse_json(&sym_manifest_raw);
    let sym_entries = sym_parsed
        .as_object()
        .expect("json obj")
        .get("symbols")
        .expect("symbols")
        .as_array()
        .expect("array");
    let sym_paths: Vec<&str> = sym_entries
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("entry obj")
                .get("path")
                .expect("path")
                .as_str()
                .expect("str")
        })
        .collect();
    assert_eq!(
        sym_paths,
        vec![
            "symbols/survivor_demo.dSYM/Contents/Info.plist",
            "symbols/survivor_demo.dSYM/Contents/Resources/DWARF/survivor_demo",
        ]
    );

    run_hub_args([
        "package-verify",
        &out_dir.to_string_lossy(),
        "--symbols-dir",
        &sym_dir.to_string_lossy(),
    ])
    .expect("package-verify must pass on recursively packaged .dSYM and cleaned out_dir");

    let inner_dwarf =
        sym_dir.join("symbols/survivor_demo.dSYM/Contents/Resources/DWARF/survivor_demo");
    fs::write(&inner_dwarf, b"TAMPERED-DWARF").expect("tamper inner dsym file");
    let err_tampered = run_hub_args([
        "package-verify",
        &out_dir.to_string_lossy(),
        "--symbols-dir",
        &sym_dir.to_string_lossy(),
    ])
    .expect_err("tampering nested .dSYM file must fail package-verify");
    assert_eq!(err_tampered.exit_code(), EXIT_PACKAGE_TAMPERED);

    let non_dsym_dir = inputs_dir.join("bad_dir.pdb");
    fs::create_dir_all(&non_dsym_dir).expect("mkdir bad_dir.pdb");
    let err_pdb_dir = run_hub_args([
        "package",
        "--out",
        &root.join("release_bad").to_string_lossy(),
        "--bin",
        &bin_path.to_string_lossy(),
        "--assets-dir",
        &assets_dir.to_string_lossy(),
        "--app-name",
        "survivor-demo",
        "--app-version",
        "0.2.0",
        "--build-id",
        "build-e5-bad",
        "--target-triple",
        "x86_64-pc-windows-msvc",
        "--symbol",
        &non_dsym_dir.to_string_lossy(),
    ])
    .expect_err("directory with .pdb extension must be rejected");
    assert_eq!(err_pdb_dir.exit_code(), EXIT_PACKAGE_FAILED);
}

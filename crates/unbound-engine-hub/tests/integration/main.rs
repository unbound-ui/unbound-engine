//! Consolidated headless integration tests for `unbound-engine-hub`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    AssetMeta, AssetRef, AssetSource, LocalId, PrefabAsset, PrefabInstance, SceneAsset,
    ShipVfsSource, meta_path_for,
};
use unbound_engine_core::{Blake3Hasher, LayeredWorldHash};
use unbound_engine_hub::{HubError, run_hub_args};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayHeader,
    ReplayRecorder,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("unbound_hub_it_{prefix}_{pid}_{seq}"));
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

fn minimal_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    bytes.extend_from_slice(&13_u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes
}

fn minimal_wav_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&4_u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVE");
    bytes
}

fn write_meta_for(root: &Path, rel_path: &str) {
    let meta = AssetMeta::deterministic_for_path(rel_path);
    let text = meta.to_ron_pretty().expect("serialize meta");
    fs::write(meta_path_for(&root.join(rel_path)), text).expect("write meta");
}

fn sample_layered_hash(salt: u64) -> LayeredWorldHash {
    let hash_with = |tag: &[u8]| {
        let mut h = Blake3Hasher::new();
        h.write_bytes(tag);
        h.write_u64(salt);
        h.finalize()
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

#[test]
fn cook_command_is_byte_deterministic_and_loads_in_ship_vfs() {
    let dir = TempDir::new("cook_det");
    let src_dir = dir.path().join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");

    let png_bytes = minimal_png_bytes(32, 32);
    fs::write(src_dir.join("textures/albedo.png"), &png_bytes).expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write wav");
    fs::write(src_dir.join("config/game.ron"), "(title: \"hub_test\")").expect("write ron");
    let scene_ron = SceneAsset::new("hub_scene")
        .to_ron_pretty()
        .expect("serialize scene");
    fs::write(src_dir.join("scenes/main.scene.ron"), scene_ron).expect("write scene");

    for rel in [
        "textures/albedo.png",
        "audio/hit.wav",
        "config/game.ron",
        "scenes/main.scene.ron",
    ] {
        write_meta_for(&src_dir, rel);
    }

    let out_a = dir.path().join("dist/a.ubpk");
    let out_b = dir.path().join("dist/b.ubpk");
    let src_str = src_dir.to_string_lossy().into_owned();
    let out_a_str = out_a.to_string_lossy().into_owned();
    let out_b_str = out_b.to_string_lossy().into_owned();

    let report_a = run_hub_args(["cook", &src_str, &out_a_str]).expect("first cook should pass");
    let report_b = run_hub_args(["cook", &src_str, &out_b_str]).expect("second cook should pass");

    assert!(report_a.contains("assets: 4"), "report_a: {report_a}");
    assert!(report_a.contains("blake3: "), "report_a: {report_a}");
    assert!(report_b.contains("assets: 4"), "report_b: {report_b}");

    let bytes_a = fs::read(&out_a).expect("read out_a");
    let bytes_b = fs::read(&out_b).expect("read out_b");
    assert_eq!(
        bytes_a, bytes_b,
        "two cooks of the same directory must be byte-for-byte identical"
    );

    let vfs = ShipVfsSource::from_file(&out_a).expect("ShipVfsSource should load cooked ubpk");
    assert_eq!(vfs.index().len(), 4);
    assert_eq!(
        vfs.read_bytes("textures/albedo.png")
            .expect("read texture from ShipVfsSource"),
        png_bytes
    );
}

#[test]
fn validate_command_blocks_ship_cook_on_all_defects_and_degrades_in_dev_mode() {
    let dir = TempDir::new("validate_bad");
    let src_dir = dir.path().join("bad_assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("prefabs")).expect("mkdir prefabs");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");

    // 1. Missing .meta sidecar.
    fs::write(
        src_dir.join("textures/no_meta.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("write no_meta.png");

    // 2. Truncated .scene.ron file with valid .meta.
    fs::write(
        src_dir.join("scenes/truncated.scene.ron"),
        "SceneAsset(version: 1, name: \"cut\"",
    )
    .expect("write truncated.scene.ron");
    write_meta_for(&src_dir, "scenes/truncated.scene.ron");

    // 3. Duplicate AssetUid across two prefabs.
    let dup_meta = AssetMeta::deterministic_for_path("prefabs/dup_a.prefab.ron")
        .to_ron_pretty()
        .expect("serialize dup meta");
    fs::write(
        src_dir.join("prefabs/dup_a.prefab.ron"),
        PrefabAsset::new("dup_a")
            .to_ron_pretty()
            .expect("serialize dup_a"),
    )
    .expect("write dup_a");
    fs::write(
        src_dir.join("prefabs/dup_b.prefab.ron"),
        PrefabAsset::new("dup_b")
            .to_ron_pretty()
            .expect("serialize dup_b"),
    )
    .expect("write dup_b");
    fs::write(src_dir.join("prefabs/dup_a.prefab.ron.meta"), &dup_meta).expect("write dup_a meta");
    fs::write(src_dir.join("prefabs/dup_b.prefab.ron.meta"), &dup_meta).expect("write dup_b meta");

    // 4. Cyclic prefab chain A -> B -> A referenced by a scene.
    let mut cycle_a = PrefabAsset::new("cycle_a");
    cycle_a.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("to_b"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_b.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cycle_b = PrefabAsset::new("cycle_b");
    cycle_b.nested_prefabs.push(PrefabInstance {
        instance_id: LocalId(2),
        name: String::from("to_a"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    let mut cycle_scene = SceneAsset::new("cycle_scene");
    cycle_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(3),
        name: String::from("entry"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/cycle_a.prefab.ron"),
        overrides: Vec::new(),
    });
    fs::write(
        src_dir.join("prefabs/cycle_a.prefab.ron"),
        cycle_a.to_ron_pretty().expect("serialize cycle_a"),
    )
    .expect("write cycle_a");
    fs::write(
        src_dir.join("prefabs/cycle_b.prefab.ron"),
        cycle_b.to_ron_pretty().expect("serialize cycle_b"),
    )
    .expect("write cycle_b");
    fs::write(
        src_dir.join("scenes/cycle.scene.ron"),
        cycle_scene.to_ron_pretty().expect("serialize cycle_scene"),
    )
    .expect("write cycle_scene");
    write_meta_for(&src_dir, "prefabs/cycle_a.prefab.ron");
    write_meta_for(&src_dir, "prefabs/cycle_b.prefab.ron");
    write_meta_for(&src_dir, "scenes/cycle.scene.ron");

    let src_str = src_dir.to_string_lossy().into_owned();

    // ShipCook mode must fail and report every single defect.
    let err = run_hub_args(["validate", &src_str, "--mode", "ship-cook"])
        .expect_err("ship-cook validate must reject bad fixture directory");

    let HubError::ValidationFailed { issues, report } = err else {
        panic!("expected HubError::ValidationFailed, got {err:?}");
    };
    assert!(
        issues.len() >= 4,
        "expected at least 4 defects, got {}: {report}",
        issues.len()
    );
    for expected_path in [
        "textures/no_meta.png",
        "scenes/truncated.scene.ron",
        "prefabs/dup_b.prefab.ron",
        "scenes/cycle.scene.ron",
    ] {
        assert!(
            report.contains(expected_path),
            "ship-cook report missing `{expected_path}`:\n{report}"
        );
    }

    // Dev mode must succeed without panicking and return a degraded diagnostic summary.
    let dev_summary = run_hub_args(["validate", &src_str, "--mode", "dev"])
        .expect("dev validate must degrade cleanly without error");
    assert!(dev_summary.contains("mode=dev"), "summary: {dev_summary}");
    assert!(
        dev_summary.contains("textures/no_meta.png"),
        "dev summary should include missing meta diagnostic: {dev_summary}"
    );
}

#[test]
fn replay_inspect_parses_valid_v2_and_rejects_corrupt_magic_or_truncated() {
    let dir = TempDir::new("replay");
    let seed: u64 = 0x1234_5678_9abc_def0;
    let initial = sample_layered_hash(1);
    let cp_60 = sample_layered_hash(60);
    let final_hash = sample_layered_hash(120);

    let header = ReplayHeader::new_layered(seed, "0.1.0", "diorama_slice", 60, initial, 60);
    let mut recorder = ReplayRecorder::new(header);

    let jump = ActionId::from_name("jump");
    let mut snap = ActionSnapshot::new(10, InputSourceKind::KeyboardMouse);
    snap.actions.insert(
        jump,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    recorder.record_tick(&snap).expect("record tick 10");
    recorder
        .record_layered_checkpoint(60, cp_60)
        .expect("record checkpoint 60");
    let replay = recorder
        .finish_layered(119, final_hash)
        .expect("finish layered replay");

    let valid_bytes = replay.to_bytes();
    let valid_path = dir.path().join("valid.replay");
    fs::write(&valid_path, &valid_bytes).expect("write valid replay");
    let valid_str = valid_path.to_string_lossy().into_owned();

    let summary = run_hub_args(["replay-inspect", &valid_str])
        .expect("valid v2 replay should inspect cleanly");
    assert!(
        summary.contains("seed: 0x123456789abcdef0"),
        "summary: {summary}"
    );
    assert!(summary.contains("tick_hz: 60"), "summary: {summary}");
    assert!(summary.contains("total_ticks: 120"), "summary: {summary}");
    assert!(summary.contains("checkpoints: 1"), "summary: {summary}");
    assert!(
        summary.contains("final_layered_world_hash:"),
        "summary: {summary}"
    );

    // Corrupt magic bytes.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0..8].copy_from_slice(b"BADMAGIC");
    let bad_magic_path = dir.path().join("bad_magic.replay");
    fs::write(&bad_magic_path, &bad_magic).expect("write bad magic replay");
    let bad_magic_str = bad_magic_path.to_string_lossy().into_owned();
    assert!(matches!(
        run_hub_args(["replay-inspect", &bad_magic_str]),
        Err(HubError::Replay(_))
    ));

    // Truncated replay file.
    let truncated_path = dir.path().join("truncated.replay");
    fs::write(&truncated_path, &valid_bytes[..10]).expect("write truncated replay");
    let truncated_str = truncated_path.to_string_lossy().into_owned();
    assert!(matches!(
        run_hub_args(["replay-inspect", &truncated_str]),
        Err(HubError::Replay(_))
    ));
}

#[test]
fn visual_manifest_exists_with_non_empty_scene_declarations() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".github/visual-manifest.toml");
    assert!(
        manifest_path.is_file(),
        "expected visual manifest at {}",
        manifest_path.display()
    );
    let content = fs::read_to_string(&manifest_path).expect("read .github/visual-manifest.toml");
    assert!(content.contains("ui_paths"), "manifest missing ui_paths");
    assert!(
        content.contains("[[scenes]]"),
        "manifest missing [[scenes]] declarations"
    );
    assert!(
        content.contains("id = \"swarm_slice\""),
        "manifest missing swarm_slice scene"
    );
    assert!(
        content.contains("id = \"diorama_slice\""),
        "manifest missing diorama_slice scene"
    );
    assert!(
        content.contains("id = \"editor\""),
        "manifest missing editor scene"
    );
    assert!(
        content.contains("require_glyph_integrity = true"),
        "manifest missing QA gate declarations"
    );
}

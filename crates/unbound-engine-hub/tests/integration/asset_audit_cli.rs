use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    ASSET_AUDIT_JSON_SCHEMA_VERSION, EXIT_ASSET_AUDIT_IO_ERROR, EXIT_ASSET_AUDIT_MALFORMED,
    EXIT_ASSET_AUDIT_VIOLATION, EXIT_OK, MAX_ASSET_AUDIT_PARSE_DEPTH, ParsedJson,
};

use super::{TempDir, parse_json};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> &'a str {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_str()
        .unwrap_or_else(|e| panic!("key `{key}` not string: {e}"))
}

fn json_u64(val: &ParsedJson, key: &str) -> u64 {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_u64()
        .unwrap_or_else(|e| panic!("key `{key}` not u64: {e}"))
}

fn json_bool(val: &ParsedJson, key: &str) -> bool {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_bool()
        .unwrap_or_else(|e| panic!("key `{key}` not bool: {e}"))
}

fn json_array<'a>(val: &'a ParsedJson, key: &str) -> &'a [ParsedJson] {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_array()
        .unwrap_or_else(|e| panic!("key `{key}` not array: {e}"))
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read dir")
            .map(|res| res.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write fixture file");
}

#[test]
fn asset_audit_clean_project_determinism_across_all_formats() {
    let dir = TempDir::new("asset_audit_clean");
    write_file(
        &dir.path().join("unbound-project.toml"),
        b"schema_version = 1\nname = \"demo\"\nassets_dir = \"assets\"\nentry_scene = \"scenes/main.scene.ron\"\n",
    );
    write_file(
        &dir.path().join("assets/scenes/main.scene.ron"),
        b"SceneAsset(\n  name: \"main\",\n  prefab_instances: [\n    (name: \"player\", prefab: Path(\"prefabs/player.prefab.ron\")),\n  ],\n  manifest: \"manifests/world.manifest.json\",\n)",
    );
    write_file(
        &dir.path().join("assets/prefabs/player.prefab.ron"),
        b"PrefabAsset(\n  name: \"player\",\n  mesh: Path(\"meshes/player.glb\"),\n  material: \"materials/player.mat.json\",\n)",
    );
    write_file(
        &dir.path().join("assets/materials/player.mat.json"),
        br#"{"albedo":"textures/player_albedo.png","shader":"shaders/pbr.wgsl"}"#,
    );
    write_file(
        &dir.path().join("assets/manifests/world.manifest.json"),
        br#"{"assets":["audio/theme.ogg"]}"#,
    );
    write_file(
        &dir.path().join("assets/meshes/player.glb"),
        b"GLB_PLAYER_MESH",
    );
    write_file(
        &dir.path().join("assets/textures/player_albedo.png"),
        b"PNG_PLAYER_ALBEDO",
    );
    write_file(
        &dir.path().join("assets/textures/player_albedo.png.meta"),
        b"AssetMeta(version: 1)",
    );
    write_file(
        &dir.path().join("assets/shaders/pbr.wgsl"),
        b"WGSL_PBR_SHADER",
    );
    write_file(
        &dir.path().join("assets/audio/theme.ogg"),
        b"OGG_THEME_TRACK",
    );

    for fmt in ["text", "markdown", "json"] {
        let run1 = Command::new(hub_bin())
            .args(["asset-audit"])
            .arg(dir.path())
            .args(["--strict-orphans", "--format", fmt])
            .output()
            .expect("run 1");
        let run2 = Command::new(hub_bin())
            .args(["asset-audit"])
            .arg(dir.path())
            .args(["--strict-orphans", "--format", fmt])
            .output()
            .expect("run 2");

        assert_eq!(run1.status.code(), Some(i32::from(EXIT_OK)));
        assert_eq!(run2.status.code(), Some(i32::from(EXIT_OK)));
        assert_eq!(run1.stdout, run2.stdout);
        assert!(run1.stderr.is_empty());

        if fmt == "json" {
            let stdout = String::from_utf8(run1.stdout).expect("utf8 json");
            let parsed = parse_json(stdout.trim());
            assert_eq!(json_str(&parsed, "command"), "asset-audit");
            assert_eq!(
                json_u64(&parsed, "schema_version"),
                ASSET_AUDIT_JSON_SCHEMA_VERSION
            );
            assert!(json_bool(&parsed, "passed"));
            assert_eq!(json_u64(&parsed, "exit_code"), u64::from(EXIT_OK));
            assert_eq!(json_array(&parsed, "dangling_references").len(), 0);
            assert_eq!(json_array(&parsed, "orphan_assets").len(), 0);
            assert_eq!(json_array(&parsed, "duplicate_content_hashes").len(), 0);
            assert_eq!(json_array(&parsed, "case_collision_paths").len(), 0);
            assert_eq!(json_str(&parsed, "inventory_digest_blake3").len(), 64);
            assert_eq!(json_str(&parsed, "report_digest_blake3").len(), 64);
        }
    }
}

#[test]
fn asset_audit_detects_all_four_issue_classes_and_remains_readonly() {
    let dir = TempDir::new("asset_audit_four_classes");
    write_file(
        &dir.path().join("unbound-project.toml"),
        b"schema_version = 1\nassets_dir = \"assets\"\nentry_scene = \"scenes/level.scene.ron\"\n",
    );
    write_file(
        &dir.path().join("assets/scenes/level.scene.ron"),
        b"SceneAsset(\n  mesh: Path(\"meshes/missing_boss.glb\"),\n  script: \"../../escape.lua\",\n  textures: [\"textures/dup_a.png\", \"textures/dup_b.png\", \"textures/Icon.png\"],\n)",
    );
    write_file(
        &dir.path().join("assets/textures/dup_a.png"),
        b"IDENTICAL_TEXTURE_PAYLOAD_1234",
    );
    write_file(
        &dir.path().join("assets/textures/dup_b.png"),
        b"IDENTICAL_TEXTURE_PAYLOAD_1234",
    );
    write_file(
        &dir.path().join("assets/textures/Icon.png"),
        b"ICON_UPPER_PAYLOAD",
    );
    write_file(
        &dir.path().join("assets/textures/icon.png"),
        b"ICON_LOWER_PAYLOAD",
    );
    write_file(
        &dir.path().join("assets/audio/unused_orphan.wav"),
        b"ORPHAN_AUDIO_BYTES",
    );

    let before = snapshot_tree(dir.path());

    let run1 = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(dir.path())
        .args(["--strict-orphans", "--format", "json"])
        .output()
        .expect("run violations 1");
    let run2 = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(dir.path())
        .args(["--strict-orphans", "--format", "json"])
        .output()
        .expect("run violations 2");

    assert_eq!(
        run1.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_VIOLATION))
    );
    assert_eq!(run1.stdout, run2.stdout);

    let after = snapshot_tree(dir.path());
    assert_eq!(before, after);

    let stdout = String::from_utf8(run1.stdout).expect("utf8 json");
    let parsed = parse_json(stdout.trim());
    assert!(!json_bool(&parsed, "passed"));
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_ASSET_AUDIT_VIOLATION)
    );

    let dangling = json_array(&parsed, "dangling_references");
    assert_eq!(dangling.len(), 2);
    assert_eq!(json_str(&dangling[0], "kind"), "DanglingReference");

    let orphans = json_array(&parsed, "orphan_assets");
    assert!(!orphans.is_empty());
    assert!(
        orphans
            .iter()
            .any(|item| json_str(item, "asset_path") == "assets/audio/unused_orphan.wav")
    );

    let duplicates = json_array(&parsed, "duplicate_content_hashes");
    assert_eq!(duplicates.len(), 1);
    assert_eq!(json_str(&duplicates[0], "kind"), "DuplicateContentHash");
    assert_eq!(json_u64(&duplicates[0], "wasted_bytes"), 30);

    let collisions = json_array(&parsed, "case_collision_paths");
    if before.contains_key("assets/textures/Icon.png")
        && before.contains_key("assets/textures/icon.png")
    {
        assert_eq!(collisions.len(), 1);
        assert_eq!(json_str(&collisions[0], "kind"), "CaseCollisionPath");
        assert_eq!(
            json_str(&collisions[0], "canonical_lowercase_path"),
            "assets/textures/icon.png"
        );
    }

    let md_run = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(dir.path())
        .args(["--strict-orphans", "--format", "markdown"])
        .output()
        .expect("run markdown");
    assert_eq!(
        md_run.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_VIOLATION))
    );
    let md_stderr = String::from_utf8(md_run.stderr).expect("utf8 stderr");
    assert!(md_stderr.contains("## DanglingReference"));
    assert!(md_stderr.contains("## OrphanAsset"));
    assert!(md_stderr.contains("## DuplicateContentHash"));
}

#[test]
fn asset_audit_strict_orphans_flag_controls_exit_code() {
    let dir = TempDir::new("asset_audit_strict_orphans");
    write_file(
        &dir.path().join("scenes/main.scene.json"),
        br#"{"texture":"textures/used.png"}"#,
    );
    write_file(&dir.path().join("textures/used.png"), b"USED_TEXTURE_1");
    write_file(&dir.path().join("textures/unused.png"), b"UNUSED_TEXTURE_2");

    let relaxed = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(dir.path())
        .args(["--json"])
        .output()
        .expect("run relaxed");
    assert_eq!(relaxed.status.code(), Some(i32::from(EXIT_OK)));
    let relaxed_json = parse_json(std::str::from_utf8(&relaxed.stdout).expect("utf8").trim());
    assert!(json_bool(&relaxed_json, "passed"));
    assert_eq!(json_u64(&relaxed_json, "warning_issue_count"), 1);
    assert_eq!(json_u64(&relaxed_json, "blocking_issue_count"), 0);

    let strict = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(dir.path())
        .args(["--strict-orphans", "--json"])
        .output()
        .expect("run strict");
    assert_eq!(
        strict.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_VIOLATION))
    );
    let strict_json = parse_json(std::str::from_utf8(&strict.stdout).expect("utf8").trim());
    assert!(!json_bool(&strict_json, "passed"));
    assert_eq!(json_u64(&strict_json, "warning_issue_count"), 0);
    assert_eq!(json_u64(&strict_json, "blocking_issue_count"), 1);
}

#[test]
fn asset_audit_missing_dir_malformed_inputs_and_help_never_panic() {
    let help = Command::new(hub_bin())
        .args(["asset-audit", "--help"])
        .output()
        .expect("run help");
    assert_eq!(help.status.code(), Some(i32::from(EXIT_OK)));
    let help_text = String::from_utf8(help.stdout).expect("utf8 help");
    assert!(help_text.contains("asset-audit"));
    assert!(help_text.contains("--strict-orphans"));
    assert!(help_text.contains(&EXIT_ASSET_AUDIT_VIOLATION.to_string()));
    assert!(help_text.contains(&EXIT_ASSET_AUDIT_IO_ERROR.to_string()));
    assert!(help_text.contains(&EXIT_ASSET_AUDIT_MALFORMED.to_string()));

    let missing_dir = TempDir::new("asset_audit_missing_parent")
        .path()
        .join("does_not_exist");
    let missing_out = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(&missing_dir)
        .args(["--format", "json"])
        .output()
        .expect("run missing dir");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_IO_ERROR))
    );
    let missing_json = parse_json(
        std::str::from_utf8(&missing_out.stdout)
            .expect("utf8")
            .trim(),
    );
    assert_eq!(json_str(&missing_json, "status"), "error");
    assert_eq!(
        json_u64(&missing_json, "exit_code"),
        u64::from(EXIT_ASSET_AUDIT_IO_ERROR)
    );

    let malformed_dir = TempDir::new("asset_audit_malformed_json");
    let deep_json = format!(
        "{}{}",
        "[".repeat(MAX_ASSET_AUDIT_PARSE_DEPTH + 6),
        "]".repeat(MAX_ASSET_AUDIT_PARSE_DEPTH + 6)
    );
    write_file(
        &malformed_dir.path().join("scenes/deep.scene.json"),
        deep_json.as_bytes(),
    );
    let deep_out = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(malformed_dir.path())
        .args(["--format", "json"])
        .output()
        .expect("run deep json");
    assert_eq!(
        deep_out.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_MALFORMED))
    );
    let deep_json_val = parse_json(std::str::from_utf8(&deep_out.stdout).expect("utf8").trim());
    assert_eq!(json_str(&deep_json_val, "status"), "error");
    assert_eq!(
        json_u64(&deep_json_val, "exit_code"),
        u64::from(EXIT_ASSET_AUDIT_MALFORMED)
    );

    let bad_utf8_dir = TempDir::new("asset_audit_bad_utf8");
    write_file(
        &bad_utf8_dir.path().join("scenes/corrupt.scene.ron"),
        &[0xFF, 0xFE, 0x00, 0x01],
    );
    let utf8_out = Command::new(hub_bin())
        .args(["asset-audit"])
        .arg(bad_utf8_dir.path())
        .args(["--format", "json"])
        .output()
        .expect("run bad utf8");
    assert_eq!(
        utf8_out.status.code(),
        Some(i32::from(EXIT_ASSET_AUDIT_MALFORMED))
    );
}

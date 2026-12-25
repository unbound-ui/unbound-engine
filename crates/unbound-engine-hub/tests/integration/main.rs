//! Consolidated headless integration tests for `unbound-engine-hub`.

mod bundle_cli;
mod doctor_scaffold;
mod invariants_replay_diff;
mod w5_scaffold_and_diagnostics_determinism;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ParsedJson>),
    Object(BTreeMap<String, ParsedJson>),
}

impl ParsedJson {
    fn as_object(&self) -> &BTreeMap<String, ParsedJson> {
        match self {
            Self::Object(map) => map,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_array(&self) -> &[ParsedJson] {
        match self {
            Self::Array(items) => items,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::String(text) => text.as_str(),
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(flag) => *flag,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Self::Number(raw) => raw.parse::<u64>().expect("valid u64 JSON number"),
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Number(raw) => raw.parse::<i64>().expect("valid i64 JSON number"),
            other => panic!("expected JSON number, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<ParsedJson, String> {
        let mut parser = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(format!("trailing bytes at offset {}", parser.pos));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedJson, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF"));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedJson::String),
            b't' => self.expect_literal(b"true", ParsedJson::Bool(true)),
            b'f' => self.expect_literal(b"false", ParsedJson::Bool(false)),
            b'n' => self.expect_literal(b"null", ParsedJson::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} at {}", self.pos)),
        }
    }

    fn expect_literal(&mut self, literal: &[u8], value: ParsedJson) -> Result<ParsedJson, String> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<ParsedJson, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedJson::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(ParsedJson::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<ParsedJson, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedJson::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ParsedJson::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(String::from("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(String::from("truncated unicode escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| String::from("invalid utf-8 in unicode escape"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex escape `{hex}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:04x}"))?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    other => return Err(format!("invalid escape 0x{other:02x}")),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid utf-8 in string"))?;
                let ch = rest.chars().next().expect("non-empty utf-8 slice");
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_number(&mut self) -> Result<ParsedJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in number"))?;
        Ok(ParsedJson::Number(raw.to_owned()))
    }
}

fn parse_json(text: &str) -> ParsedJson {
    JsonParser::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn create_healthy_workspace(root: &Path) {
    fs::create_dir_all(root.join(".github")).expect("mkdir .github");
    fs::create_dir_all(root.join("crates/unbound-engine/examples")).expect("mkdir examples");
    fs::create_dir_all(root.join("crates/unbound-engine-hub")).expect("mkdir hub");
    fs::create_dir_all(root.join("docs")).expect("mkdir docs");

    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n").expect("write Cargo.toml");
    fs::write(root.join("GLOSSARY.md"), "# Glossary\n").expect("write GLOSSARY.md");
    fs::write(root.join("README.md"), "# unbound-engine\n").expect("write README.md");
    fs::write(root.join(".github/visual-manifest.toml"), "ui_paths = []\n")
        .expect("write visual-manifest.toml");
    fs::write(
        root.join("docs/architecture-spec.md"),
        "# Architecture Spec\n",
    )
    .expect("write architecture-spec.md");
    fs::write(
        root.join("crates/unbound-engine/examples/swarm_slice.rs"),
        "fn main() {}\n",
    )
    .expect("write swarm_slice.rs");
    fs::write(
        root.join("crates/unbound-engine/examples/diorama_slice.rs"),
        "fn main() {}\n",
    )
    .expect("write diorama_slice.rs");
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

#[test]
fn examples_plain_text_contract_unchanged_and_json_is_parseable_and_deterministic() {
    let plain = run_hub_args(["examples"]).expect("plain examples should succeed");
    assert!(plain.contains("SLICES:"));
    assert!(plain.contains("swarm_slice:"));
    assert!(plain.contains("diorama_slice:"));
    assert!(plain.contains("ACCEPTANCE COMMANDS:"));
    assert!(plain.contains("cargo run -p unbound-engine --example swarm_slice"));
    assert!(plain.contains("cargo run -p unbound-engine --example diorama_slice"));

    let json_a = run_hub_args(["examples", "--json"]).expect("first json examples should succeed");
    let json_b = run_hub_args(["examples", "--json"]).expect("second json examples should succeed");
    assert_eq!(
        json_a, json_b,
        "examples --json must be byte-for-byte deterministic across runs"
    );

    let parsed = parse_json(&json_a);
    let obj = parsed.as_object();
    assert_eq!(obj.get("command").expect("command").as_str(), "examples");
    assert_eq!(obj.get("status").expect("status").as_str(), "ok");

    let slice_ids: Vec<&str> = obj
        .get("slices")
        .expect("slices")
        .as_array()
        .iter()
        .map(|entry| entry.as_object().get("id").expect("slice id").as_str())
        .collect();
    assert_eq!(slice_ids, vec!["diorama_slice", "swarm_slice"]);

    let cmd_ids: Vec<&str> = obj
        .get("acceptance_commands")
        .expect("acceptance_commands")
        .as_array()
        .iter()
        .map(|entry| entry.as_object().get("id").expect("cmd id").as_str())
        .collect();
    assert_eq!(
        cmd_ids,
        vec![
            "cook",
            "doctor",
            "replay_inspect",
            "validate_dev",
            "validate_ship_cook",
        ]
    );
}

#[test]
fn validate_cook_and_replay_inspect_json_are_parseable_and_byte_deterministic() {
    let dir = TempDir::new("json_subcommands");
    let assets_dir = dir.path().join("assets");
    fs::create_dir_all(assets_dir.join("textures")).expect("mkdir textures");
    fs::write(
        assets_dir.join("textures/albedo.png"),
        minimal_png_bytes(16, 16),
    )
    .expect("write png");
    write_meta_for(&assets_dir, "textures/albedo.png");

    let assets_str = assets_dir.to_string_lossy().into_owned();
    let val_a = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect("validate --json should pass");
    let val_b = run_hub_args(["validate", &assets_str, "--mode=ship-cook", "--json"])
        .expect("second validate --json should pass");
    assert_eq!(val_a, val_b);
    let val_obj = parse_json(&val_a);
    let val_map = val_obj.as_object();
    assert_eq!(
        val_map.get("command").expect("command").as_str(),
        "validate"
    );
    assert_eq!(val_map.get("status").expect("status").as_str(), "ok");
    assert_eq!(val_map.get("mode").expect("mode").as_str(), "ship-cook");
    assert_eq!(val_map.get("error_count").expect("error_count").as_u64(), 0);

    // Trigger structured JSON failure on missing .meta in ship-cook mode.
    fs::write(
        assets_dir.join("textures/missing_meta.png"),
        minimal_png_bytes(8, 8),
    )
    .expect("write missing_meta.png");
    let err_a = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("ship-cook validate --json should fail on missing meta");
    let err_b = run_hub_args(["validate", &assets_str, "--mode", "ship-cook", "--json"])
        .expect_err("second ship-cook validate --json should fail");
    let HubError::ValidationFailed {
        report: fail_json_a,
        ..
    } = err_a
    else {
        panic!("expected ValidationFailed");
    };
    let HubError::ValidationFailed {
        report: fail_json_b,
        ..
    } = err_b
    else {
        panic!("expected ValidationFailed");
    };
    assert_eq!(fail_json_a, fail_json_b);
    let fail_parsed = parse_json(&fail_json_a);
    let fail_map = fail_parsed.as_object();
    assert_eq!(fail_map.get("status").expect("status").as_str(), "failed");
    assert_eq!(
        fail_map.get("error_count").expect("error_count").as_u64(),
        1
    );
    fs::remove_file(assets_dir.join("textures/missing_meta.png")).expect("remove bad asset");

    // Cook --json determinism.
    let pak_path = dir.path().join("dist/out.ubpk");
    let pak_str = pak_path.to_string_lossy().into_owned();
    let cook_a = run_hub_args(["cook", &assets_str, &pak_str, "--json"])
        .expect("first cook --json should succeed");
    let cook_b = run_hub_args(["cook", &assets_str, &pak_str, "--json"])
        .expect("second cook --json should succeed");
    assert_eq!(cook_a, cook_b);
    let cook_parsed = parse_json(&cook_a);
    let cook_map = cook_parsed.as_object();
    assert_eq!(cook_map.get("command").expect("command").as_str(), "cook");
    assert_eq!(cook_map.get("status").expect("status").as_str(), "ok");
    assert_eq!(
        cook_map.get("asset_count").expect("asset_count").as_u64(),
        1
    );

    // Replay-inspect --json determinism.
    let header = ReplayHeader::new_layered(
        0xfeed_face_cafe_beef,
        "0.1.0",
        "swarm_slice",
        60,
        sample_layered_hash(2),
        30,
    );
    let recorder = ReplayRecorder::new(header);
    let replay = recorder
        .finish_layered(59, sample_layered_hash(60))
        .expect("finish replay");
    let replay_path = dir.path().join("sample.replay");
    fs::write(&replay_path, replay.to_bytes()).expect("write replay");
    let replay_str = replay_path.to_string_lossy().into_owned();

    let rep_a = run_hub_args(["replay-inspect", &replay_str, "--json"])
        .expect("first replay-inspect --json should succeed");
    let rep_b = run_hub_args(["replay-inspect", &replay_str, "--json"])
        .expect("second replay-inspect --json should succeed");
    assert_eq!(rep_a, rep_b);
    let rep_parsed = parse_json(&rep_a);
    let rep_map = rep_parsed.as_object();
    assert_eq!(
        rep_map.get("command").expect("command").as_str(),
        "replay-inspect"
    );
    assert_eq!(
        rep_map.get("seed").expect("seed").as_str(),
        "0xfeedfacecafebeef"
    );
    assert_eq!(
        rep_map.get("total_ticks").expect("total_ticks").as_u64(),
        60
    );
    assert!(
        rep_map
            .get("final_layered_hash")
            .expect("final_layered_hash")
            .as_object()
            .contains_key("world_hash")
    );
}

#[test]
fn doctor_passes_on_healthy_temp_workspace_and_real_repo_root_with_zero_exit_code() {
    let dir = TempDir::new("doctor_ok");
    create_healthy_workspace(dir.path());
    let root_str = dir.path().to_string_lossy().into_owned();

    let plain = run_hub_args(["doctor", &root_str]).expect("healthy workspace doctor should pass");
    assert!(plain.contains("doctor: status=ok"), "plain: {plain}");
    assert!(plain.contains("failed=0"), "plain: {plain}");

    let json_a =
        run_hub_args(["doctor", &root_str, "--json"]).expect("first doctor --json should pass");
    let json_b = run_hub_args(["doctor", "--root", &root_str, "--json"])
        .expect("second doctor --json should pass");
    assert_eq!(
        json_a, json_b,
        "doctor --json must be byte-for-byte deterministic across runs"
    );

    let parsed = parse_json(&json_a);
    let map = parsed.as_object();
    assert_eq!(map.get("command").expect("command").as_str(), "doctor");
    assert_eq!(map.get("status").expect("status").as_str(), "ok");
    assert!(map.get("healthy").expect("healthy").as_bool());
    assert_eq!(map.get("failed_count").expect("failed_count").as_u64(), 0);
    assert!(
        map.get("missing_paths")
            .expect("missing_paths")
            .as_array()
            .is_empty()
    );

    let crates: Vec<&str> = map
        .get("discovered_crates")
        .expect("discovered_crates")
        .as_array()
        .iter()
        .map(ParsedJson::as_str)
        .collect();
    assert_eq!(crates, vec!["unbound-engine", "unbound-engine-hub"]);

    let examples: Vec<&str> = map
        .get("discovered_examples")
        .expect("discovered_examples")
        .as_array()
        .iter()
        .map(ParsedJson::as_str)
        .collect();
    assert_eq!(examples, vec!["diorama_slice", "swarm_slice"]);

    // Verify real binary returns exit code 0 and valid JSON on stdout.
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(["doctor", &root_str, "--json"])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected exit code 0, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_parsed = parse_json(stdout.trim());
    assert!(
        cli_parsed
            .as_object()
            .get("healthy")
            .expect("healthy")
            .as_bool()
    );

    // Verify the real repository root itself passes `doctor`.
    let real_repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let real_root_str = real_repo_root.to_string_lossy().into_owned();
    let real_json = run_hub_args(["doctor", &real_root_str, "--json"])
        .expect("real unbound-engine workspace root must pass doctor");
    let real_parsed = parse_json(&real_json);
    assert!(
        real_parsed
            .as_object()
            .get("healthy")
            .expect("healthy")
            .as_bool()
    );
}

#[test]
fn doctor_fails_with_nonzero_exit_and_reports_exact_missing_items() {
    let dir = TempDir::new("doctor_bad");
    create_healthy_workspace(dir.path());

    // Remove three key files to simulate a broken workspace.
    fs::remove_file(dir.path().join("GLOSSARY.md")).expect("remove GLOSSARY.md");
    fs::remove_file(dir.path().join("docs/architecture-spec.md"))
        .expect("remove docs/architecture-spec.md");
    fs::remove_file(
        dir.path()
            .join("crates/unbound-engine/examples/swarm_slice.rs"),
    )
    .expect("remove swarm_slice.rs");

    let root_str = dir.path().to_string_lossy().into_owned();
    let expected_missing = vec![
        String::from("GLOSSARY.md"),
        String::from("crates/unbound-engine/examples/swarm_slice.rs"),
        String::from("docs/architecture-spec.md"),
    ];

    let err_plain =
        run_hub_args(["doctor", &root_str]).expect_err("incomplete workspace must fail doctor");
    let HubError::DoctorFailed {
        report: plain_report,
        missing_paths,
    } = err_plain
    else {
        panic!("expected HubError::DoctorFailed, got {err_plain:?}");
    };
    assert_eq!(missing_paths, expected_missing);
    assert!(
        plain_report.contains("doctor: status=failed"),
        "plain_report: {plain_report}"
    );
    assert!(
        plain_report.contains("docs/architecture-spec.md"),
        "plain_report: {plain_report}"
    );

    let err_json_a = run_hub_args(["doctor", &root_str, "--json"])
        .expect_err("incomplete workspace must fail doctor --json");
    let err_json_b = run_hub_args(["doctor", &root_str, "--json"])
        .expect_err("second incomplete workspace must fail doctor --json");
    let HubError::DoctorFailed { report: json_a, .. } = err_json_a else {
        panic!("expected HubError::DoctorFailed");
    };
    let HubError::DoctorFailed { report: json_b, .. } = err_json_b else {
        panic!("expected HubError::DoctorFailed");
    };
    assert_eq!(
        json_a, json_b,
        "failing doctor --json must be byte-for-byte deterministic"
    );

    let parsed = parse_json(&json_a);
    let map = parsed.as_object();
    assert_eq!(map.get("status").expect("status").as_str(), "failed");
    assert!(!map.get("healthy").expect("healthy").as_bool());
    assert_eq!(map.get("failed_count").expect("failed_count").as_u64(), 3);
    let reported_missing: Vec<String> = map
        .get("missing_paths")
        .expect("missing_paths")
        .as_array()
        .iter()
        .map(|item| item.as_str().to_owned())
        .collect();
    assert_eq!(reported_missing, expected_missing);

    // Verify real binary returns non-zero exit code and valid JSON on stdout.
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(["doctor", &root_str, "--json"])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert!(
        !output.status.success(),
        "expected non-zero exit code for unhealthy workspace"
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_parsed = parse_json(stdout.trim());
    let cli_map = cli_parsed.as_object();
    assert!(!cli_map.get("healthy").expect("healthy").as_bool());
    let cli_missing: Vec<String> = cli_map
        .get("missing_paths")
        .expect("missing_paths")
        .as_array()
        .iter()
        .map(|item| item.as_str().to_owned())
        .collect();
    assert_eq!(cli_missing, expected_missing);
}

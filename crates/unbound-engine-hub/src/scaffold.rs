use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

use unbound_engine_assets::{
    AssetMeta, AssetRef, AudioSourceAsset, FallbackAsset, ImageSourceAsset, LocalId, PrefabAsset,
    PrefabInstance, SceneAsset, ValidationMode, meta_path_for, validate_asset_directory,
};
use unbound_engine_core::{
    Blake3Hasher, Children, DeterministicHasher, DeterministicRng, EngineApp, EntityFlags,
    FixedTimestepClock, GlobalTransform, LayeredWorldHash, Parent, PreviousTransform, Transform,
    Vec3, hash_rng_clock,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayHeader,
    ReplayRecorder,
};

use crate::doctor::{
    DOCTOR_JSON_SCHEMA_VERSION, PROJECT_MANIFEST_FILE, PROJECT_MANIFEST_SCHEMA_VERSION,
    is_safe_relative_posix_path, is_valid_project_name, normalize_display_path, run_project_doctor,
};
use crate::json::JsonValue;
use crate::{EXIT_OK, EXIT_SCAFFOLD_FAILED};

pub const MAX_TARGET_PATH_BYTES: usize = 4096;

pub const STARTER_RUST_TOOLCHAIN_TOML: &str = "[toolchain]\nchannel = \"nightly\"\ncomponents = [\"rustfmt\", \"clippy\"]\nprofile = \"minimal\"\n";

pub const STARTER_CARGO_CONFIG_TOML: &str = "[target.'cfg(all(windows, target_env = \"msvc\"))']\nrustflags = [\"-C\", \"link-arg=/STACK:8388608\"]\n";

const SMOKE_REPLAY_SEED: u64 = 0x554E_424F_554E_4401;

const STARTER_TICK_HZ: u32 = 60;

const SMOKE_REPLAY_TICKS: u64 = 60;

const SMOKE_REPLAY_CHECKPOINT_INTERVAL: u64 = 30;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ScaffoldTemplate {
    #[default]
    Minimal,
    Diorama,
    Swarm,
}

impl ScaffoldTemplate {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Diorama => "diorama",
            Self::Swarm => "swarm",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "minimal" => Ok(Self::Minimal),
            "diorama" => Ok(Self::Diorama),
            "swarm" => Ok(Self::Swarm),
            other => Err(format!(
                "invalid scaffold template `{other}` (expected `minimal`, `diorama`, or `swarm`)"
            )),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScaffoldOptions {
    pub project_name: Option<String>,
    pub template: ScaffoldTemplate,
    pub engine_path: Option<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldReport {
    pub root: String,
    pub project_name: String,
    pub template: &'static str,
    pub created_files: Vec<String>,
    pub dry_run: bool,
    pub self_check_passed: bool,
    pub asset_count: usize,
    pub scene_count: usize,
    pub prefab_count: usize,
    pub exit_code: u8,
}

impl ScaffoldReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::with_capacity(self.created_files.len() + 6);
        if self.dry_run {
            lines.push(format!(
                "scaffold: status=ok dry_run=true name={} template={} root={} files={} self_check=skipped",
                self.project_name,
                self.template,
                self.root,
                self.created_files.len()
            ));
            lines.push(format!(
                "planned_inventory: assets={} scenes={} prefabs={}",
                self.asset_count, self.scene_count, self.prefab_count
            ));
        } else {
            lines.push(format!(
                "scaffold: status=ok name={} template={} root={} files={} self_check=passed",
                self.project_name,
                self.template,
                self.root,
                self.created_files.len()
            ));
            lines.push(format!(
                "verified_inventory: assets={} scenes={} prefabs={}",
                self.asset_count, self.scene_count, self.prefab_count
            ));
        }
        for rel in &self.created_files {
            lines.push(format!("  - {rel}"));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let files_json = self.created_files.iter().map(JsonValue::string).collect();
        let self_check_json = JsonValue::object([
            ("asset_count", JsonValue::usize(self.asset_count)),
            ("passed", JsonValue::Bool(self.self_check_passed)),
            ("prefab_count", JsonValue::usize(self.prefab_count)),
            ("scene_count", JsonValue::usize(self.scene_count)),
        ]);

        JsonValue::object([
            ("command", JsonValue::string("scaffold")),
            ("created_files", JsonValue::Array(files_json)),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("file_count", JsonValue::usize(self.created_files.len())),
            ("project_name", JsonValue::string(&self.project_name)),
            ("root", JsonValue::string(&self.root)),
            ("schema_version", JsonValue::U64(DOCTOR_JSON_SCHEMA_VERSION)),
            ("self_check", self_check_json),
            ("status", JsonValue::string("ok")),
            ("template", JsonValue::string(self.template)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldFailure {
    pub code: &'static str,
    pub target: String,
    pub message: String,
}

impl ScaffoldFailure {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        format!(
            "scaffold: status=failed code={} target={} reason={}",
            self.code, self.target, self.message
        )
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("code", JsonValue::string(self.code)),
            ("command", JsonValue::string("scaffold")),
            ("exit_code", JsonValue::U64(u64::from(EXIT_SCAFFOLD_FAILED))),
            ("message", JsonValue::string(&self.message)),
            ("schema_version", JsonValue::U64(DOCTOR_JSON_SCHEMA_VERSION)),
            ("status", JsonValue::string("failed")),
            ("target", JsonValue::string(&self.target)),
        ])
        .to_pretty_string()
    }
}

#[must_use]
pub fn sanitize_project_name(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut pending_sep = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_sep && !out.is_empty() {
                out.push('_');
            }
            pending_sep = false;
            out.push(ch);
        } else if matches!(ch, '-' | '_') {
            if !out.is_empty() && !out.ends_with(['-', '_']) {
                out.push(ch);
                pending_sep = false;
            }
        } else if !out.is_empty() {
            pending_sep = true;
        }
    }

    while out.ends_with(['-', '_']) {
        out.pop();
    }
    if out.len() > 64 {
        out.truncate(64);
        while out.ends_with(['-', '_']) {
            out.pop();
        }
    }

    if is_valid_project_name(&out) {
        Some(out)
    } else {
        None
    }
}

pub fn scaffold_project(
    target_dir: &Path,
    options: &ScaffoldOptions,
) -> Result<ScaffoldReport, ScaffoldFailure> {
    let target_display = normalize_display_path(target_dir);
    validate_target_path(target_dir, &target_display)?;

    let project_name =
        resolve_project_name(target_dir, options.project_name.as_deref()).map_err(|message| {
            ScaffoldFailure {
                code: "INVALID_PROJECT_NAME",
                target: target_display.clone(),
                message,
            }
        })?;

    let engine_path = normalize_engine_path(options.engine_path.as_deref(), &target_display)?;

    ensure_target_is_empty_or_absent(target_dir, &target_display)?;

    let files = build_scaffold_files(
        &project_name,
        options.template,
        engine_path.as_deref(),
        &target_display,
    )?;
    verify_scaffold_relative_paths(&files, &target_display)?;

    let created_files: Vec<String> = files.keys().cloned().collect();
    if options.dry_run {
        let (asset_count, scene_count, prefab_count) = count_planned_inventory(&files);
        return Ok(ScaffoldReport {
            root: target_display,
            project_name,
            template: options.template.as_str(),
            created_files,
            dry_run: true,
            self_check_passed: false,
            asset_count,
            scene_count,
            prefab_count,
            exit_code: EXIT_OK,
        });
    }

    write_scaffold_files(target_dir, &files, &target_display)?;

    let doctor_report = run_project_doctor(target_dir, ValidationMode::ShipCook);
    if !doctor_report.healthy
        || !doctor_report.missing_paths.is_empty()
        || !doctor_report.diagnostics.is_empty()
        || !doctor_report.inventory.orphan_meta_files.is_empty()
    {
        return Err(ScaffoldFailure {
            code: "SELF_CHECK_FAILED",
            target: target_display,
            message: format!(
                "generated scaffold failed project doctor self-check ({} diagnostics)",
                doctor_report.diagnostics.len()
            ),
        });
    }

    let assets_dir = target_dir.join("assets");
    match validate_asset_directory(&assets_dir, ValidationMode::ShipCook) {
        Ok(issues) if issues.is_empty() => {}
        Ok(issues) => {
            return Err(ScaffoldFailure {
                code: "SELF_CHECK_FAILED",
                target: target_display,
                message: format!(
                    "generated scaffold produced {} ship-cook validation issues",
                    issues.len()
                ),
            });
        }
        Err(err) => {
            return Err(ScaffoldFailure {
                code: "SELF_CHECK_FAILED",
                target: target_display,
                message: format!("generated scaffold failed ship-cook validation: {err}"),
            });
        }
    }

    Ok(ScaffoldReport {
        root: target_display,
        project_name,
        template: options.template.as_str(),
        created_files,
        dry_run: false,
        self_check_passed: true,
        asset_count: doctor_report.inventory.assets.len(),
        scene_count: doctor_report.inventory.scenes.len(),
        prefab_count: doctor_report.inventory.prefabs.len(),
        exit_code: EXIT_OK,
    })
}

fn normalize_engine_path(
    raw: Option<&str>,
    target_display: &str,
) -> Result<Option<String>, ScaffoldFailure> {
    let Some(path) = raw else {
        return Ok(None);
    };
    if path.trim().is_empty() || path.contains('\0') || path.chars().any(char::is_control) {
        return Err(ScaffoldFailure {
            code: "INVALID_ENGINE_PATH",
            target: target_display.to_owned(),
            message: String::from(
                "engine path must not be empty or contain NUL/control characters",
            ),
        });
    }
    if path.len() > MAX_TARGET_PATH_BYTES {
        return Err(ScaffoldFailure {
            code: "INVALID_ENGINE_PATH",
            target: target_display.to_owned(),
            message: format!("engine path exceeds maximum length of {MAX_TARGET_PATH_BYTES} bytes"),
        });
    }
    Ok(Some(path.replace('\\', "/")))
}

fn validate_target_path(target_dir: &Path, target_display: &str) -> Result<(), ScaffoldFailure> {
    let Some(raw) = target_dir.to_str() else {
        return Err(ScaffoldFailure {
            code: "INVALID_TARGET_PATH",
            target: target_display.to_owned(),
            message: String::from("target directory path must be valid UTF-8"),
        });
    };

    if raw.trim().is_empty() || raw.contains('\0') || raw.chars().any(char::is_control) {
        return Err(ScaffoldFailure {
            code: "INVALID_TARGET_PATH",
            target: target_display.to_owned(),
            message: String::from(
                "target directory path must not be empty or contain NUL/control characters",
            ),
        });
    }

    if raw.len() > MAX_TARGET_PATH_BYTES {
        return Err(ScaffoldFailure {
            code: "INVALID_TARGET_PATH",
            target: target_display.to_owned(),
            message: format!(
                "target directory path exceeds maximum length of {MAX_TARGET_PATH_BYTES} bytes"
            ),
        });
    }

    if raw.split(['/', '\\']).any(|segment| segment == "..") {
        return Err(ScaffoldFailure {
            code: "INVALID_TARGET_PATH",
            target: target_display.to_owned(),
            message: String::from("target directory path must not contain `..` traversal"),
        });
    }

    for component in target_dir.components() {
        if matches!(component, Component::ParentDir) {
            return Err(ScaffoldFailure {
                code: "INVALID_TARGET_PATH",
                target: target_display.to_owned(),
                message: String::from("target directory path must not contain `..` traversal"),
            });
        }
    }

    if raw == "." || raw.ends_with("/.") || raw.ends_with("\\.") || target_dir.file_name().is_none()
    {
        return Err(ScaffoldFailure {
            code: "INVALID_TARGET_PATH",
            target: target_display.to_owned(),
            message: String::from("target directory path must end with a concrete directory name"),
        });
    }

    Ok(())
}

fn resolve_project_name(target_dir: &Path, explicit: Option<&str>) -> Result<String, String> {
    if let Some(name) = explicit {
        if !is_valid_project_name(name) {
            let suggestion = sanitize_project_name(name)
                .map(|clean| format!("; suggested sanitized name: `{clean}`"))
                .unwrap_or_default();
            return Err(format!(
                "invalid project name `{name}` (must be 1..=64 ASCII alphanumeric, `-`, or `_`, starting with alphanumeric{suggestion})"
            ));
        }
        return Ok(name.to_owned());
    }

    let candidate = target_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| String::from("cannot derive UTF-8 project name from target path"))?;
    if is_valid_project_name(candidate) {
        return Ok(candidate.to_owned());
    }

    sanitize_project_name(candidate).ok_or_else(|| {
        format!(
            "invalid project name `{candidate}` (must be 1..=64 ASCII alphanumeric, `-`, or `_`, starting with alphanumeric)"
        )
    })
}

fn ensure_target_is_empty_or_absent(
    target_dir: &Path,
    target_display: &str,
) -> Result<(), ScaffoldFailure> {
    let Ok(meta) = fs::symlink_metadata(target_dir) else {
        return Ok(());
    };

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ScaffoldFailure {
            code: "TARGET_IS_FILE",
            target: target_display.to_owned(),
            message: String::from("target path already exists and is not a directory"),
        });
    }

    let mut entries = fs::read_dir(target_dir).map_err(|err| ScaffoldFailure {
        code: "IO_ERROR",
        target: target_display.to_owned(),
        message: format!("failed to inspect existing target directory: {err}"),
    })?;

    if entries.next().is_some() {
        return Err(ScaffoldFailure {
            code: "TARGET_NOT_EMPTY",
            target: target_display.to_owned(),
            message: String::from(
                "target directory is not empty; refusing to overwrite existing files",
            ),
        });
    }

    Ok(())
}

fn verify_scaffold_relative_paths(
    files: &BTreeMap<String, Vec<u8>>,
    target_display: &str,
) -> Result<(), ScaffoldFailure> {
    for rel_path in files.keys() {
        if !is_safe_relative_posix_path(rel_path) {
            return Err(ScaffoldFailure {
                code: "INVALID_TARGET_PATH",
                target: target_display.to_owned(),
                message: format!(
                    "generated scaffold path `{rel_path}` is not a safe relative POSIX path"
                ),
            });
        }
    }
    Ok(())
}

fn count_planned_inventory(files: &BTreeMap<String, Vec<u8>>) -> (usize, usize, usize) {
    let mut asset_count = 0_usize;
    let mut scene_count = 0_usize;
    let mut prefab_count = 0_usize;

    for rel in files.keys() {
        if let Some(asset_rel) = rel.strip_prefix("assets/")
            && !asset_rel.ends_with(".meta")
        {
            asset_count += 1;
            if asset_rel.ends_with(".scene.ron") {
                scene_count += 1;
            } else if asset_rel.ends_with(".prefab.ron") {
                prefab_count += 1;
            }
        }
    }

    (asset_count, scene_count, prefab_count)
}

fn build_scaffold_files(
    project_name: &str,
    template: ScaffoldTemplate,
    engine_path: Option<&str>,
    target_display: &str,
) -> Result<BTreeMap<String, Vec<u8>>, ScaffoldFailure> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let manifest = format!(
        "schema_version = {PROJECT_MANIFEST_SCHEMA_VERSION}\nname = \"{project_name}\"\ntemplate = \"{}\"\nassets_dir = \"assets\"\nentry_scene = \"scenes/main.scene.ron\"\n",
        template.as_str()
    );
    files.insert(String::from(PROJECT_MANIFEST_FILE), manifest.into_bytes());

    let game_cfg = format!(
        "(\n    title: \"{project_name}\",\n    template: \"{}\",\n    fixed_tick_hz: 60,\n)\n",
        template.as_str()
    );
    insert_asset_with_meta(
        &mut files,
        "config/game.ron",
        game_cfg.into_bytes(),
        target_display,
    )?;

    let player_prefab = PrefabAsset::new("player")
        .to_ron_pretty()
        .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
    insert_asset_with_meta(
        &mut files,
        "prefabs/player.prefab.ron",
        player_prefab.into_bytes(),
        target_display,
    )?;

    let mut main_scene = SceneAsset::new("main");
    main_scene.prefab_instances.push(PrefabInstance {
        instance_id: LocalId(1),
        name: String::from("player_spawn"),
        parent: None,
        prefab: AssetRef::by_path("prefabs/player.prefab.ron"),
        overrides: Vec::new(),
    });

    match template {
        ScaffoldTemplate::Minimal => {}
        ScaffoldTemplate::Diorama => {
            let prop_prefab = PrefabAsset::new("prop")
                .to_ron_pretty()
                .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
            insert_asset_with_meta(
                &mut files,
                "prefabs/prop.prefab.ron",
                prop_prefab.into_bytes(),
                target_display,
            )?;
            main_scene.prefab_instances.push(PrefabInstance {
                instance_id: LocalId(2),
                name: String::from("diorama_prop"),
                parent: None,
                prefab: AssetRef::by_path("prefabs/prop.prefab.ron"),
                overrides: Vec::new(),
            });
        }
        ScaffoldTemplate::Swarm => {
            let agent_prefab = PrefabAsset::new("swarm_agent")
                .to_ron_pretty()
                .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
            insert_asset_with_meta(
                &mut files,
                "prefabs/swarm_agent.prefab.ron",
                agent_prefab.into_bytes(),
                target_display,
            )?;
            main_scene.prefab_instances.push(PrefabInstance {
                instance_id: LocalId(2),
                name: String::from("initial_swarm_unit"),
                parent: None,
                prefab: AssetRef::by_path("prefabs/swarm_agent.prefab.ron"),
                overrides: Vec::new(),
            });
        }
    }

    let main_scene_ron = main_scene
        .to_ron_pretty()
        .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
    insert_asset_with_meta(
        &mut files,
        "scenes/main.scene.ron",
        main_scene_ron.into_bytes(),
        target_display,
    )?;

    insert_asset_with_meta(
        &mut files,
        "textures/placeholder.png",
        ImageSourceAsset::fallback().raw_bytes,
        target_display,
    )?;

    insert_asset_with_meta(
        &mut files,
        "audio/click.wav",
        AudioSourceAsset::fallback().raw_bytes,
        target_display,
    )?;

    let crate_ident = rust_crate_ident(project_name);
    files.insert(
        String::from("Cargo.toml"),
        build_starter_cargo_toml(&crate_ident, engine_path).into_bytes(),
    );
    files.insert(
        String::from("rust-toolchain.toml"),
        STARTER_RUST_TOOLCHAIN_TOML.as_bytes().to_vec(),
    );
    files.insert(
        String::from(".cargo/config.toml"),
        STARTER_CARGO_CONFIG_TOML.as_bytes().to_vec(),
    );
    files.insert(
        String::from("src/lib.rs"),
        build_starter_lib_rs(project_name, template).into_bytes(),
    );
    files.insert(
        String::from("src/main.rs"),
        build_starter_main_rs(project_name, &crate_ident).into_bytes(),
    );
    files.insert(
        String::from("tests/replay_determinism.rs"),
        build_starter_replay_test_rs(&crate_ident).into_bytes(),
    );
    files.insert(
        String::from("replays/smoke.replay"),
        build_starter_smoke_replay(project_name, template, target_display)?,
    );

    Ok(files)
}

fn rust_crate_ident(project_name: &str) -> String {
    let mut ident = project_name.replace('-', "_");
    if ident.starts_with(|ch: char| ch.is_ascii_digit()) {
        ident.insert_str(0, "game_");
    }
    ident
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped
}

fn build_starter_cargo_toml(crate_ident: &str, engine_path: Option<&str>) -> String {
    let engine_dep = match engine_path {
        Some(path) => {
            let escaped = escape_toml_basic_string(path);
            format!("unbound-engine = {{ path = \"{escaped}\" }}")
        }
        None => String::from(
            "unbound-engine = { git = \"https://github.com/unbound-ui/unbound-engine.git\" }",
        ),
    };
    format!(
        "[package]\nname = \"{crate_ident}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n{engine_dep}\n"
    )
}

fn build_starter_lib_rs(project_name: &str, template: ScaffoldTemplate) -> String {
    let template_str = template.as_str();
    format!(
        r#"//! Starter game simulation, hot-reload `assets/` convention, minimal save/load hooks,
//! and deterministic headless `.replay` runner for `{project_name}` ({template_str}).

use std::fs;
use std::path::Path;

use unbound_engine::assembly::compute_layered_world_hash;
use unbound_engine::assets::{{AssetError, AssetServer, ScanOptions}};
use unbound_engine::core::{{
    DeterministicRng, EngineApp, FixedTimestepClock, LayeredWorldHash, Transform, Vec3,
}};
use unbound_engine::input::{{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputError, InputSourceKind, ReplayFile,
    ReplayHeader, ReplayRecorder,
}};
use unbound_engine::persist::{{
    ChecksumKind, PayloadEncoding, PersistError, SaveSlotStore, SlotPreview, decode_envelope,
    encode_envelope,
}};

/// Project-relative directory watched for asset hot-reloading in dev builds.
pub const HOT_RELOAD_ASSETS_DIR: &str = "assets";
/// Default entry scene relative to [`HOT_RELOAD_ASSETS_DIR`].
pub const ENTRY_SCENE_PATH: &str = "scenes/main.scene.ron";
/// Default manual save slot name used by the minimal save/load hooks.
pub const DEFAULT_SAVE_SLOT: &str = "quicksave";
/// Template identifier embedded in deterministic hashes and replay metadata.
pub const TEMPLATE_KIND: &str = "{template_str}";
/// Deterministic seed used by the out-of-the-box `.replay` smoke test.
pub const SMOKE_REPLAY_SEED: u64 = 0x{SMOKE_REPLAY_SEED:016x};
/// Fixed tick rate (Hz) for headless simulation and replay recording.
pub const FIXED_TICK_HZ: u32 = {STARTER_TICK_HZ};
/// Default tick count for the smoke `.replay` regression fixture.
pub const SMOKE_REPLAY_TICKS: u64 = {SMOKE_REPLAY_TICKS};
/// Checkpoint interval (ticks) for deterministic `.replay` verification.
pub const SMOKE_REPLAY_CHECKPOINT_INTERVAL: u64 = {SMOKE_REPLAY_CHECKPOINT_INTERVAL};

/// Minimal deterministic gameplay state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameState {{
    pub tick: u64,
    pub player_x_mm: i64,
    pub player_y_mm: i64,
    pub score: u64,
}}

impl Default for GameState {{
    fn default() -> Self {{
        Self {{
            tick: 0,
            player_x_mm: 0,
            player_y_mm: 0,
            score: 0,
        }}
    }}
}}

#[must_use]
fn starter_player_transform(state: &GameState) -> Transform {{
    Transform::from_translation(Vec3::new(
        (state.player_x_mm as f32) * 0.001,
        (state.player_y_mm as f32) * 0.001,
        state.score as f32,
    ))
}}

#[must_use]
fn build_starter_engine_app(seed: u64) -> EngineApp {{
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(
        1.0 / (FIXED_TICK_HZ as f32),
        0.25,
    ));
    app.insert_resource(DeterministicRng::new(seed));
    app
}}

impl GameState {{
    /// Advances simulation by one fixed tick under deterministic integer kinematics.
    pub fn step(&mut self, move_right: bool) {{
        self.tick = self.tick.saturating_add(1);
        if move_right {{
            self.player_x_mm = self.player_x_mm.saturating_add(125);
            self.score = self.score.saturating_add(10);
        }}
    }}

    /// Computes the engine's canonical 6-layer [`LayeredWorldHash`] via
    /// [`unbound_engine::assembly::compute_layered_world_hash`].
    #[must_use]
    pub fn layered_world_hash(&self) -> LayeredWorldHash {{
        let mut app = build_starter_engine_app(SMOKE_REPLAY_SEED);
        let _player = app.world_mut().spawn((starter_player_transform(self),));
        if self.tick > 0 {{
            app.step_fixed_ticks(u32::try_from(self.tick).unwrap_or(u32::MAX));
        }}
        compute_layered_world_hash(&app)
    }}

    /// Encodes state into a compact deterministic RON byte payload for save slots.
    #[must_use]
    pub fn to_save_bytes(&self) -> Vec<u8> {{
        format!(
            "(tick: {{}}, player_x_mm: {{}}, player_y_mm: {{}}, score: {{}})\n",
            self.tick, self.player_x_mm, self.player_y_mm, self.score
        )
        .into_bytes()
    }}

    /// Decodes state from RON bytes produced by [`Self::to_save_bytes`].
    pub fn from_save_bytes(bytes: &[u8]) -> Result<Self, String> {{
        let text = std::str::from_utf8(bytes)
            .map_err(|err| format!("save payload is not valid UTF-8: {{err}}"))?;
        let trimmed = text.trim();
        let inner = trimmed
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .ok_or_else(|| format!("invalid RON save payload: `{{trimmed}}`"))?;
        let mut tick = None;
        let mut player_x_mm = None;
        let mut player_y_mm = None;
        let mut score = None;
        for part in inner.split(',') {{
            let part = part.trim();
            if part.is_empty() {{
                continue;
            }}
            let (key, val) = part
                .split_once(':')
                .ok_or_else(|| format!("malformed save field: `{{part}}`"))?;
            let key = key.trim();
            let val = val.trim();
            match key {{
                "tick" => {{
                    tick = Some(
                        val.parse::<u64>()
                            .map_err(|err| format!("invalid tick `{{val}}`: {{err}}"))?,
                    );
                }}
                "player_x_mm" => {{
                    player_x_mm = Some(
                        val.parse::<i64>()
                            .map_err(|err| format!("invalid player_x_mm `{{val}}`: {{err}}"))?,
                    );
                }}
                "player_y_mm" => {{
                    player_y_mm = Some(
                        val.parse::<i64>()
                            .map_err(|err| format!("invalid player_y_mm `{{val}}`: {{err}}"))?,
                    );
                }}
                "score" => {{
                    score = Some(
                        val.parse::<u64>()
                            .map_err(|err| format!("invalid score `{{val}}`: {{err}}"))?,
                    );
                }}
                other => return Err(format!("unknown save field `{{other}}`")),
            }}
        }}
        Ok(Self {{
            tick: tick.ok_or_else(|| String::from("missing `tick` field"))?,
            player_x_mm: player_x_mm.ok_or_else(|| String::from("missing `player_x_mm` field"))?,
            player_y_mm: player_y_mm.ok_or_else(|| String::from("missing `player_y_mm` field"))?,
            score: score.ok_or_else(|| String::from("missing `score` field"))?,
        }})
    }}
}}

/// Opens the project `assets/` directory in dev hot-reload mode.
pub fn open_hot_reload_assets(project_root: &Path) -> Result<AssetServer, AssetError> {{
    AssetServer::from_dev_dir(project_root.join(HOT_RELOAD_ASSETS_DIR), ScanOptions::default())
}}

/// Writes a minimal atomic save checkpoint (with `.bak` backup) into `saves_dir`.
pub fn save_checkpoint(
    saves_dir: &Path,
    slot: &str,
    state: &GameState,
) -> Result<(), PersistError> {{
    let store = SaveSlotStore::new(saves_dir);
    let preview = SlotPreview {{
        label: slot.to_owned(),
        playtime_ticks: state.tick,
        ..SlotPreview::default()
    }};
    let envelope = encode_envelope(
        1,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
        &preview,
        &state.to_save_bytes(),
    )?;
    store.write_atomic(slot, &envelope)
}}

/// Loads a minimal save checkpoint from `saves_dir`, falling back to `.bak` if primary is absent or corrupt.
pub fn load_checkpoint(saves_dir: &Path, slot: &str) -> Result<GameState, String> {{
    let store = SaveSlotStore::new(saves_dir);
    let primary = store.primary_path(slot).map_err(|err| err.to_string())?;
    let primary_err = match fs::read(&primary)
        .map_err(|err| err.to_string())
        .and_then(|raw| decode_envelope(&raw).map_err(|err| err.to_string()))
        .and_then(|(_header, payload)| GameState::from_save_bytes(&payload))
    {{
        Ok(state) => return Ok(state),
        Err(err) => err,
    }};
    let backup = store.backup_path(slot).map_err(|err| err.to_string())?;
    let raw = fs::read(&backup).map_err(|backup_err| {{
        format!(
            "failed to read save slot `{{slot}}` (primary: {{primary_err}}; backup: {{backup_err}})"
        )
    }})?;
    let (_header, payload) = decode_envelope(&raw).map_err(|err| {{
        format!(
            "failed to decode backup save slot `{{slot}}` (primary: {{primary_err}}; backup: {{err}})"
        )
    }})?;
    GameState::from_save_bytes(&payload)
}}

/// Runs a pure-CPU headless simulation and returns a deterministic v2 [`ReplayFile`].
pub fn run_headless_replay(seed: u64, total_ticks: u64) -> Result<ReplayFile, InputError> {{
    let mut state = GameState::default();
    let mut app = build_starter_engine_app(seed);
    let player = app.world_mut().spawn((starter_player_transform(&state),));
    let initial_hash = compute_layered_world_hash(&app);
    let header = ReplayHeader::new_layered(
        seed,
        env!("CARGO_PKG_VERSION"),
        "{project_name}",
        FIXED_TICK_HZ,
        initial_hash,
        SMOKE_REPLAY_CHECKPOINT_INTERVAL,
    );
    let mut recorder = ReplayRecorder::new(header);
    let move_right_action = ActionId::from_name("move_right");

    for tick in 0..total_ticks {{
        let pressed = (10..40).contains(&tick);
        if tick == 10 || tick == 40 {{
            let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
            snap.actions.insert(
                move_right_action,
                ActionValue::Digital(DigitalState {{
                    pressed,
                    just_pressed: tick == 10,
                    just_released: tick == 40,
                }}),
            );
            recorder.record_tick(&snap)?;
        }}
        state.step(pressed);
        if let Ok(mut transform) = app.world_mut().get_mut::<Transform>(player) {{
            *transform = starter_player_transform(&state);
        }}
        app.step_fixed_ticks(1);
        let next_tick = tick + 1;
        if next_tick < total_ticks && next_tick % SMOKE_REPLAY_CHECKPOINT_INTERVAL == 0 {{
            recorder.record_layered_checkpoint(next_tick, compute_layered_world_hash(&app))?;
        }}
    }}

    let final_tick = total_ticks.saturating_sub(1);
    recorder.finish_layered(final_tick, compute_layered_world_hash(&app))
}}
"#
    )
}

fn build_starter_main_rs(project_name: &str, crate_ident: &str) -> String {
    format!(
        r#"//! Minimal desktop entry point wired to `unbound_engine::prelude::run_game`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use {crate_ident}::{{
    DEFAULT_SAVE_SLOT, FIXED_TICK_HZ, GameState, HOT_RELOAD_ASSETS_DIR, SMOKE_REPLAY_SEED,
    SMOKE_REPLAY_TICKS, load_checkpoint, open_hot_reload_assets, save_checkpoint,
}};
use unbound_engine::assembly::compute_layered_world_hash;
use unbound_engine::core::{{
    DeterministicRng, EngineApp, FixedTimestepClock, SimPerfRecorder, Transform, Vec3, hash_to_hex,
}};
use unbound_engine::app::Edges;
use unbound_engine::app::prelude::{{Align, Justify, TextStyle}};
use unbound_engine::assets::AssetServer;
use unbound_engine::prelude::{{
    AppContext, AppEvent, AppKey, Application, Dim, DirtyFlags, EventOutcome, GameWindowConfig,
    RawNodeDesc, ViewBuilder, run_game,
}};

const HUD_ROOT_KEY: u64 = 0x7374_6172_7465_0001;
const HUD_CARD_KEY: u64 = 0x7374_6172_7465_0002;
const HUD_TITLE_KEY: u64 = 0x7374_6172_7465_0003;
const HUD_METRICS_KEY: u64 = 0x7374_6172_7465_0004;
const HUD_POSITION_KEY: u64 = 0x7374_6172_7465_0005;
const HUD_DEBUG_KEY: u64 = 0x7374_6172_7465_0006;
const HUD_CONTROLS_KEY: u64 = 0x7374_6172_7465_0007;
const HUD_STATUS_KEY: u64 = 0x7374_6172_7465_0008;

struct StarterGameApp {{
    assets: Option<AssetServer>,
    saves_dir: PathBuf,
    debug_overlay: bool,
    status_message: String,
}}

impl StarterGameApp {{
    fn new(debug_overlay: bool) -> Self {{
        let project_root = PathBuf::from(".");
        let assets = match open_hot_reload_assets(&project_root) {{
            Ok(server) => Some(server),
            Err(err) => {{
                eprintln!(
                    "[{project_name}] failed to initialize hot-reload assets (`{{HOT_RELOAD_ASSETS_DIR}}`): {{err}}"
                );
                None
            }}
        }};
        Self {{
            assets,
            saves_dir: project_root.join(".saves"),
            debug_overlay,
            status_message: String::from("Ready"),
        }}
    }}
}}

impl Application for StarterGameApp {{
    type State = GameState;

    fn init(&mut self, ctx: &mut AppContext) -> Self::State {{
        if self.debug_overlay {{
            ctx.set_performance_monitor_visible(true);
        }}
        if self.assets.is_none() {{
            eprintln!(
                "[{project_name}] continuing without hot-reload asset server; check `{{HOT_RELOAD_ASSETS_DIR}}/` or run `unbound-engine-hub doctor`"
            );
        }}
        match load_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT) {{
            Ok(loaded) => {{
                self.status_message = format!("Loaded save slot `{{DEFAULT_SAVE_SLOT}}`");
                loaded
            }}
            Err(err) => {{
                eprintln!(
                    "[{project_name}] starting with fresh state (slot `{{DEFAULT_SAVE_SLOT}}` not loaded: {{err}})"
                );
                GameState::default()
            }}
        }}
    }}

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        _ctx: &mut AppContext,
    ) -> EventOutcome {{
        let mut dirty = DirtyFlags::NONE;
        if let AppEvent::Key {{
            key,
            pressed: true,
            ..
        }} = event
        {{
            match key {{
                AppKey::Character('d' | 'D') | AppKey::Right => {{
                    state.step(true);
                    self.status_message = format!("Stepped to tick {{}}", state.tick);
                    dirty |= DirtyFlags::LAYOUT | DirtyFlags::PAINT;
                }}
                AppKey::F(5) => {{
                    match save_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT, state) {{
                        Ok(()) => {{
                            self.status_message = format!(
                                "Saved slot `{{DEFAULT_SAVE_SLOT}}` at tick {{}}",
                                state.tick
                            );
                        }}
                        Err(err) => {{
                            self.status_message = format!("Save failed: {{err}}");
                            eprintln!(
                                "[{project_name}] failed to save slot `{{DEFAULT_SAVE_SLOT}}`: {{err}}"
                            );
                        }}
                    }}
                    dirty |= DirtyFlags::LAYOUT | DirtyFlags::PAINT;
                }}
                AppKey::F(9) => match load_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT) {{
                    Ok(loaded) => {{
                        *state = loaded;
                        self.status_message = format!(
                            "Loaded slot `{{DEFAULT_SAVE_SLOT}}` at tick {{}}",
                            state.tick
                        );
                        dirty |= DirtyFlags::LAYOUT | DirtyFlags::PAINT;
                    }}
                    Err(err) => {{
                        self.status_message = format!("Load failed: {{err}}");
                        eprintln!(
                            "[{project_name}] failed to load slot `{{DEFAULT_SAVE_SLOT}}`: {{err}}"
                        );
                        dirty |= DirtyFlags::LAYOUT | DirtyFlags::PAINT;
                    }}
                }},
                _ => {{}}
            }}
        }}
        EventOutcome::new(dirty)
    }}

    fn view(&mut self, state: &Self::State, view: &mut ViewBuilder<'_>) {{
        let metrics_line = format!("Tick: {{}}   Score: {{}}", state.tick, state.score);
        let position_line = format!(
            "Position: ({{:.3}}m, {{:.3}}m)",
            (state.player_x_mm as f32) * 0.001,
            (state.player_y_mm as f32) * 0.001
        );
        let debug_line = if self.debug_overlay {{
            "Debug Overlay: ON (UNBOUND_DEBUG_OVERLAY=1)"
        }} else {{
            "Debug Overlay: OFF (set UNBOUND_DEBUG_OVERLAY=1 to enable)"
        }};
        let controls_line =
            "Controls: [D / Right] Step +10 Score   [F5] Quick Save   [F9] Quick Load";
        let status_line = format!("Status: {{}}", self.status_message);

        let root_desc = RawNodeDesc::container()
            .width(Dim::percent(100.0))
            .height(Dim::percent(100.0))
            .column()
            .align(Align::Center)
            .justify(Justify::Center)
            .padding(Edges::all(24.0))
            .fill_rgba([16, 20, 28, 255]);

        let card_border = if self.debug_overlay {{
            [34, 197, 94, 200]
        }} else {{
            [148, 163, 184, 96]
        }};
        let card_desc = RawNodeDesc::container()
            .width(Dim::px(580.0))
            .column()
            .gap(12.0)
            .padding(Edges::all(24.0))
            .fill_rgba([24, 30, 42, 245])
            .border_rgba(card_border, 1.5)
            .radius(12.0);

        let title_style = TextStyle {{
            font_size: 22.0,
            weight: 700,
            ..TextStyle::default()
        }};
        let metric_style = TextStyle {{
            font_size: 16.0,
            weight: 600,
            ..TextStyle::default()
        }};
        let hint_style = TextStyle {{
            font_size: 13.0,
            weight: 500,
            ..TextStyle::default()
        }};

        view.container(HUD_ROOT_KEY, root_desc, |root| {{
            root.container(HUD_CARD_KEY, card_desc, |card| {{
                let _ = card.text(HUD_TITLE_KEY, "{project_name}", title_style);
                let _ = card.text(HUD_METRICS_KEY, &metrics_line, metric_style.clone());
                let _ = card.text(HUD_POSITION_KEY, &position_line, metric_style);
                let _ = card.text(HUD_DEBUG_KEY, debug_line, hint_style.clone());
                let _ = card.text(HUD_CONTROLS_KEY, controls_line, hint_style.clone());
                let _ = card.text(HUD_STATUS_KEY, &status_line, hint_style);
            }});
        }});
    }}
}}

const RUNNER_CONTRACT_VERSION: u64 = 1;

struct ContractRunArgs {{
    scenario: String,
    seed: u64,
    ticks: u64,
    tick_hz: u32,
    entities: usize,
}}

fn parse_runner_contract_args(args: &[String]) -> Result<Option<ContractRunArgs>, String> {{
    let mut contract_version: Option<u64> = None;
    let mut scenario = String::from("{project_name}");
    let mut seed = SMOKE_REPLAY_SEED;
    let mut ticks = SMOKE_REPLAY_TICKS;
    let mut tick_hz = FIXED_TICK_HZ;
    let mut entities = 1_usize;

    let mut idx = 0;
    while idx < args.len() {{
        let arg = args[idx].as_str();
        let next_val = |flag: &str, i: usize| -> Result<&str, String> {{
            args.get(i + 1)
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for `{{flag}}`"))
        }};
        match arg {{
            "--contract-version" => {{
                let raw = next_val(arg, idx)?;
                contract_version = Some(
                    raw.parse::<u64>()
                        .map_err(|err| format!("invalid `--contract-version` `{{raw}}`: {{err}}"))?,
                );
                idx += 2;
            }}
            "--scenario" => {{
                scenario = next_val(arg, idx)?.to_owned();
                idx += 2;
            }}
            "--seed" => {{
                let raw = next_val(arg, idx)?;
                seed = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid `--seed` `{{raw}}`: {{err}}"))?;
                idx += 2;
            }}
            "--ticks" => {{
                let raw = next_val(arg, idx)?;
                ticks = raw
                    .parse::<u64>()
                    .map_err(|err| format!("invalid `--ticks` `{{raw}}`: {{err}}"))?;
                idx += 2;
            }}
            "--tick-hz" => {{
                let raw = next_val(arg, idx)?;
                tick_hz = raw
                    .parse::<u32>()
                    .map_err(|err| format!("invalid `--tick-hz` `{{raw}}`: {{err}}"))?;
                if tick_hz == 0 {{
                    return Err(String::from("`--tick-hz` must be greater than 0"));
                }}
                idx += 2;
            }}
            "--entities" => {{
                let raw = next_val(arg, idx)?;
                entities = raw
                    .parse::<usize>()
                    .map_err(|err| format!("invalid `--entities` `{{raw}}`: {{err}}"))?;
                idx += 2;
            }}
            other => {{
                if let Some(raw) = other.strip_prefix("--contract-version=") {{
                    contract_version = Some(
                        raw.parse::<u64>()
                            .map_err(|err| format!("invalid `--contract-version` `{{raw}}`: {{err}}"))?,
                    );
                }} else if let Some(raw) = other.strip_prefix("--scenario=") {{
                    scenario = raw.to_owned();
                }} else if let Some(raw) = other.strip_prefix("--seed=") {{
                    seed = raw
                        .parse::<u64>()
                        .map_err(|err| format!("invalid `--seed` `{{raw}}`: {{err}}"))?;
                }} else if let Some(raw) = other.strip_prefix("--ticks=") {{
                    ticks = raw
                        .parse::<u64>()
                        .map_err(|err| format!("invalid `--ticks` `{{raw}}`: {{err}}"))?;
                }} else if let Some(raw) = other.strip_prefix("--tick-hz=") {{
                    tick_hz = raw
                        .parse::<u32>()
                        .map_err(|err| format!("invalid `--tick-hz` `{{raw}}`: {{err}}"))?;
                    if tick_hz == 0 {{
                        return Err(String::from("`--tick-hz` must be greater than 0"));
                    }}
                }} else if let Some(raw) = other.strip_prefix("--entities=") {{
                    entities = raw
                        .parse::<usize>()
                        .map_err(|err| format!("invalid `--entities` `{{raw}}`: {{err}}"))?;
                }} else {{
                    return Err(format!("unknown CLI argument `{{other}}`"));
                }}
                idx += 1;
            }}
        }}
    }}

    let Some(version) = contract_version else {{
        return Ok(None);
    }};
    if version != RUNNER_CONTRACT_VERSION {{
        return Err(format!(
            "unsupported Runner Contract version {{version}} (expected {{RUNNER_CONTRACT_VERSION}})"
        ));
    }}
    Ok(Some(ContractRunArgs {{
        scenario,
        seed,
        ticks,
        tick_hz,
        entities,
    }}))
}}

fn escape_json_str(raw: &str) -> String {{
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {{
        match ch {{
            '"' => out.push_str("\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }}
    }}
    out
}}

fn run_headless_contract_v1(args: &ContractRunArgs) -> String {{
    let wall_start = Instant::now();
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(
        1.0 / (args.tick_hz.max(1) as f32),
        0.25,
    ));
    app.insert_resource(DeterministicRng::new(args.seed));

    let entity_count = args.entities.max(1);
    let mut state = GameState::default();
    let mut spawned = Vec::with_capacity(entity_count);
    for idx in 0..entity_count {{
        let tf = Transform::from_translation(Vec3::new((idx as f32) * 0.25, 0.0, 0.0));
        spawned.push(app.world_mut().spawn((tf,)));
    }}

    let mut perf = SimPerfRecorder::with_capacity(usize::try_from(args.ticks).unwrap_or(1024).min(4096));
    for tick in 0..args.ticks {{
        let tick_start = Instant::now();
        let move_right = (tick % 60) < 30;
        state.step(move_right);
        if let Some(&player) = spawned.first()
            && let Ok(mut tf) = app.world_mut().get_mut::<Transform>(player)
        {{
            *tf = Transform::from_translation(Vec3::new(
                (state.player_x_mm as f32) * 0.001,
                (state.player_y_mm as f32) * 0.001,
                state.score as f32,
            ));
        }}
        app.step_fixed_ticks(1);
        let step_us = u64::try_from(tick_start.elapsed().as_micros()).unwrap_or(u64::MAX);
        perf.record_sample_us(step_us);
    }}

    let layered = compute_layered_world_hash(&app);
    let pct = perf.percentiles();
    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);
    format!(
        "{{\"contract_version\":{{}},\"scenario\":\"{{}}\",\"seed\":{{}},\"total_ticks\":{{}},\"survived_ticks\":{{}},\"won\":true,\"assertion_failed\":null,\"final_layered_hash\":{{\"ecs\":\"{{}}\",\"physics\":\"{{}}\",\"nav\":\"{{}}\",\"input\":\"{{}}\",\"rng_clock\":\"{{}}\",\"animation\":\"{{}}\"}},\"final_world_hash_hex\":\"{{}}\",\"p50_us\":{{}},\"p95_us\":{{}},\"p99_us\":{{}},\"max_us\":{{}},\"wall_elapsed_us\":{{}}}}",
        RUNNER_CONTRACT_VERSION,
        escape_json_str(&args.scenario),
        args.seed,
        args.ticks,
        args.ticks,
        hash_to_hex(&layered.ecs_hash),
        hash_to_hex(&layered.physics_hash),
        hash_to_hex(&layered.nav_hash),
        hash_to_hex(&layered.input_hash),
        hash_to_hex(&layered.rng_clock_hash),
        hash_to_hex(&layered.animation_hash),
        hash_to_hex(&layered.world_hash),
        pct.p50_us,
        pct.p95_us,
        pct.p99_us,
        pct.max_us,
        wall_elapsed_us,
    )
}}

fn main() -> ExitCode {{
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    if !cli_args.is_empty() {{
        match parse_runner_contract_args(&cli_args) {{
            Ok(Some(contract_args)) => {{
                println!("{{}}", run_headless_contract_v1(&contract_args));
                return ExitCode::SUCCESS;
            }}
            Ok(None) => {{}}
            Err(err) => {{
                eprintln!("[{project_name}] invalid CLI arguments: {{err}}");
                return ExitCode::FAILURE;
            }}
        }}
    }}

    let config = match GameWindowConfig::new("{project_name}").with_debug_overlay_from_env() {{
        Ok(config) => config,
        Err(err) => {{
            eprintln!("[{project_name}] invalid UNBOUND_DEBUG_OVERLAY: {{err}}");
            return ExitCode::FAILURE;
        }}
    }};
    let debug_overlay = config.debug_tools;
    match run_game(StarterGameApp::new(debug_overlay), config) {{
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {{
            eprintln!("[{project_name}] window execution failed: {{err}}");
            ExitCode::FAILURE
        }}
    }}
}}
"#
    )
}

fn build_starter_replay_test_rs(crate_ident: &str) -> String {
    format!(
        r#"//! Out-of-the-box headless `.replay` deterministic regression & save/load smoke test.

use std::fs;
use std::path::Path;

use {crate_ident}::{{
    DEFAULT_SAVE_SLOT, GameState, SMOKE_REPLAY_SEED, SMOKE_REPLAY_TICKS, load_checkpoint,
    run_headless_replay, save_checkpoint,
}};
use unbound_engine::input::ReplayFile;

#[test]
fn headless_replay_matches_golden_fixture_deterministically() {{
    let run_a = run_headless_replay(SMOKE_REPLAY_SEED, SMOKE_REPLAY_TICKS)
        .expect("first headless replay run must succeed");
    let run_b = run_headless_replay(SMOKE_REPLAY_SEED, SMOKE_REPLAY_TICKS)
        .expect("second headless replay run must succeed");

    assert_eq!(
        run_a.to_bytes(),
        run_b.to_bytes(),
        "two headless replay runs with the same seed must be byte-for-byte identical"
    );

    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("replays/smoke.replay");
    let fixture_bytes = fs::read(&fixture_path).expect("replays/smoke.replay must exist");
    let golden = ReplayFile::from_bytes(&fixture_bytes).expect("decode golden smoke.replay");

    assert_eq!(run_a.final_tick, golden.final_tick);
    assert_eq!(run_a.final_layered_hash, golden.final_layered_hash);
}}

#[test]
fn minimal_save_and_load_checkpoint_roundtrips_state() {{
    let saves_dir = std::env::temp_dir().join(format!(
        "{crate_ident}_save_smoke_{{}}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&saves_dir);

    let mut expected = GameState::default();
    expected.step(true);
    expected.step(true);

    save_checkpoint(&saves_dir, DEFAULT_SAVE_SLOT, &expected).expect("save checkpoint");
    let loaded = load_checkpoint(&saves_dir, DEFAULT_SAVE_SLOT).expect("load checkpoint");
    assert_eq!(loaded, expected);

    let _ = fs::remove_dir_all(&saves_dir);
}}
"#
    )
}

fn starter_player_transform(player_x_mm: i64, player_y_mm: i64, score: u64) -> Transform {
    Transform::from_translation(Vec3::new(
        (player_x_mm as f32) * 0.001,
        (player_y_mm as f32) * 0.001,
        score as f32,
    ))
}

/// Computes the exact same 6-layer [`LayeredWorldHash`] as
/// `unbound_engine::assembly::compute_layered_world_hash` for a minimal starter [`EngineApp`]
/// containing only core ECS + `DeterministicRng` + `FixedTimestepClock` (no physics/nav/input/render/animation).
fn compute_starter_app_layered_hash(app: &EngineApp) -> LayeredWorldHash {
    let mut ecs_hasher = Blake3Hasher::new();
    ecs_hasher.write_u64(app.tick());
    ecs_hasher.write_u64(app.frame_count());

    let world = app.world();
    let entities = world.entities_sorted();
    ecs_hasher.write_u64(entities.len() as u64);

    for &entity in &entities {
        ecs_hasher.write_u64(entity.to_bits().get());

        if let Ok(transform) = world.get::<Transform>(entity) {
            ecs_hasher.write_bool(true);
            ecs_hasher.write_transform(&transform);
        } else {
            ecs_hasher.write_bool(false);
        }

        if let Ok(prev) = world.get::<PreviousTransform>(entity) {
            ecs_hasher.write_bool(true);
            ecs_hasher.write_transform(&prev.0);
        } else {
            ecs_hasher.write_bool(false);
        }

        if let Ok(global) = world.get::<GlobalTransform>(entity) {
            ecs_hasher.write_bool(true);
            for value in global.matrix().to_cols_array() {
                ecs_hasher.write_f32(value);
            }
        } else {
            ecs_hasher.write_bool(false);
        }

        if let Ok(flags) = world.get::<EntityFlags>(entity) {
            ecs_hasher.write_bool(true);
            ecs_hasher.write_u64(flags.bits());
        } else {
            ecs_hasher.write_bool(false);
        }

        if let Ok(parent) = world.get::<Parent>(entity) {
            ecs_hasher.write_bool(true);
            ecs_hasher.write_u64(parent.entity().to_bits().get());
        } else {
            ecs_hasher.write_bool(false);
        }

        if let Ok(children) = world.get::<Children>(entity) {
            ecs_hasher.write_bool(true);
            ecs_hasher.write_u64(children.as_slice().len() as u64);
            for child in children.as_slice() {
                ecs_hasher.write_u64(child.to_bits().get());
            }
        } else {
            ecs_hasher.write_bool(false);
        }

        // Starter EngineApp has no KccState component.
        ecs_hasher.write_bool(false);
    }

    let ecs_hash = ecs_hasher.finalize();

    let fallback_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&fallback_rng);
    let rng_clock_hash = hash_rng_clock(rng, app.clock());

    // Matches `assembly::compute_animation_layer_hash` when no animation/tween entities exist.
    let mut anim_det = DeterministicHasher::new();
    anim_det.write_u64(0);
    anim_det.write_u64(0);
    let mut anim_blake = Blake3Hasher::new();
    anim_blake.write_u64(anim_det.finish());
    let animation_hash = anim_blake.finalize();

    LayeredWorldHash::from_layers(
        ecs_hash,
        [0; 32],
        [0; 32],
        [0; 32],
        rng_clock_hash,
        animation_hash,
    )
}

fn build_starter_smoke_replay(
    project_name: &str,
    _template: ScaffoldTemplate,
    target_display: &str,
) -> Result<Vec<u8>, ScaffoldFailure> {
    let mut player_x_mm: i64 = 0;
    let player_y_mm: i64 = 0;
    let mut score: u64 = 0;

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(
        1.0 / (STARTER_TICK_HZ as f32),
        0.25,
    ));
    app.insert_resource(DeterministicRng::new(SMOKE_REPLAY_SEED));
    let player = app
        .world_mut()
        .spawn((starter_player_transform(player_x_mm, player_y_mm, score),));

    let initial_hash = compute_starter_app_layered_hash(&app);
    let header = ReplayHeader::new_layered(
        SMOKE_REPLAY_SEED,
        "0.1.0",
        project_name,
        STARTER_TICK_HZ,
        initial_hash,
        SMOKE_REPLAY_CHECKPOINT_INTERVAL,
    );
    let mut recorder = ReplayRecorder::new(header);
    let move_right_action = ActionId::from_name("move_right");

    for tick in 0..SMOKE_REPLAY_TICKS {
        let pressed = (10..40).contains(&tick);
        if tick == 10 || tick == 40 {
            let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
            snap.actions.insert(
                move_right_action,
                ActionValue::Digital(DigitalState {
                    pressed,
                    just_pressed: tick == 10,
                    just_released: tick == 40,
                }),
            );
            recorder
                .record_tick(&snap)
                .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
        }
        if pressed {
            player_x_mm = player_x_mm.saturating_add(125);
            score = score.saturating_add(10);
        }
        if let Ok(mut transform) = app.world_mut().get_mut::<Transform>(player) {
            *transform = starter_player_transform(player_x_mm, player_y_mm, score);
        }
        app.step_fixed_ticks(1);
        let next_tick = tick + 1;
        if next_tick < SMOKE_REPLAY_TICKS && next_tick % SMOKE_REPLAY_CHECKPOINT_INTERVAL == 0 {
            let cp_hash = compute_starter_app_layered_hash(&app);
            recorder
                .record_layered_checkpoint(next_tick, cp_hash)
                .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
        }
    }

    let final_hash = compute_starter_app_layered_hash(&app);
    let replay = recorder
        .finish_layered(SMOKE_REPLAY_TICKS.saturating_sub(1), final_hash)
        .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
    Ok(replay.to_bytes())
}

fn insert_asset_with_meta(
    files: &mut BTreeMap<String, Vec<u8>>,
    asset_rel: &str,
    payload: Vec<u8>,
    target_display: &str,
) -> Result<(), ScaffoldFailure> {
    let meta = AssetMeta::deterministic_for_path(asset_rel)
        .to_ron_pretty()
        .map_err(|err| serialize_failure(target_display, &err.to_string()))?;

    let project_asset_rel = format!("assets/{asset_rel}");
    let project_meta_rel = normalize_display_path(&meta_path_for(Path::new(&project_asset_rel)));
    files.insert(project_asset_rel, payload);
    files.insert(project_meta_rel, meta.into_bytes());
    Ok(())
}

fn write_scaffold_files(
    target_dir: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    target_display: &str,
) -> Result<(), ScaffoldFailure> {
    fs::create_dir_all(target_dir).map_err(|err| ScaffoldFailure {
        code: "IO_ERROR",
        target: target_display.to_owned(),
        message: format!("failed to create target directory: {err}"),
    })?;

    for (rel_path, bytes) in files {
        let full_path = target_dir.join(rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent).map_err(|err| ScaffoldFailure {
                code: "IO_ERROR",
                target: target_display.to_owned(),
                message: format!("failed to create directory for `{rel_path}`: {err}"),
            })?;
        }
        fs::write(&full_path, bytes).map_err(|err| ScaffoldFailure {
            code: "IO_ERROR",
            target: target_display.to_owned(),
            message: format!("failed to write `{rel_path}`: {err}"),
        })?;
    }

    Ok(())
}

fn serialize_failure(target_display: &str, message: &str) -> ScaffoldFailure {
    ScaffoldFailure {
        code: "IO_ERROR",
        target: target_display.to_owned(),
        message: format!("failed to serialize scaffold asset: {message}"),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use unbound_engine_input::ReplayFile;

    use super::{
        SMOKE_REPLAY_SEED, SMOKE_REPLAY_TICKS, STARTER_CARGO_CONFIG_TOML,
        STARTER_RUST_TOOLCHAIN_TOML, STARTER_TICK_HZ, ScaffoldOptions, ScaffoldTemplate,
        build_starter_smoke_replay, rust_crate_ident, scaffold_project,
    };

    #[test]
    fn rust_crate_ident_normalizes_hyphens_and_leading_digits() {
        assert_eq!(rust_crate_ident("my-first-game"), "my_first_game");
        assert_eq!(rust_crate_ident("2d-arena"), "game_2d_arena");
        assert_eq!(rust_crate_ident("clean_name"), "clean_name");
    }

    #[test]
    fn generated_smoke_replay_decodes_cleanly_and_is_deterministic() {
        let bytes_a = build_starter_smoke_replay("demo", ScaffoldTemplate::Minimal, "demo")
            .expect("generate smoke replay a");
        let bytes_b = build_starter_smoke_replay("demo", ScaffoldTemplate::Minimal, "demo")
            .expect("generate smoke replay b");
        assert_eq!(bytes_a, bytes_b);

        let replay = ReplayFile::from_bytes(&bytes_a).expect("decode smoke replay");
        assert_eq!(replay.header.seed, SMOKE_REPLAY_SEED);
        assert_eq!(replay.header.tick_hz, STARTER_TICK_HZ);
        assert_eq!(replay.final_tick, SMOKE_REPLAY_TICKS - 1);
        assert_eq!(replay.checkpoints.len(), 1);
        assert!(replay.final_layered_hash.is_some());
    }

    #[test]
    fn scaffold_generates_valid_rust_toolchain_toml() {
        let base = std::env::temp_dir().join(format!(
            "unbound_engine_hub_scaffold_toolchain_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dry_target = base.join("dry-game");
        let dry_options = ScaffoldOptions {
            project_name: Some(String::from("dry-game")),
            template: ScaffoldTemplate::Minimal,
            engine_path: None,
            dry_run: true,
        };
        let dry_report = scaffold_project(&dry_target, &dry_options).expect("dry-run scaffold");
        assert!(
            dry_report
                .created_files
                .iter()
                .any(|rel| rel == "rust-toolchain.toml")
        );
        assert!(!dry_target.join("rust-toolchain.toml").exists());

        let live_target = base.join("live-game");
        let live_options = ScaffoldOptions {
            project_name: Some(String::from("live-game")),
            template: ScaffoldTemplate::Minimal,
            engine_path: None,
            dry_run: false,
        };
        let live_report = scaffold_project(&live_target, &live_options).expect("live scaffold");
        assert!(
            live_report
                .created_files
                .iter()
                .any(|rel| rel == "rust-toolchain.toml")
        );

        let toolchain_path = live_target.join("rust-toolchain.toml");
        assert!(toolchain_path.is_file());
        let content = fs::read_to_string(&toolchain_path).expect("read rust-toolchain.toml");
        assert_eq!(content, STARTER_RUST_TOOLCHAIN_TOML);
        assert!(content.contains("[toolchain]"));
        assert!(content.contains("channel = \"nightly\""));
        assert!(content.contains("components = [\"rustfmt\", \"clippy\"]"));
        assert!(content.contains("profile = \"minimal\""));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scaffold_generates_windows_msvc_stack_cargo_config_toml() {
        let base = std::env::temp_dir().join(format!(
            "unbound_engine_hub_scaffold_cargo_config_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let dry_target = base.join("dry-game");
        let dry_options = ScaffoldOptions {
            project_name: Some(String::from("dry-game")),
            template: ScaffoldTemplate::Minimal,
            engine_path: None,
            dry_run: true,
        };
        let dry_report = scaffold_project(&dry_target, &dry_options).expect("dry-run scaffold");
        assert!(
            dry_report
                .created_files
                .iter()
                .any(|rel| rel == ".cargo/config.toml")
        );
        assert!(!dry_target.join(".cargo/config.toml").exists());

        let live_target = base.join("live-game");
        let live_options = ScaffoldOptions {
            project_name: Some(String::from("live-game")),
            template: ScaffoldTemplate::Minimal,
            engine_path: None,
            dry_run: false,
        };
        let live_report = scaffold_project(&live_target, &live_options).expect("live scaffold");
        assert!(
            live_report
                .created_files
                .iter()
                .any(|rel| rel == ".cargo/config.toml")
        );

        let cargo_config_path = live_target.join(".cargo/config.toml");
        assert!(cargo_config_path.is_file());
        let content = fs::read_to_string(&cargo_config_path).expect("read .cargo/config.toml");
        assert_eq!(content, STARTER_CARGO_CONFIG_TOML);
        assert!(content.contains("[target.'cfg(all(windows, target_env = \"msvc\"))']"));
        assert!(content.contains("/STACK:8388608"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scaffold_engine_path_option_writes_local_path_dependency_and_rejects_invalid_values() {
        let base = std::env::temp_dir().join(format!(
            "unbound_engine_hub_scaffold_engine_path_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);

        let local_target = base.join("offline-game");
        let local_options = ScaffoldOptions {
            project_name: Some(String::from("offline-game")),
            template: ScaffoldTemplate::Minimal,
            engine_path: Some(String::from("..\\..\\crates\\unbound-engine")),
            dry_run: false,
        };
        scaffold_project(&local_target, &local_options).expect("local engine path scaffold");

        let cargo_toml =
            fs::read_to_string(local_target.join("Cargo.toml")).expect("read Cargo.toml");
        assert!(
            cargo_toml.contains("unbound-engine = { path = \"../../crates/unbound-engine\" }"),
            "unexpected Cargo.toml:\n{cargo_toml}"
        );
        assert!(!cargo_toml.contains("git ="));

        let bad_target = base.join("bad-engine-path");
        let empty_err = scaffold_project(
            &bad_target,
            &ScaffoldOptions {
                project_name: Some(String::from("bad-engine-path")),
                template: ScaffoldTemplate::Minimal,
                engine_path: Some(String::from("   ")),
                dry_run: false,
            },
        )
        .expect_err("blank engine_path must fail");
        assert_eq!(empty_err.code, "INVALID_ENGINE_PATH");

        let nul_err = scaffold_project(
            &bad_target,
            &ScaffoldOptions {
                project_name: Some(String::from("bad-engine-path")),
                template: ScaffoldTemplate::Minimal,
                engine_path: Some(String::from("/tmp/bad\0path")),
                dry_run: false,
            },
        )
        .expect_err("NUL engine_path must fail");
        assert_eq!(nul_err.code, "INVALID_ENGINE_PATH");

        let _ = fs::remove_dir_all(&base);
    }
}

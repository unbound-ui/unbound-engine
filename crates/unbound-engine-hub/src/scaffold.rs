//! Deterministic project scaffold generation with non-destructive target guardrails,
//! dry-run manifest planning, and mandatory post-generation invariant self-checking.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path};

use unbound_engine_assets::{
    AssetMeta, AssetRef, AudioSourceAsset, FallbackAsset, ImageSourceAsset, LocalId, PrefabAsset,
    PrefabInstance, SceneAsset, ValidationMode, meta_path_for, validate_asset_directory,
};
use unbound_engine_core::{Blake3Hasher, LayeredWorldHash};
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

/// Maximum allowed byte length for a scaffold target directory path.
pub const MAX_TARGET_PATH_BYTES: usize = 4096;

/// Deterministic RNG seed used by the generated starter `.replay` regression fixture.
const SMOKE_REPLAY_SEED: u64 = 0x554E_424F_554E_4401;

/// Fixed simulation tick rate (Hz) used by generated starter projects.
const STARTER_TICK_HZ: u32 = 60;

/// Total ticks recorded in the generated `replays/smoke.replay` fixture.
const SMOKE_REPLAY_TICKS: u64 = 60;

/// Checkpoint interval (in ticks) for the generated `replays/smoke.replay` fixture.
const SMOKE_REPLAY_CHECKPOINT_INTERVAL: u64 = 30;

/// Built-in deterministic project scaffold templates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ScaffoldTemplate {
    /// Minimal single-scene skeleton with player prefab, config, texture, and audio.
    #[default]
    Minimal,
    /// Genre B 3D diorama skeleton with player and prop prefabs.
    Diorama,
    /// Genre A swarm survival skeleton with player and swarm agent prefabs.
    Swarm,
}

impl ScaffoldTemplate {
    /// Returns the stable lowercase CLI and manifest name for this template.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Diorama => "diorama",
            Self::Swarm => "swarm",
        }
    }

    /// Parses a template identifier from CLI arguments.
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

/// Configuration options for [`scaffold_project`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScaffoldOptions {
    /// Explicit project name override (derived and sanitized from target directory name when `None`).
    pub project_name: Option<String>,
    /// Template layout to generate.
    pub template: ScaffoldTemplate,
    /// When `true`, validates all preconditions and returns the deterministic file manifest
    /// without creating or modifying any files on disk.
    pub dry_run: bool,
}

/// Deterministic success report returned after scaffold generation (or dry-run planning) passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldReport {
    /// Normalized display path of the generated project root.
    pub root: String,
    /// Validated project name written to `unbound-project.toml`.
    pub project_name: String,
    /// Template identifier used for generation.
    pub template: &'static str,
    /// Lexicographically sorted list of created (or planned, in dry-run mode) project-relative POSIX file paths.
    pub created_files: Vec<String>,
    /// Whether this invocation ran in non-mutating `--dry-run` mode.
    pub dry_run: bool,
    /// Whether the mandatory post-generation `doctor` + `ShipCook` self-check passed.
    pub self_check_passed: bool,
    /// Total source assets verified (or planned in dry-run mode).
    pub asset_count: usize,
    /// Total scenes verified (or planned in dry-run mode).
    pub scene_count: usize,
    /// Total prefabs verified (or planned in dry-run mode).
    pub prefab_count: usize,
    /// Standardized process exit code (`0`).
    pub exit_code: u8,
}

impl ScaffoldReport {
    /// Formats this scaffold report as deterministic plain text.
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

    /// Formats this scaffold report as deterministic, pretty-printed JSON.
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

/// Structured non-destructive failure returned when scaffold preconditions or self-checks fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldFailure {
    /// Stable uppercase error code (`INVALID_TARGET_PATH`, `TARGET_NOT_EMPTY`, etc.).
    pub code: &'static str,
    /// Normalized display path of the requested target directory.
    pub target: String,
    /// Human- and machine-readable explanation of why scaffolding was aborted.
    pub message: String,
}

impl ScaffoldFailure {
    /// Formats this failure as deterministic plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        format!(
            "scaffold: status=failed code={} target={} reason={}",
            self.code, self.target, self.message
        )
    }

    /// Formats this failure as deterministic, pretty-printed JSON.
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

/// Deterministically sanitizes an arbitrary string into a valid project name
/// (`1..=64` ASCII alphanumeric, `-`, or `_`, starting with an ASCII alphanumeric character).
///
/// Returns `None` when no valid project identifier can be extracted.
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

/// Generates a deterministic `unbound-engine` project skeleton under `target_dir`
/// and runs the full post-generation invariant self-check contract.
///
/// Guarantees non-destructive behavior on precondition failures: if `target_dir` is
/// illegal, points to an existing file or symlink, or is a non-empty directory, no
/// filesystem entries are created or modified. When `options.dry_run` is `true`, all
/// preconditions are verified and the deterministic sorted file manifest is returned
/// without touching the filesystem.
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

    ensure_target_is_empty_or_absent(target_dir, &target_display)?;

    let files = build_scaffold_files(&project_name, options.template, &target_display)?;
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
        build_starter_cargo_toml(&crate_ident).into_bytes(),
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

fn build_starter_cargo_toml(crate_ident: &str) -> String {
    format!(
        r#"[package]
name = "{crate_ident}"
version = "0.1.0"
edition = "2024"

[dependencies]
unbound-engine = {{ git = "https://github.com/unbound-ui/unbound-engine.git" }}
"#
    )
}

fn build_starter_lib_rs(project_name: &str, template: ScaffoldTemplate) -> String {
    let template_str = template.as_str();
    format!(
        r#"//! Starter game simulation, hot-reload `assets/` convention, minimal save/load hooks,
//! and deterministic headless `.replay` runner for `{project_name}` ({template_str}).

use std::fs;
use std::path::Path;

use unbound_engine::assets::{{AssetError, AssetServer, ScanOptions}};
use unbound_engine::core::{{Blake3Hasher, LayeredWorldHash}};
use unbound_engine::input::{{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputError, InputSourceKind, ReplayFile,
    ReplayHeader, ReplayRecorder,
}};
use unbound_engine::persist::{{PersistError, SaveSlotStore}};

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

impl GameState {{
    /// Advances simulation by one fixed tick under deterministic integer kinematics.
    pub fn step(&mut self, move_right: bool) {{
        self.tick = self.tick.saturating_add(1);
        if move_right {{
            self.player_x_mm = self.player_x_mm.saturating_add(125);
            self.score = self.score.saturating_add(10);
        }}
    }}

    /// Computes a deterministic 6-layer [`LayeredWorldHash`] for replay verification.
    #[must_use]
    pub fn layered_world_hash(&self) -> LayeredWorldHash {{
        let layer = |tag: &[u8]| {{
            let mut hasher = Blake3Hasher::new();
            hasher.write_bytes(tag);
            hasher.write_bytes(TEMPLATE_KIND.as_bytes());
            hasher.write_u64(self.tick);
            hasher.write_u64(self.score);
            hasher.write_i64(self.player_x_mm);
            hasher.write_i64(self.player_y_mm);
            hasher.finalize()
        }};
        LayeredWorldHash::from_layers(
            layer(b"starter:ecs"),
            layer(b"starter:physics"),
            layer(b"starter:nav"),
            layer(b"starter:input"),
            layer(b"starter:rng_clock"),
            layer(b"starter:animation"),
        )
    }}

    /// Encodes state into a compact deterministic byte payload for save slots.
    #[must_use]
    pub fn to_save_bytes(&self) -> Vec<u8> {{
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&self.tick.to_le_bytes());
        out.extend_from_slice(&self.player_x_mm.to_le_bytes());
        out.extend_from_slice(&self.player_y_mm.to_le_bytes());
        out.extend_from_slice(&self.score.to_le_bytes());
        out
    }}

    /// Decodes state from bytes produced by [`Self::to_save_bytes`].
    pub fn from_save_bytes(bytes: &[u8]) -> Result<Self, String> {{
        if bytes.len() != 32 {{
            return Err(format!("invalid save payload length: {{}}", bytes.len()));
        }}
        let tick = u64::from_le_bytes(bytes[0..8].try_into().map_err(|_| "tick slice")?);
        let player_x_mm = i64::from_le_bytes(bytes[8..16].try_into().map_err(|_| "x slice")?);
        let player_y_mm = i64::from_le_bytes(bytes[16..24].try_into().map_err(|_| "y slice")?);
        let score = u64::from_le_bytes(bytes[24..32].try_into().map_err(|_| "score slice")?);
        Ok(Self {{
            tick,
            player_x_mm,
            player_y_mm,
            score,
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
    store.write_atomic(slot, &state.to_save_bytes())
}}

/// Loads a minimal save checkpoint from `saves_dir`, falling back to `.bak` if primary is absent.
pub fn load_checkpoint(saves_dir: &Path, slot: &str) -> Result<GameState, String> {{
    let store = SaveSlotStore::new(saves_dir);
    let primary = store.primary_path(slot).map_err(|err| err.to_string())?;
    let bytes = match fs::read(&primary) {{
        Ok(data) => data,
        Err(_) => {{
            let backup = store.backup_path(slot).map_err(|err| err.to_string())?;
            fs::read(&backup).map_err(|err| format!("failed to read save slot `{{slot}}`: {{err}}"))?
        }}
    }};
    GameState::from_save_bytes(&bytes)
}}

/// Runs a pure-CPU headless simulation and returns a deterministic v2 [`ReplayFile`].
pub fn run_headless_replay(seed: u64, total_ticks: u64) -> Result<ReplayFile, InputError> {{
    let mut state = GameState::default();
    let initial_hash = state.layered_world_hash();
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
        let next_tick = tick + 1;
        if next_tick < total_ticks && next_tick % SMOKE_REPLAY_CHECKPOINT_INTERVAL == 0 {{
            recorder.record_layered_checkpoint(next_tick, state.layered_world_hash())?;
        }}
    }}

    let final_tick = total_ticks.saturating_sub(1);
    recorder.finish_layered(final_tick, state.layered_world_hash())
}}
"#
    )
}

fn build_starter_main_rs(project_name: &str, crate_ident: &str) -> String {
    format!(
        r#"//! Minimal desktop entry point wired to `unbound_engine::prelude::run_game`.

use std::path::PathBuf;

use {crate_ident}::{{
    DEFAULT_SAVE_SLOT, GameState, load_checkpoint, open_hot_reload_assets, save_checkpoint,
}};
use unbound_engine::prelude::{{
    AppContext, AppEvent, AppKey, Application, DirtyFlags, EventOutcome, GameWindowConfig,
    PlatformError, ViewBuilder, run_game,
}};

struct StarterGameApp {{
    assets_ready: bool,
    saves_dir: PathBuf,
}}

impl StarterGameApp {{
    fn new() -> Self {{
        let project_root = PathBuf::from(".");
        let assets_ready = open_hot_reload_assets(&project_root).is_ok();
        Self {{
            assets_ready,
            saves_dir: project_root.join(".saves"),
        }}
    }}
}}

impl Application for StarterGameApp {{
    type State = GameState;

    fn init(&mut self, _ctx: &mut AppContext) -> Self::State {{
        let _ = self.assets_ready;
        load_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT).unwrap_or_default()
    }}

    fn reduce(
        &mut self,
        state: &mut Self::State,
        event: AppEvent,
        _ctx: &mut AppContext,
    ) -> EventOutcome {{
        if let AppEvent::KeyDown {{ key, .. }} = event {{
            match key {{
                AppKey::Char('d') | AppKey::ArrowRight => state.step(true),
                AppKey::F5 => {{
                    let _ = save_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT, state);
                }}
                AppKey::F9 => {{
                    if let Ok(loaded) = load_checkpoint(&self.saves_dir, DEFAULT_SAVE_SLOT) {{
                        *state = loaded;
                    }}
                }}
                _ => {{}}
            }}
        }}
        EventOutcome::new(DirtyFlags::NONE)
    }}

    fn view(&mut self, _state: &Self::State, _view: &mut ViewBuilder<'_>) {{}}
}}

fn main() -> Result<(), PlatformError> {{
    let config = GameWindowConfig::new("{project_name}");
    run_game(StarterGameApp::new(), config)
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

fn compute_starter_layered_hash(
    template: ScaffoldTemplate,
    tick: u64,
    score: u64,
    player_x_mm: i64,
    player_y_mm: i64,
) -> LayeredWorldHash {
    let template_bytes = template.as_str().as_bytes();
    let layer = |tag: &[u8]| {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(tag);
        hasher.write_bytes(template_bytes);
        hasher.write_u64(tick);
        hasher.write_u64(score);
        hasher.write_i64(player_x_mm);
        hasher.write_i64(player_y_mm);
        hasher.finalize()
    };
    LayeredWorldHash::from_layers(
        layer(b"starter:ecs"),
        layer(b"starter:physics"),
        layer(b"starter:nav"),
        layer(b"starter:input"),
        layer(b"starter:rng_clock"),
        layer(b"starter:animation"),
    )
}

fn build_starter_smoke_replay(
    project_name: &str,
    template: ScaffoldTemplate,
    target_display: &str,
) -> Result<Vec<u8>, ScaffoldFailure> {
    let mut tick_count: u64 = 0;
    let mut player_x_mm: i64 = 0;
    let player_y_mm: i64 = 0;
    let mut score: u64 = 0;

    let initial_hash =
        compute_starter_layered_hash(template, tick_count, score, player_x_mm, player_y_mm);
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
        tick_count = tick_count.saturating_add(1);
        if pressed {
            player_x_mm = player_x_mm.saturating_add(125);
            score = score.saturating_add(10);
        }
        let next_tick = tick + 1;
        if next_tick < SMOKE_REPLAY_TICKS && next_tick % SMOKE_REPLAY_CHECKPOINT_INTERVAL == 0 {
            let cp_hash =
                compute_starter_layered_hash(template, tick_count, score, player_x_mm, player_y_mm);
            recorder
                .record_layered_checkpoint(next_tick, cp_hash)
                .map_err(|err| serialize_failure(target_display, &err.to_string()))?;
        }
    }

    let final_hash =
        compute_starter_layered_hash(template, tick_count, score, player_x_mm, player_y_mm);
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
    use unbound_engine_input::ReplayFile;

    use super::{
        SMOKE_REPLAY_SEED, SMOKE_REPLAY_TICKS, STARTER_TICK_HZ, ScaffoldTemplate,
        build_starter_smoke_replay, rust_crate_ident,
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
}

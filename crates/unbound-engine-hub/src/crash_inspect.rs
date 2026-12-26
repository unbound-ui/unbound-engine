use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{LayeredWorldHash, blake3_hash, hex_to_hash};
use unbound_engine_input::ReplayFile;

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::package::{SYMBOL_BUNDLE_MANIFEST_FILE, SymbolBundleManifest, SymbolFormat};
use crate::replay_diff::MAX_REPLAY_FILE_BYTES;
use crate::{
    EXIT_CRASH_INSPECT_FAILED, EXIT_CRASH_INSPECT_MISMATCH, EXIT_IO, EXIT_OK, HubError, encode_hex,
};

pub const CRASH_INSPECT_JSON_SCHEMA_VERSION: u64 = 1;
pub const CRASH_DIAGNOSTIC_FILE_NAME: &str = "crash-diagnostic.json";
pub const CRASH_DIAGNOSTIC_SCHEMA_VERSION: u64 = 1;
pub const MAX_CRASH_DIAGNOSTIC_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashInspectFailureKind {
    Failed,
    Mismatch,
}

impl CrashInspectFailureKind {
    #[must_use]
    pub const fn exit_code(self, is_io: bool) -> u8 {
        match self {
            Self::Failed if is_io => EXIT_IO,
            Self::Failed => EXIT_CRASH_INSPECT_FAILED,
            Self::Mismatch => EXIT_CRASH_INSPECT_MISMATCH,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashInspectError {
    pub kind: CrashInspectFailureKind,
    pub code: &'static str,
    pub message: String,
    pub is_io: bool,
}

impl CrashInspectError {
    fn failed(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind: CrashInspectFailureKind::Failed,
            code,
            message: message.into(),
            is_io: false,
        }
    }

    fn io(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind: CrashInspectFailureKind::Failed,
            code,
            message: message.into(),
            is_io: true,
        }
    }

    fn mismatch(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind: CrashInspectFailureKind::Mismatch,
            code,
            message: message.into(),
            is_io: false,
        }
    }
}

impl fmt::Display for CrashInspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CrashInspectError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashDiagnosticLayeredHash {
    pub ecs_hash: String,
    pub physics_hash: String,
    pub nav_hash: String,
    pub input_hash: String,
    pub rng_clock_hash: String,
    pub animation_hash: String,
    pub world_hash: String,
}

impl CrashDiagnosticLayeredHash {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "animation_hash",
                JsonValue::string(self.animation_hash.clone()),
            ),
            ("ecs_hash", JsonValue::string(self.ecs_hash.clone())),
            ("input_hash", JsonValue::string(self.input_hash.clone())),
            ("nav_hash", JsonValue::string(self.nav_hash.clone())),
            ("physics_hash", JsonValue::string(self.physics_hash.clone())),
            (
                "rng_clock_hash",
                JsonValue::string(self.rng_clock_hash.clone()),
            ),
            ("world_hash", JsonValue::string(self.world_hash.clone())),
        ])
    }

    fn verify_integrity(&self) -> Result<(), CrashInspectError> {
        let parse = |field: &str, hex: &str| -> Result<[u8; 32], CrashInspectError> {
            hex_to_hash(hex).ok_or_else(|| {
                CrashInspectError::failed(
                    "DIAGNOSTIC_INVALID",
                    format!("invalid 64-character hex digest for `layered_world_hash.{field}`"),
                )
            })
        };
        let layered = LayeredWorldHash {
            ecs_hash: parse("ecs_hash", &self.ecs_hash)?,
            physics_hash: parse("physics_hash", &self.physics_hash)?,
            nav_hash: parse("nav_hash", &self.nav_hash)?,
            input_hash: parse("input_hash", &self.input_hash)?,
            rng_clock_hash: parse("rng_clock_hash", &self.rng_clock_hash)?,
            animation_hash: parse("animation_hash", &self.animation_hash)?,
            world_hash: parse("world_hash", &self.world_hash)?,
        };
        if !layered.verify_world_hash() {
            return Err(CrashInspectError::mismatch(
                "LAYERED_HASH_INTEGRITY_FAILED",
                String::from("`layered_world_hash.world_hash` does not match its 6 layer digests"),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashInputDeviceSummary {
    pub device_id: String,
    pub kind: String,
    pub family: String,
    pub name: String,
    pub connected: bool,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashTailReplayMetadata {
    pub path: String,
    pub anchor_tick: u64,
    pub first_tick: u64,
    pub last_tick: u64,
    pub frame_count: usize,
    pub dropped_frames: u64,
    pub bytes: usize,
    pub blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashBacktraceFrame {
    pub index: usize,
    pub instruction_addr: String,
    pub module_name: String,
    pub module_base_addr: String,
    pub relative_offset: String,
}

impl CrashBacktraceFrame {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("index", JsonValue::usize(self.index)),
            (
                "instruction_addr",
                JsonValue::string(self.instruction_addr.clone()),
            ),
            (
                "module_base_addr",
                JsonValue::string(self.module_base_addr.clone()),
            ),
            ("module_name", JsonValue::string(self.module_name.clone())),
            (
                "relative_offset",
                JsonValue::string(self.relative_offset.clone()),
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashSymbolizationInput {
    pub build_id: String,
    pub binary_blake3: String,
    pub target_triple: String,
    pub frames: Vec<CrashBacktraceFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashDiagnosticDocument {
    pub schema_version: u64,
    pub panic_summary: String,
    pub engine_version: String,
    pub build_id: String,
    pub target_triple: String,
    pub last_tick: u64,
    pub layered_world_hash: CrashDiagnosticLayeredHash,
    pub active_scene: String,
    pub input_devices: Vec<CrashInputDeviceSummary>,
    pub tail_replay: CrashTailReplayMetadata,
    pub symbolization_input: CrashSymbolizationInput,
}

impl CrashDiagnosticDocument {
    pub fn from_json_str(raw: &str) -> Result<Self, CrashInspectError> {
        let parsed = ParsedJson::parse(raw).map_err(|err| {
            CrashInspectError::failed(
                "DIAGNOSTIC_PARSE_ERROR",
                format!("failed to parse `{CRASH_DIAGNOSTIC_FILE_NAME}`: {err}"),
            )
        })?;
        let obj = parsed.as_object().map_err(|_| {
            CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` root must be a JSON object"),
            )
        })?;

        let schema_version = require_u64(obj, "schema_version")?;
        if schema_version != CRASH_DIAGNOSTIC_SCHEMA_VERSION {
            return Err(CrashInspectError::failed(
                "DIAGNOSTIC_SCHEMA_VERSION_MISMATCH",
                format!(
                    "unsupported `{CRASH_DIAGNOSTIC_FILE_NAME}` schema_version {schema_version} (expected {CRASH_DIAGNOSTIC_SCHEMA_VERSION})"
                ),
            ));
        }

        let panic_summary = require_string(obj, "panic_summary")?;
        let engine_version = require_string(obj, "engine_version")?;
        let build_id = require_non_empty_string(obj, "build_id")?;
        let target_triple = require_non_empty_string(obj, "target_triple")?;
        let last_tick = require_u64(obj, "last_tick")?;
        let active_scene = require_string(obj, "active_scene")?;

        let hash_obj = require_object(obj, "layered_world_hash")?;
        let layered_world_hash = CrashDiagnosticLayeredHash {
            ecs_hash: require_blake3_hex(hash_obj, "ecs_hash")?,
            physics_hash: require_blake3_hex(hash_obj, "physics_hash")?,
            nav_hash: require_blake3_hex(hash_obj, "nav_hash")?,
            input_hash: require_blake3_hex(hash_obj, "input_hash")?,
            rng_clock_hash: require_blake3_hex(hash_obj, "rng_clock_hash")?,
            animation_hash: require_blake3_hex(hash_obj, "animation_hash")?,
            world_hash: require_blake3_hex(hash_obj, "world_hash")?,
        };
        layered_world_hash.verify_integrity()?;

        let devices_arr = require_array(obj, "input_devices")?;
        let mut input_devices = Vec::with_capacity(devices_arr.len());
        for (idx, item) in devices_arr.iter().enumerate() {
            let dev_obj = item.as_object().map_err(|_| {
                CrashInspectError::failed(
                    "DIAGNOSTIC_INVALID",
                    format!("`input_devices[{idx}]` must be a JSON object"),
                )
            })?;
            input_devices.push(CrashInputDeviceSummary {
                device_id: require_string(dev_obj, "device_id")?,
                kind: require_string(dev_obj, "kind")?,
                family: require_string(dev_obj, "family")?,
                name: require_string(dev_obj, "name")?,
                connected: require_bool(dev_obj, "connected")?,
                active: require_bool(dev_obj, "active")?,
            });
        }

        let tail_obj = require_object(obj, "tail_replay")?;
        let tail_path = require_canonical_rel_path(tail_obj, "path")?;
        let tail_replay = CrashTailReplayMetadata {
            path: tail_path,
            anchor_tick: require_u64(tail_obj, "anchor_tick")?,
            first_tick: require_u64(tail_obj, "first_tick")?,
            last_tick: require_u64(tail_obj, "last_tick")?,
            frame_count: require_usize(tail_obj, "frame_count")?,
            dropped_frames: require_u64(tail_obj, "dropped_frames")?,
            bytes: require_usize(tail_obj, "bytes")?,
            blake3: require_blake3_hex(tail_obj, "blake3")?,
        };

        let sym_obj = require_object(obj, "symbolization_input")?;
        let sym_build_id = require_non_empty_string(sym_obj, "build_id")?;
        let sym_binary_blake3 = require_blake3_hex(sym_obj, "binary_blake3")?;
        let sym_target_triple = require_non_empty_string(sym_obj, "target_triple")?;

        if sym_build_id != build_id || sym_target_triple != target_triple {
            return Err(CrashInspectError::mismatch(
                "DIAGNOSTIC_IDENTITY_MISMATCH",
                format!(
                    "diagnostic top-level identity (build_id={build_id}, target_triple={target_triple}) disagrees with symbolization_input (build_id={sym_build_id}, target_triple={sym_target_triple})"
                ),
            ));
        }

        let frames_arr = require_array(sym_obj, "frames")?;
        let mut frames = Vec::with_capacity(frames_arr.len());
        for (idx, item) in frames_arr.iter().enumerate() {
            let frame_obj = item.as_object().map_err(|_| {
                CrashInspectError::failed(
                    "DIAGNOSTIC_INVALID",
                    format!("`symbolization_input.frames[{idx}]` must be a JSON object"),
                )
            })?;
            frames.push(CrashBacktraceFrame {
                index: require_usize(frame_obj, "index")?,
                instruction_addr: require_string(frame_obj, "instruction_addr")?,
                module_name: require_string(frame_obj, "module_name")?,
                module_base_addr: require_string(frame_obj, "module_base_addr")?,
                relative_offset: require_string(frame_obj, "relative_offset")?,
            });
        }

        Ok(Self {
            schema_version,
            panic_summary,
            engine_version,
            build_id,
            target_triple,
            last_tick,
            layered_world_hash,
            active_scene,
            input_devices,
            tail_replay,
            symbolization_input: CrashSymbolizationInput {
                build_id: sym_build_id,
                binary_blake3: sym_binary_blake3,
                target_triple: sym_target_triple,
                frames,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashTailReplayInspection {
    pub path: String,
    pub verified: bool,
    pub bytes: usize,
    pub expected_blake3: String,
    pub actual_blake3: String,
    pub format_version: u16,
    pub seed: u64,
    pub map_id: String,
    pub tick_hz: u32,
    pub final_tick: u64,
    pub checkpoint_count: usize,
    pub delta_frame_count: usize,
}

impl CrashTailReplayInspection {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "actual_blake3",
                JsonValue::string(self.actual_blake3.clone()),
            ),
            ("bytes", JsonValue::usize(self.bytes)),
            ("checkpoint_count", JsonValue::usize(self.checkpoint_count)),
            (
                "delta_frame_count",
                JsonValue::usize(self.delta_frame_count),
            ),
            (
                "expected_blake3",
                JsonValue::string(self.expected_blake3.clone()),
            ),
            ("final_tick", JsonValue::U64(self.final_tick)),
            (
                "format_version",
                JsonValue::U64(u64::from(self.format_version)),
            ),
            ("map_id", JsonValue::string(self.map_id.clone())),
            ("path", JsonValue::string(self.path.clone())),
            ("seed", JsonValue::string(format!("0x{:016x}", self.seed))),
            ("tick_hz", JsonValue::U64(u64::from(self.tick_hz))),
            ("verified", JsonValue::Bool(self.verified)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolizationGuidance {
    pub tool: &'static str,
    pub symbol_path: String,
    pub command: String,
}

impl SymbolizationGuidance {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("command", JsonValue::string(self.command.clone())),
            ("symbol_path", JsonValue::string(self.symbol_path.clone())),
            ("tool", JsonValue::string(self.tool)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashInspectReport {
    pub crash_bundle_dir: String,
    pub symbols_dir: Option<String>,
    pub diagnostic: CrashDiagnosticDocument,
    pub tail_replay: Option<CrashTailReplayInspection>,
    pub symbol_manifest: Option<SymbolBundleManifest>,
    pub symbol_bundle_verified: bool,
    pub symbolization_commands: Vec<SymbolizationGuidance>,
    pub repro_commands: Vec<String>,
}

impl CrashInspectReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "crash-inspect: status=ok bundle={} symbols_verified={}",
            self.crash_bundle_dir, self.symbol_bundle_verified
        ));
        if let Some(sym_dir) = &self.symbols_dir {
            lines.push(format!("symbols_dir: {sym_dir}"));
        }
        lines.push(format!("panic_summary: {}", self.diagnostic.panic_summary));
        lines.push(format!(
            "engine_version: {}",
            self.diagnostic.engine_version
        ));
        lines.push(format!("build_id: {}", self.diagnostic.build_id));
        lines.push(format!("target_triple: {}", self.diagnostic.target_triple));
        lines.push(format!(
            "binary_blake3: {}",
            self.diagnostic.symbolization_input.binary_blake3
        ));
        lines.push(format!("last_tick: {}", self.diagnostic.last_tick));
        lines.push(format!("active_scene: {}", self.diagnostic.active_scene));
        lines.push(format!(
            "world_hash: {}",
            self.diagnostic.layered_world_hash.world_hash
        ));
        if let Some(tail) = &self.tail_replay {
            lines.push(format!(
                "tail_replay: verified={} path={} bytes={} blake3={} anchor_tick={} final_tick={} checkpoints={} delta_frames={}",
                tail.verified,
                tail.path,
                tail.bytes,
                tail.actual_blake3,
                self.diagnostic.tail_replay.anchor_tick,
                tail.final_tick,
                tail.checkpoint_count,
                tail.delta_frame_count
            ));
        } else {
            lines.push(String::from("tail_replay: absent"));
        }
        if let Some(manifest) = &self.symbol_manifest {
            lines.push(format!(
                "symbol_bundle: verified={} build_id={} target_triple={} symbols={}",
                self.symbol_bundle_verified,
                manifest.build_id,
                manifest.target_triple,
                manifest.symbols.len()
            ));
        }
        lines.push(format!(
            "backtrace_frames: {}",
            self.diagnostic.symbolization_input.frames.len()
        ));
        for frame in &self.diagnostic.symbolization_input.frames {
            lines.push(format!(
                "  #{} module={} ip={} base={} offset={}",
                frame.index,
                if frame.module_name.is_empty() {
                    "<unknown>"
                } else {
                    frame.module_name.as_str()
                },
                frame.instruction_addr,
                frame.module_base_addr,
                frame.relative_offset
            ));
        }
        if !self.symbolization_commands.is_empty() {
            lines.push(String::from("symbolization_commands:"));
            for guide in &self.symbolization_commands {
                lines.push(format!("  - [{}] {}", guide.tool, guide.command));
            }
        }
        if !self.repro_commands.is_empty() {
            lines.push(String::from("repro_commands:"));
            for cmd in &self.repro_commands {
                lines.push(format!("  - {cmd}"));
            }
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let frames_json = self
            .diagnostic
            .symbolization_input
            .frames
            .iter()
            .map(CrashBacktraceFrame::to_json_value)
            .collect();
        let sym_cmds_json = self
            .symbolization_commands
            .iter()
            .map(SymbolizationGuidance::to_json_value)
            .collect();
        let repro_cmds_json = self.repro_commands.iter().map(JsonValue::string).collect();
        let tail_json = match &self.tail_replay {
            Some(tail) => tail.to_json_value(),
            None => JsonValue::Null,
        };
        let symbols_dir_json = match &self.symbols_dir {
            Some(dir) => JsonValue::string(dir.clone()),
            None => JsonValue::Null,
        };
        let symbol_manifest_json = match &self.symbol_manifest {
            Some(manifest) => {
                let symbols_arr = manifest
                    .symbols
                    .iter()
                    .map(|entry| {
                        JsonValue::object([
                            ("blake3", JsonValue::string(entry.blake3.clone())),
                            ("bytes", JsonValue::U64(entry.bytes)),
                            ("format", JsonValue::string(entry.format.as_str())),
                            ("path", JsonValue::string(entry.path.clone())),
                        ])
                    })
                    .collect();
                JsonValue::object([
                    (
                        "binary_blake3",
                        JsonValue::string(manifest.binary_blake3.clone()),
                    ),
                    ("build_id", JsonValue::string(manifest.build_id.clone())),
                    ("schema_version", JsonValue::U64(manifest.schema_version)),
                    ("symbols", JsonValue::Array(symbols_arr)),
                    (
                        "target_triple",
                        JsonValue::string(manifest.target_triple.clone()),
                    ),
                ])
            }
            None => JsonValue::Null,
        };

        JsonValue::object([
            (
                "active_scene",
                JsonValue::string(self.diagnostic.active_scene.clone()),
            ),
            (
                "binary_blake3",
                JsonValue::string(self.diagnostic.symbolization_input.binary_blake3.clone()),
            ),
            (
                "build_id",
                JsonValue::string(self.diagnostic.build_id.clone()),
            ),
            ("command", JsonValue::string("crash-inspect")),
            (
                "crash_bundle_dir",
                JsonValue::string(self.crash_bundle_dir.clone()),
            ),
            (
                "engine_version",
                JsonValue::string(self.diagnostic.engine_version.clone()),
            ),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("frames", JsonValue::Array(frames_json)),
            ("last_tick", JsonValue::U64(self.diagnostic.last_tick)),
            (
                "layered_world_hash",
                self.diagnostic.layered_world_hash.to_json_value(),
            ),
            (
                "panic_summary",
                JsonValue::string(self.diagnostic.panic_summary.clone()),
            ),
            ("repro_commands", JsonValue::Array(repro_cmds_json)),
            (
                "schema_version",
                JsonValue::U64(CRASH_INSPECT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            (
                "symbol_bundle_verified",
                JsonValue::Bool(self.symbol_bundle_verified),
            ),
            ("symbol_manifest", symbol_manifest_json),
            ("symbolization_commands", JsonValue::Array(sym_cmds_json)),
            ("symbols_dir", symbols_dir_json),
            ("tail_replay", tail_json),
            (
                "tail_replay_verified",
                JsonValue::Bool(self.tail_replay.as_ref().is_some_and(|t| t.verified)),
            ),
            (
                "target_triple",
                JsonValue::string(self.diagnostic.target_triple.clone()),
            ),
        ])
        .to_pretty_string()
    }
}

pub fn inspect_crash_bundle(
    crash_bundle_dir: &Path,
    symbols_dir: Option<&Path>,
) -> Result<CrashInspectReport, CrashInspectError> {
    let bundle_meta = fs::metadata(crash_bundle_dir).map_err(|err| {
        CrashInspectError::io(
            "CRASH_BUNDLE_DIR_INVALID",
            format!(
                "cannot access crash bundle directory `{}`: {err}",
                normalize_display_path(crash_bundle_dir)
            ),
        )
    })?;
    if !bundle_meta.is_dir() {
        return Err(CrashInspectError::failed(
            "CRASH_BUNDLE_DIR_INVALID",
            format!(
                "crash bundle path `{}` is not a directory",
                normalize_display_path(crash_bundle_dir)
            ),
        ));
    }

    let diag_path = crash_bundle_dir.join(CRASH_DIAGNOSTIC_FILE_NAME);
    let diag_raw = read_bounded_utf8_file(
        &diag_path,
        MAX_CRASH_DIAGNOSTIC_BYTES,
        "CRASH_DIAGNOSTIC_MISSING",
        "CRASH_DIAGNOSTIC_TOO_LARGE",
    )?;
    let diagnostic = CrashDiagnosticDocument::from_json_str(&diag_raw)?;

    let tail_replay = inspect_tail_replay(crash_bundle_dir, &diagnostic.tail_replay)?;

    let (symbol_manifest, symbol_bundle_verified) = match symbols_dir {
        Some(sym_dir) => {
            let manifest = verify_symbol_bundle_against_diagnostic(sym_dir, &diagnostic)?;
            (Some(manifest), true)
        }
        None => (None, false),
    };

    let bundle_display = normalize_display_path(crash_bundle_dir);
    let symbols_display = symbols_dir.map(normalize_display_path);
    let symbolization_commands =
        build_symbolization_commands(&diagnostic, symbols_dir, symbol_manifest.as_ref());
    let repro_commands = build_repro_commands(&bundle_display, &diagnostic.tail_replay.path);

    Ok(CrashInspectReport {
        crash_bundle_dir: bundle_display,
        symbols_dir: symbols_display,
        diagnostic,
        tail_replay,
        symbol_manifest,
        symbol_bundle_verified,
        symbolization_commands,
        repro_commands,
    })
}

pub(crate) fn run_crash_inspect(args: &[String]) -> Result<String, HubError> {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut symbols_dir: Option<PathBuf> = None;
    let mut json_output = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg == "--symbols-dir" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--symbols-dir`",
                )));
            };
            if value.contains('\0') {
                return Err(HubError::InvalidArguments(String::from(
                    "`--symbols-dir` value must not contain NUL bytes",
                )));
            }
            if symbols_dir.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate flag `--symbols-dir` for `crash-inspect`",
                )));
            }
            symbols_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--symbols-dir=") {
            if value.contains('\0') {
                return Err(HubError::InvalidArguments(String::from(
                    "`--symbols-dir` value must not contain NUL bytes",
                )));
            }
            if symbols_dir.is_some() {
                return Err(HubError::InvalidArguments(String::from(
                    "duplicate flag `--symbols-dir` for `crash-inspect`",
                )));
            }
            symbols_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `crash-inspect`"
            )));
        } else if bundle_dir.is_none() {
            if arg.trim().is_empty() || arg.contains('\0') {
                return Err(HubError::InvalidArguments(String::from(
                    "crash bundle directory must not be empty or contain NUL bytes",
                )));
            }
            bundle_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `crash-inspect`"
            )));
        }
    }

    let Some(bundle_dir) = bundle_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub crash-inspect <crash_bundle_dir> [--symbols-dir <dir>] [--json]",
        )));
    };

    let bundle_display = normalize_display_path(&bundle_dir);
    match inspect_crash_bundle(&bundle_dir, symbols_dir.as_deref()) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(err) => Err(crash_inspect_error_to_hub_error(
            &bundle_display,
            json_output,
            err,
        )),
    }
}

fn crash_inspect_error_to_hub_error(
    bundle_dir: &str,
    json_output: bool,
    err: CrashInspectError,
) -> HubError {
    let exit_code = err.kind.exit_code(err.is_io);
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string("crash-inspect")),
            ("crash_bundle_dir", JsonValue::string(bundle_dir)),
            ("error_code", JsonValue::string(err.code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(&err.message)),
            (
                "schema_version",
                JsonValue::U64(CRASH_INSPECT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!(
            "crash-inspect: status=failed code={} exit_code={exit_code} bundle={bundle_dir} message={}",
            err.code, err.message
        )
    };

    match err.kind {
        CrashInspectFailureKind::Failed => HubError::CrashInspectFailed {
            code: err.code,
            report,
            is_io: err.is_io,
        },
        CrashInspectFailureKind::Mismatch => HubError::CrashInspectMismatch {
            code: err.code,
            report,
        },
    }
}

fn inspect_tail_replay(
    crash_bundle_dir: &Path,
    expected: &CrashTailReplayMetadata,
) -> Result<Option<CrashTailReplayInspection>, CrashInspectError> {
    let tail_path = crash_bundle_dir.join(&expected.path);
    let meta = match fs::metadata(&tail_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if expected.bytes == 0 {
                return Ok(None);
            }
            return Err(CrashInspectError::failed(
                "TAIL_REPLAY_MISSING",
                format!(
                    "expected tail replay `{}` is missing from crash bundle `{}`",
                    expected.path,
                    normalize_display_path(crash_bundle_dir)
                ),
            ));
        }
        Err(err) => {
            return Err(CrashInspectError::io(
                "TAIL_REPLAY_IO_ERROR",
                format!(
                    "cannot stat tail replay `{}`: {err}",
                    normalize_display_path(&tail_path)
                ),
            ));
        }
    };

    if !meta.is_file() {
        return Err(CrashInspectError::failed(
            "TAIL_REPLAY_NOT_A_FILE",
            format!(
                "tail replay `{}` is not a regular file",
                normalize_display_path(&tail_path)
            ),
        ));
    }
    if meta.len() > MAX_REPLAY_FILE_BYTES {
        return Err(CrashInspectError::failed(
            "TAIL_REPLAY_TOO_LARGE",
            format!(
                "tail replay `{}` size {} exceeds maximum allowed size of {MAX_REPLAY_FILE_BYTES} bytes",
                expected.path,
                meta.len()
            ),
        ));
    }

    let bytes = fs::read(&tail_path).map_err(|err| {
        CrashInspectError::io(
            "TAIL_REPLAY_IO_ERROR",
            format!(
                "failed to read tail replay `{}`: {err}",
                normalize_display_path(&tail_path)
            ),
        )
    })?;

    let actual_blake3 = encode_hex(&blake3_hash(&bytes));
    if actual_blake3 != expected.blake3 {
        return Err(CrashInspectError::mismatch(
            "TAIL_REPLAY_HASH_MISMATCH",
            format!(
                "tail replay `{}` blake3 mismatch: diagnostic={} actual={actual_blake3}",
                expected.path, expected.blake3
            ),
        ));
    }
    if bytes.len() != expected.bytes {
        return Err(CrashInspectError::mismatch(
            "TAIL_REPLAY_SIZE_MISMATCH",
            format!(
                "tail replay `{}` size mismatch: diagnostic={} actual={}",
                expected.path,
                expected.bytes,
                bytes.len()
            ),
        ));
    }

    let replay = ReplayFile::from_bytes(&bytes).map_err(|err| {
        CrashInspectError::failed(
            "TAIL_REPLAY_INVALID",
            format!("tail replay `{}` failed to decode: {err}", expected.path),
        )
    })?;

    Ok(Some(CrashTailReplayInspection {
        path: expected.path.clone(),
        verified: true,
        bytes: bytes.len(),
        expected_blake3: expected.blake3.clone(),
        actual_blake3,
        format_version: replay.header.format_version,
        seed: replay.header.seed,
        map_id: replay.header.map_id,
        tick_hz: replay.header.tick_hz,
        final_tick: replay.final_tick,
        checkpoint_count: replay.checkpoints.len(),
        delta_frame_count: replay.frames.len(),
    }))
}

fn verify_symbol_bundle_against_diagnostic(
    symbols_dir: &Path,
    diagnostic: &CrashDiagnosticDocument,
) -> Result<SymbolBundleManifest, CrashInspectError> {
    let sym_meta = fs::metadata(symbols_dir).map_err(|err| {
        CrashInspectError::io(
            "SYMBOLS_DIR_INVALID",
            format!(
                "cannot access symbols directory `{}`: {err}",
                normalize_display_path(symbols_dir)
            ),
        )
    })?;
    if !sym_meta.is_dir() {
        return Err(CrashInspectError::failed(
            "SYMBOLS_DIR_INVALID",
            format!(
                "symbols path `{}` is not a directory",
                normalize_display_path(symbols_dir)
            ),
        ));
    }

    let manifest_path = symbols_dir.join(SYMBOL_BUNDLE_MANIFEST_FILE);
    let raw = read_bounded_utf8_file(
        &manifest_path,
        MAX_CRASH_DIAGNOSTIC_BYTES,
        "SYMBOL_MANIFEST_MISSING",
        "SYMBOL_MANIFEST_TOO_LARGE",
    )?;
    let manifest = SymbolBundleManifest::from_json_str(&raw)
        .map_err(|err| CrashInspectError::failed(err.code, err.message))?;

    let sym_input = &diagnostic.symbolization_input;
    if manifest.build_id != sym_input.build_id
        || manifest.binary_blake3 != sym_input.binary_blake3
        || manifest.target_triple != sym_input.target_triple
    {
        return Err(CrashInspectError::mismatch(
            "SYMBOL_TRIPLE_MISMATCH",
            format!(
                "crash vs symbol bundle triple mismatch: crash=(build_id={}, binary_blake3={}, target_triple={}) vs symbols=(build_id={}, binary_blake3={}, target_triple={})",
                sym_input.build_id,
                sym_input.binary_blake3,
                sym_input.target_triple,
                manifest.build_id,
                manifest.binary_blake3,
                manifest.target_triple
            ),
        ));
    }

    for entry in &manifest.symbols {
        let full_path = symbols_dir.join(&entry.path);
        let bytes = fs::read(&full_path).map_err(|err| {
            CrashInspectError::mismatch(
                "SYMBOL_FILE_MISSING",
                format!("registered symbol `{}` cannot be read: {err}", entry.path),
            )
        })?;
        if bytes.len() as u64 != entry.bytes {
            return Err(CrashInspectError::mismatch(
                "SYMBOL_SIZE_MISMATCH",
                format!(
                    "symbol `{}` size mismatch: manifest={} actual={}",
                    entry.path,
                    entry.bytes,
                    bytes.len()
                ),
            ));
        }
        let actual_blake3 = encode_hex(&blake3_hash(&bytes));
        if actual_blake3 != entry.blake3 {
            return Err(CrashInspectError::mismatch(
                "SYMBOL_HASH_MISMATCH",
                format!(
                    "symbol `{}` blake3 mismatch: manifest={} actual={actual_blake3}",
                    entry.path, entry.blake3
                ),
            ));
        }
    }

    Ok(manifest)
}

fn build_symbolization_commands(
    diagnostic: &CrashDiagnosticDocument,
    symbols_dir: Option<&Path>,
    symbol_manifest: Option<&SymbolBundleManifest>,
) -> Vec<SymbolizationGuidance> {
    let offsets: Vec<&str> = diagnostic
        .symbolization_input
        .frames
        .iter()
        .map(|frame| {
            if frame.relative_offset.is_empty() || frame.relative_offset == "0x0" {
                frame.instruction_addr.as_str()
            } else {
                frame.relative_offset.as_str()
            }
        })
        .filter(|addr| !addr.is_empty())
        .collect();
    let offset_args = if offsets.is_empty() {
        String::from("<relative_offset>")
    } else {
        offsets.join(" ")
    };

    let primary_base = diagnostic
        .symbolization_input
        .frames
        .iter()
        .find(|f| !f.module_base_addr.is_empty() && f.module_base_addr != "0x0")
        .map_or("<module_base_addr>", |f| f.module_base_addr.as_str());
    let instruction_addrs: Vec<&str> = diagnostic
        .symbolization_input
        .frames
        .iter()
        .map(|f| f.instruction_addr.as_str())
        .filter(|addr| !addr.is_empty())
        .collect();
    let ip_args = if instruction_addrs.is_empty() {
        String::from("<instruction_addr>")
    } else {
        instruction_addrs.join(" ")
    };

    let mut guidance = Vec::new();
    let triple_lower = diagnostic.target_triple.to_ascii_lowercase();

    if let (Some(sym_dir), Some(manifest)) = (symbols_dir, symbol_manifest) {
        let sym_root = normalize_display_path(sym_dir);
        for entry in &manifest.symbols {
            let resolved_path = format!("{sym_root}/{}", entry.path);
            match entry.format {
                SymbolFormat::Dwarf => {
                    guidance.push(SymbolizationGuidance {
                        tool: "llvm-symbolizer",
                        symbol_path: resolved_path.clone(),
                        command: format!("llvm-symbolizer --obj={resolved_path} {offset_args}"),
                    });
                    guidance.push(SymbolizationGuidance {
                        tool: "addr2line",
                        symbol_path: resolved_path.clone(),
                        command: format!("addr2line -e {resolved_path} -f -C {offset_args}"),
                    });
                }
                SymbolFormat::Dsym => {
                    guidance.push(SymbolizationGuidance {
                        tool: "atos",
                        symbol_path: resolved_path.clone(),
                        command: format!("atos -o {resolved_path} -l {primary_base} {ip_args}"),
                    });
                    guidance.push(SymbolizationGuidance {
                        tool: "llvm-symbolizer",
                        symbol_path: resolved_path.clone(),
                        command: format!("llvm-symbolizer --obj={resolved_path} {offset_args}"),
                    });
                }
                SymbolFormat::Pdb => {
                    guidance.push(SymbolizationGuidance {
                        tool: "llvm-symbolizer",
                        symbol_path: resolved_path.clone(),
                        command: format!("llvm-symbolizer --obj={resolved_path} {offset_args}"),
                    });
                }
            }
        }
        if !guidance.is_empty() {
            return guidance;
        }
    }

    if triple_lower.contains("apple") || triple_lower.contains("darwin") {
        let placeholder = String::from("<symbols_dir>/symbols/<app>.dSYM");
        guidance.push(SymbolizationGuidance {
            tool: "atos",
            symbol_path: placeholder.clone(),
            command: format!("atos -o {placeholder} -l {primary_base} {ip_args}"),
        });
        guidance.push(SymbolizationGuidance {
            tool: "llvm-symbolizer",
            symbol_path: placeholder.clone(),
            command: format!("llvm-symbolizer --obj={placeholder} {offset_args}"),
        });
    } else if triple_lower.contains("windows") {
        let placeholder = String::from("<symbols_dir>/symbols/<app>.pdb");
        guidance.push(SymbolizationGuidance {
            tool: "llvm-symbolizer",
            symbol_path: placeholder.clone(),
            command: format!("llvm-symbolizer --obj={placeholder} {offset_args}"),
        });
    } else {
        let placeholder = String::from("<symbols_dir>/symbols/<app>.debug");
        guidance.push(SymbolizationGuidance {
            tool: "llvm-symbolizer",
            symbol_path: placeholder.clone(),
            command: format!("llvm-symbolizer --obj={placeholder} {offset_args}"),
        });
        guidance.push(SymbolizationGuidance {
            tool: "addr2line",
            symbol_path: placeholder.clone(),
            command: format!("addr2line -e {placeholder} -f -C {offset_args}"),
        });
    }

    guidance
}

fn build_repro_commands(bundle_dir: &str, tail_rel_path: &str) -> Vec<String> {
    let tail_full = format!("{bundle_dir}/{tail_rel_path}");
    vec![
        format!("unbound-engine-hub replay-inspect {tail_full}"),
        format!("unbound-engine-hub replay-diff <baseline.replay> {tail_full} --window-overlap"),
    ]
}

fn read_bounded_utf8_file(
    path: &Path,
    max_bytes: u64,
    missing_code: &'static str,
    too_large_code: &'static str,
) -> Result<String, CrashInspectError> {
    let meta = fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            CrashInspectError::failed(
                missing_code,
                format!(
                    "required file `{}` is missing",
                    normalize_display_path(path)
                ),
            )
        } else {
            CrashInspectError::io(
                missing_code,
                format!(
                    "cannot access file `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        }
    })?;
    if !meta.is_file() {
        return Err(CrashInspectError::failed(
            missing_code,
            format!(
                "path `{}` is not a regular file",
                normalize_display_path(path)
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err(CrashInspectError::failed(
            too_large_code,
            format!(
                "file `{}` exceeds maximum allowed size of {max_bytes} bytes",
                normalize_display_path(path)
            ),
        ));
    }
    fs::read_to_string(path).map_err(|err| {
        CrashInspectError::io(
            "IO_ERROR",
            format!("failed to read `{}`: {err}", normalize_display_path(path)),
        )
    })
}

fn require_object<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, CrashInspectError> {
    obj.get(key)
        .and_then(|value| value.as_object().ok())
        .ok_or_else(|| {
            CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` missing object field `{key}`"),
            )
        })
}

fn require_array<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a [ParsedJson], CrashInspectError> {
    obj.get(key)
        .and_then(|value| value.as_array().ok())
        .ok_or_else(|| {
            CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` missing array field `{key}`"),
            )
        })
}

fn require_string(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashInspectError> {
    let Some(text) = obj.get(key).and_then(|value| value.as_str().ok()) else {
        return Err(CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` missing string field `{key}`"),
        ));
    };
    if text.contains('\0') {
        return Err(CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` must not contain NUL bytes"),
        ));
    }
    Ok(text.to_owned())
}

fn require_non_empty_string(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashInspectError> {
    let text = require_string(obj, key)?;
    if text.trim().is_empty() {
        return Err(CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` must be non-empty"),
        ));
    }
    Ok(text)
}

fn require_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, CrashInspectError> {
    obj.get(key)
        .and_then(|value| value.as_bool().ok())
        .ok_or_else(|| {
            CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` missing boolean field `{key}`"),
            )
        })
}

fn require_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, CrashInspectError> {
    obj.get(key)
        .and_then(|value| value.as_u64().ok())
        .ok_or_else(|| {
            CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` missing unsigned integer field `{key}`"),
            )
        })
}

fn require_usize(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<usize, CrashInspectError> {
    let raw = require_u64(obj, key)?;
    usize::try_from(raw).map_err(|_| {
        CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` out of usize range: {raw}"),
        )
    })
}

fn require_blake3_hex(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashInspectError> {
    let raw = require_non_empty_string(obj, key)?;
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!(
                "`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` must be a 64-character lowercase hex blake3 digest"
            ),
        ));
    }
    Ok(raw)
}

fn require_canonical_rel_path(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashInspectError> {
    let raw = require_non_empty_string(obj, key)?;
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') {
        return Err(CrashInspectError::failed(
            "DIAGNOSTIC_INVALID",
            format!("`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` has non-canonical path `{raw}`"),
        ));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CrashInspectError::failed(
                "DIAGNOSTIC_INVALID",
                format!(
                    "`{CRASH_DIAGNOSTIC_FILE_NAME}` field `{key}` has invalid path segment in `{raw}`"
                ),
            ));
        }
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::CrashInspectError;

    fn propagate(result: Result<(), CrashInspectError>) -> Result<(), Box<dyn Error>> {
        result?;
        Ok(())
    }

    #[test]
    fn crash_inspect_error_implements_display_and_std_error() {
        let failed = CrashInspectError::failed("DIAGNOSTIC_INVALID", "missing field");
        assert_eq!(failed.to_string(), "DIAGNOSTIC_INVALID: missing field");
        assert!(failed.source().is_none());
        assert!(propagate(Err(failed)).is_err());

        let io_err = CrashInspectError::io("IO_ERROR", "permission denied");
        assert_eq!(io_err.to_string(), "IO_ERROR: permission denied");
        assert!(io_err.source().is_none());
        assert!(propagate(Err(io_err)).is_err());

        let mismatch = CrashInspectError::mismatch("HASH_MISMATCH", "world hash diverged");
        assert_eq!(mismatch.to_string(), "HASH_MISMATCH: world hash diverged");
        assert!(mismatch.source().is_none());
        assert!(propagate(Err(mismatch)).is_err());
    }
}

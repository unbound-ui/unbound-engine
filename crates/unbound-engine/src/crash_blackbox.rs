use std::any::Any;
use std::backtrace::Backtrace;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::Write as _;
use std::panic::{UnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use unbound_app::crash::{CrashRuntimeBuilder, PanicReport};
use unbound_engine_core::{LayeredWorldHash, blake3_hash, hash_to_hex, hex_to_hash};
use unbound_engine_input::{
    ActionSnapshot, ActiveInputDevice, InputDeviceTracker, InputError, ReplayHeader,
    ReplayTailWindow,
};

pub const CRASH_DIAGNOSTIC_SCHEMA_VERSION: u64 = 1;
pub const CRASH_BUNDLE_DIR_NAME: &str = "crash-bundle";
pub const CRASH_DIAGNOSTIC_FILE_NAME: &str = "crash-diagnostic.json";
pub const TAIL_REPLAY_FILE_NAME: &str = "tail.replay";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashBlackboxError {
    InvalidConfig(String),
    Disabled,
    Reentered,
    LockContended,
    Poisoned,
    Input(InputError),
    Io(String),
    JsonParse(String),
}

impl fmt::Display for CrashBlackboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid crash blackbox config: {msg}"),
            Self::Disabled => write!(f, "crash blackbox recorder is disabled"),
            Self::Reentered => write!(f, "crash blackbox capture already in progress"),
            Self::LockContended => write!(f, "crash blackbox state lock is contended"),
            Self::Poisoned => write!(f, "crash blackbox state lock is poisoned"),
            Self::Input(err) => write!(f, "replay tail window error: {err}"),
            Self::Io(msg) => write!(f, "crash blackbox I/O error: {msg}"),
            Self::JsonParse(msg) => write!(f, "crash diagnostic JSON parse error: {msg}"),
        }
    }
}

impl std::error::Error for CrashBlackboxError {}

impl From<InputError> for CrashBlackboxError {
    fn from(value: InputError) -> Self {
        Self::Input(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashBlackboxConfig {
    pub enabled: bool,
    pub output_dir: PathBuf,
    pub max_tail_ticks: usize,
    pub max_bytes: usize,
    pub build_id: String,
    pub target_triple: String,
}

impl CrashBlackboxConfig {
    pub fn validate(&self) -> Result<(), CrashBlackboxError> {
        if self.output_dir.as_os_str().is_empty() {
            return Err(CrashBlackboxError::InvalidConfig(
                "output_dir must not be empty".to_owned(),
            ));
        }
        if self.max_tail_ticks == 0 {
            return Err(CrashBlackboxError::InvalidConfig(
                "max_tail_ticks must be > 0".to_owned(),
            ));
        }
        if self.max_bytes == 0 {
            return Err(CrashBlackboxError::InvalidConfig(
                "max_bytes must be > 0".to_owned(),
            ));
        }
        if self.build_id.trim().is_empty() {
            return Err(CrashBlackboxError::InvalidConfig(
                "build_id must not be empty".to_owned(),
            ));
        }
        if self.target_triple.trim().is_empty() {
            return Err(CrashBlackboxError::InvalidConfig(
                "target_triple must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InputDeviceSummary {
    pub device_id: String,
    pub kind: String,
    pub family: String,
    pub name: String,
    pub connected: bool,
    pub active: bool,
}

#[must_use]
pub fn summarize_input_devices(tracker: &InputDeviceTracker) -> Vec<InputDeviceSummary> {
    let active = tracker.active_device();
    let mut devices = Vec::new();
    devices.push(InputDeviceSummary {
        device_id: "keyboard_mouse".to_owned(),
        kind: "keyboard_mouse".to_owned(),
        family: "generic".to_owned(),
        name: "Keyboard & Mouse".to_owned(),
        connected: true,
        active: matches!(active, ActiveInputDevice::KeyboardMouse),
    });

    for id in tracker.connected_gamepad_ids() {
        let is_active =
            matches!(active, ActiveInputDevice::Gamepad { id: active_id, .. } if active_id == id);
        let (family, name) = match tracker.gamepad_info(id) {
            Some(info) => (info.family.as_str().to_owned(), info.name.clone()),
            None => ("generic".to_owned(), format!("gamepad-{}", id.0)),
        };
        devices.push(InputDeviceSummary {
            device_id: format!("gamepad:{}", id.0),
            kind: "gamepad".to_owned(),
            family,
            name,
            connected: true,
            active: is_active,
        });
    }

    devices.sort();
    devices
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayeredWorldHashHex {
    pub ecs_hash: String,
    pub physics_hash: String,
    pub nav_hash: String,
    pub input_hash: String,
    pub rng_clock_hash: String,
    pub animation_hash: String,
    pub world_hash: String,
}

impl LayeredWorldHashHex {
    #[must_use]
    pub fn from_layered(hash: &LayeredWorldHash) -> Self {
        Self {
            ecs_hash: hash_to_hex(&hash.ecs_hash),
            physics_hash: hash_to_hex(&hash.physics_hash),
            nav_hash: hash_to_hex(&hash.nav_hash),
            input_hash: hash_to_hex(&hash.input_hash),
            rng_clock_hash: hash_to_hex(&hash.rng_clock_hash),
            animation_hash: hash_to_hex(&hash.animation_hash),
            world_hash: hash_to_hex(&hash.world_hash),
        }
    }

    pub fn to_layered(&self) -> Result<LayeredWorldHash, CrashBlackboxError> {
        let parse = |name: &str, hex: &str| -> Result<[u8; 32], CrashBlackboxError> {
            hex_to_hash(hex).ok_or_else(|| {
                CrashBlackboxError::JsonParse(format!("invalid 64-char hex hash for `{name}`"))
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
            return Err(CrashBlackboxError::JsonParse(
                "layered_world_hash integrity verification failed".to_owned(),
            ));
        }
        Ok(layered)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailReplayMetadata {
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
pub struct BacktraceFrame {
    pub index: usize,
    pub instruction_addr: String,
    pub module_name: String,
    pub module_base_addr: String,
    pub relative_offset: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolizationInput {
    pub build_id: String,
    pub binary_blake3: String,
    pub target_triple: String,
    pub frames: Vec<BacktraceFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashDiagnosticDocument {
    pub schema_version: u64,
    pub panic_summary: String,
    pub engine_version: String,
    pub build_id: String,
    pub target_triple: String,
    pub last_tick: u64,
    pub layered_world_hash: LayeredWorldHashHex,
    pub active_scene: String,
    pub input_devices: Vec<InputDeviceSummary>,
    pub tail_replay: TailReplayMetadata,
    pub symbolization_input: SymbolizationInput,
}

impl CrashDiagnosticDocument {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut out = self.to_json_value().to_pretty_string();
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, CrashBlackboxError> {
        let parsed = ParsedJson::parse(raw)?;
        let obj = parsed.as_object().ok_or_else(|| {
            CrashBlackboxError::JsonParse("root must be a JSON object".to_owned())
        })?;

        let schema_version = require_u64(obj, "schema_version")?;
        if schema_version != CRASH_DIAGNOSTIC_SCHEMA_VERSION {
            return Err(CrashBlackboxError::JsonParse(format!(
                "unsupported schema_version {schema_version} (expected {CRASH_DIAGNOSTIC_SCHEMA_VERSION})"
            )));
        }

        let panic_summary = require_string(obj, "panic_summary")?;
        let engine_version = require_string(obj, "engine_version")?;
        let build_id = require_non_empty_string(obj, "build_id")?;
        let target_triple = require_non_empty_string(obj, "target_triple")?;
        let last_tick = require_u64(obj, "last_tick")?;
        let active_scene = require_string(obj, "active_scene")?;

        let hash_obj = require_object(obj, "layered_world_hash")?;
        let layered_world_hash = LayeredWorldHashHex {
            ecs_hash: require_blake3_hex(hash_obj, "ecs_hash")?,
            physics_hash: require_blake3_hex(hash_obj, "physics_hash")?,
            nav_hash: require_blake3_hex(hash_obj, "nav_hash")?,
            input_hash: require_blake3_hex(hash_obj, "input_hash")?,
            rng_clock_hash: require_blake3_hex(hash_obj, "rng_clock_hash")?,
            animation_hash: require_blake3_hex(hash_obj, "animation_hash")?,
            world_hash: require_blake3_hex(hash_obj, "world_hash")?,
        };

        let devices_arr = require_array(obj, "input_devices")?;
        let mut input_devices = Vec::with_capacity(devices_arr.len());
        for item in devices_arr {
            let dev_obj = item.as_object().ok_or_else(|| {
                CrashBlackboxError::JsonParse("input_devices item must be an object".to_owned())
            })?;
            input_devices.push(InputDeviceSummary {
                device_id: require_string(dev_obj, "device_id")?,
                kind: require_string(dev_obj, "kind")?,
                family: require_string(dev_obj, "family")?,
                name: require_string(dev_obj, "name")?,
                connected: require_bool(dev_obj, "connected")?,
                active: require_bool(dev_obj, "active")?,
            });
        }

        let tail_obj = require_object(obj, "tail_replay")?;
        let tail_replay = TailReplayMetadata {
            path: require_non_empty_string(tail_obj, "path")?,
            anchor_tick: require_u64(tail_obj, "anchor_tick")?,
            first_tick: require_u64(tail_obj, "first_tick")?,
            last_tick: require_u64(tail_obj, "last_tick")?,
            frame_count: require_usize(tail_obj, "frame_count")?,
            dropped_frames: require_u64(tail_obj, "dropped_frames")?,
            bytes: require_usize(tail_obj, "bytes")?,
            blake3: require_blake3_hex(tail_obj, "blake3")?,
        };

        let sym_obj = require_object(obj, "symbolization_input")?;
        let frames_arr = require_array(sym_obj, "frames")?;
        let mut frames = Vec::with_capacity(frames_arr.len());
        for item in frames_arr {
            let frame_obj = item.as_object().ok_or_else(|| {
                CrashBlackboxError::JsonParse(
                    "symbolization_input.frames item must be an object".to_owned(),
                )
            })?;
            frames.push(BacktraceFrame {
                index: require_usize(frame_obj, "index")?,
                instruction_addr: require_string(frame_obj, "instruction_addr")?,
                module_name: require_string(frame_obj, "module_name")?,
                module_base_addr: require_string(frame_obj, "module_base_addr")?,
                relative_offset: require_string(frame_obj, "relative_offset")?,
            });
        }
        let symbolization_input = SymbolizationInput {
            build_id: require_non_empty_string(sym_obj, "build_id")?,
            binary_blake3: require_blake3_hex(sym_obj, "binary_blake3")?,
            target_triple: require_non_empty_string(sym_obj, "target_triple")?,
            frames,
        };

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
            symbolization_input,
        })
    }

    fn to_json_value(&self) -> JsonValue {
        let layered_json = JsonValue::object([
            (
                "animation_hash",
                JsonValue::string(self.layered_world_hash.animation_hash.clone()),
            ),
            (
                "ecs_hash",
                JsonValue::string(self.layered_world_hash.ecs_hash.clone()),
            ),
            (
                "input_hash",
                JsonValue::string(self.layered_world_hash.input_hash.clone()),
            ),
            (
                "nav_hash",
                JsonValue::string(self.layered_world_hash.nav_hash.clone()),
            ),
            (
                "physics_hash",
                JsonValue::string(self.layered_world_hash.physics_hash.clone()),
            ),
            (
                "rng_clock_hash",
                JsonValue::string(self.layered_world_hash.rng_clock_hash.clone()),
            ),
            (
                "world_hash",
                JsonValue::string(self.layered_world_hash.world_hash.clone()),
            ),
        ]);

        let devices_json = self
            .input_devices
            .iter()
            .map(|dev| {
                JsonValue::object([
                    ("active", JsonValue::Bool(dev.active)),
                    ("connected", JsonValue::Bool(dev.connected)),
                    ("device_id", JsonValue::string(dev.device_id.clone())),
                    ("family", JsonValue::string(dev.family.clone())),
                    ("kind", JsonValue::string(dev.kind.clone())),
                    ("name", JsonValue::string(dev.name.clone())),
                ])
            })
            .collect();

        let tail_json = JsonValue::object([
            ("anchor_tick", JsonValue::U64(self.tail_replay.anchor_tick)),
            ("blake3", JsonValue::string(self.tail_replay.blake3.clone())),
            ("bytes", JsonValue::U64(self.tail_replay.bytes as u64)),
            (
                "dropped_frames",
                JsonValue::U64(self.tail_replay.dropped_frames),
            ),
            ("first_tick", JsonValue::U64(self.tail_replay.first_tick)),
            (
                "frame_count",
                JsonValue::U64(self.tail_replay.frame_count as u64),
            ),
            ("last_tick", JsonValue::U64(self.tail_replay.last_tick)),
            ("path", JsonValue::string(self.tail_replay.path.clone())),
        ]);

        let frames_json = self
            .symbolization_input
            .frames
            .iter()
            .map(|frame| {
                JsonValue::object([
                    ("index", JsonValue::U64(frame.index as u64)),
                    (
                        "instruction_addr",
                        JsonValue::string(frame.instruction_addr.clone()),
                    ),
                    (
                        "module_base_addr",
                        JsonValue::string(frame.module_base_addr.clone()),
                    ),
                    ("module_name", JsonValue::string(frame.module_name.clone())),
                    (
                        "relative_offset",
                        JsonValue::string(frame.relative_offset.clone()),
                    ),
                ])
            })
            .collect();

        let sym_json = JsonValue::object([
            (
                "binary_blake3",
                JsonValue::string(self.symbolization_input.binary_blake3.clone()),
            ),
            (
                "build_id",
                JsonValue::string(self.symbolization_input.build_id.clone()),
            ),
            ("frames", JsonValue::Array(frames_json)),
            (
                "target_triple",
                JsonValue::string(self.symbolization_input.target_triple.clone()),
            ),
        ]);

        JsonValue::object([
            ("active_scene", JsonValue::string(self.active_scene.clone())),
            ("build_id", JsonValue::string(self.build_id.clone())),
            (
                "engine_version",
                JsonValue::string(self.engine_version.clone()),
            ),
            ("input_devices", JsonValue::Array(devices_json)),
            ("last_tick", JsonValue::U64(self.last_tick)),
            ("layered_world_hash", layered_json),
            (
                "panic_summary",
                JsonValue::string(self.panic_summary.clone()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("symbolization_input", sym_json),
            ("tail_replay", tail_json),
            (
                "target_triple",
                JsonValue::string(self.target_triple.clone()),
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashBundleOutput {
    pub bundle_dir: PathBuf,
    pub diagnostic_path: PathBuf,
    pub tail_replay_path: PathBuf,
    pub diagnostic: CrashDiagnosticDocument,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashCaptureOutcome {
    pub panic_summary: String,
    pub capture_result: Result<Box<CrashBundleOutput>, CrashBlackboxError>,
}

#[derive(Debug)]
struct BlackboxInner {
    engine_version: String,
    last_tick: u64,
    layered_world_hash: LayeredWorldHash,
    active_scene: String,
    input_devices: Vec<InputDeviceSummary>,
    tail_window: ReplayTailWindow,
}

#[derive(Debug, Clone)]
struct DumpSnapshot {
    engine_version: String,
    last_tick: u64,
    layered_world_hash: LayeredWorldHash,
    active_scene: String,
    input_devices: Vec<InputDeviceSummary>,
    tail_export: unbound_engine_input::ReplayTailExport,
}

struct ReentrancyGuard<'a>(&'a AtomicBool);

impl Drop for ReentrancyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub fn compute_current_binary_blake3() -> Result<String, CrashBlackboxError> {
    let exe_path = std::env::current_exe().map_err(|err| {
        CrashBlackboxError::Io(format!("failed to locate current executable: {err}"))
    })?;
    let bytes = fs::read(&exe_path).map_err(|err| {
        CrashBlackboxError::Io(format!(
            "failed to read current executable `{}`: {err}",
            exe_path.display()
        ))
    })?;
    Ok(hash_to_hex(&blake3_hash(&bytes)))
}

#[derive(Debug)]
pub struct CrashBlackboxRecorder {
    config: CrashBlackboxConfig,
    binary_blake3: String,
    capturing: AtomicBool,
    bundle_seq: AtomicU64,
    inner: Mutex<BlackboxInner>,
}

impl CrashBlackboxRecorder {
    pub fn new(
        config: CrashBlackboxConfig,
        replay_header: ReplayHeader,
    ) -> Result<Self, CrashBlackboxError> {
        let binary_blake3 = compute_current_binary_blake3()?;
        Self::new_with_binary_blake3(config, replay_header, binary_blake3)
    }

    pub fn new_with_binary_blake3(
        config: CrashBlackboxConfig,
        replay_header: ReplayHeader,
        binary_blake3: String,
    ) -> Result<Self, CrashBlackboxError> {
        config.validate()?;
        validate_blake3_hex("binary_blake3", &binary_blake3)?;
        let engine_version = replay_header.engine_version.clone();
        let initial_layered = replay_header.initial_layered_hash.unwrap_or_default();
        let active_scene = replay_header.map_id.clone();
        let tail_window =
            ReplayTailWindow::new(replay_header, config.max_tail_ticks, config.max_bytes)?;
        Ok(Self {
            config,
            binary_blake3,
            capturing: AtomicBool::new(false),
            bundle_seq: AtomicU64::new(0),
            inner: Mutex::new(BlackboxInner {
                engine_version,
                last_tick: 0,
                layered_world_hash: initial_layered,
                active_scene,
                input_devices: Vec::new(),
                tail_window,
            }),
        })
    }

    #[must_use]
    pub fn config(&self) -> &CrashBlackboxConfig {
        &self.config
    }

    #[must_use]
    pub fn binary_blake3(&self) -> &str {
        &self.binary_blake3
    }

    pub fn record_tick_boundary(
        &self,
        tick: u64,
        layered_world_hash: LayeredWorldHash,
        active_scene: impl Into<String>,
        input_snapshot: &ActionSnapshot,
        mut input_devices: Vec<InputDeviceSummary>,
        record_checkpoint: bool,
    ) -> Result<(), CrashBlackboxError> {
        if !layered_world_hash.verify_world_hash() {
            return Err(CrashBlackboxError::Input(
                InputError::InvalidLayeredWorldHash { tick: Some(tick) },
            ));
        }
        input_devices.sort();
        let mut guard = match self.inner.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => return Err(CrashBlackboxError::LockContended),
            Err(TryLockError::Poisoned(_)) => return Err(CrashBlackboxError::Poisoned),
        };
        guard.tail_window.record_tick(input_snapshot)?;
        if record_checkpoint {
            guard
                .tail_window
                .record_layered_checkpoint(tick, layered_world_hash)?;
        }
        guard.last_tick = tick;
        guard.layered_world_hash = layered_world_hash;
        guard.active_scene = active_scene.into();
        guard.input_devices = input_devices;
        Ok(())
    }

    pub fn capture_crash(
        &self,
        panic_summary: &str,
        frames: Vec<BacktraceFrame>,
    ) -> Result<CrashBundleOutput, CrashBlackboxError> {
        if !self.config.enabled {
            return Err(CrashBlackboxError::Disabled);
        }
        if self
            .capturing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CrashBlackboxError::Reentered);
        }
        let _reentrancy_guard = ReentrancyGuard(&self.capturing);

        let snapshot = {
            let guard = match self.inner.try_lock() {
                Ok(g) => g,
                Err(TryLockError::WouldBlock) => return Err(CrashBlackboxError::LockContended),
                Err(TryLockError::Poisoned(_)) => return Err(CrashBlackboxError::Poisoned),
            };
            let tail_export = guard.tail_window.export_tail_replay(
                guard.last_tick,
                unbound_engine_input::fold_blake3_to_u64(&guard.layered_world_hash.world_hash),
                Some(guard.layered_world_hash),
            )?;
            DumpSnapshot {
                engine_version: guard.engine_version.clone(),
                last_tick: guard.last_tick,
                layered_world_hash: guard.layered_world_hash,
                active_scene: guard.active_scene.clone(),
                input_devices: guard.input_devices.clone(),
                tail_export,
            }
        };

        let seq = self.bundle_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let bundle_dir = self
            .config
            .output_dir
            .join(CRASH_BUNDLE_DIR_NAME)
            .join(format!("{seq}-tick-{}", snapshot.last_tick));
        fs::create_dir_all(&bundle_dir).map_err(|err| {
            CrashBlackboxError::Io(format!(
                "failed to create crash bundle dir `{}`: {err}",
                bundle_dir.display()
            ))
        })?;

        let tail_bytes = snapshot.tail_export.replay.to_bytes();
        let tail_blake3 = hash_to_hex(&blake3_hash(&tail_bytes));
        let tail_replay_path = bundle_dir.join(TAIL_REPLAY_FILE_NAME);
        write_file_atomic(&tail_replay_path, &tail_bytes)?;

        let diagnostic = CrashDiagnosticDocument {
            schema_version: CRASH_DIAGNOSTIC_SCHEMA_VERSION,
            panic_summary: panic_summary.to_owned(),
            engine_version: snapshot.engine_version,
            build_id: self.config.build_id.clone(),
            target_triple: self.config.target_triple.clone(),
            last_tick: snapshot.last_tick,
            layered_world_hash: LayeredWorldHashHex::from_layered(&snapshot.layered_world_hash),
            active_scene: snapshot.active_scene,
            input_devices: snapshot.input_devices,
            tail_replay: TailReplayMetadata {
                path: TAIL_REPLAY_FILE_NAME.to_owned(),
                anchor_tick: snapshot.tail_export.anchor_tick,
                first_tick: snapshot.tail_export.first_tick,
                last_tick: snapshot.tail_export.last_tick,
                frame_count: snapshot.tail_export.frame_count,
                dropped_frames: snapshot.tail_export.dropped_frames,
                bytes: tail_bytes.len(),
                blake3: tail_blake3,
            },
            symbolization_input: SymbolizationInput {
                build_id: self.config.build_id.clone(),
                binary_blake3: self.binary_blake3.clone(),
                target_triple: self.config.target_triple.clone(),
                frames,
            },
        };

        let diagnostic_json = diagnostic.to_json_string();
        let diagnostic_path = bundle_dir.join(CRASH_DIAGNOSTIC_FILE_NAME);
        write_file_atomic(&diagnostic_path, diagnostic_json.as_bytes())?;

        Ok(CrashBundleOutput {
            bundle_dir,
            diagnostic_path,
            tail_replay_path,
            diagnostic,
        })
    }

    pub fn capture_crash_with_backtrace(
        &self,
        panic_summary: &str,
    ) -> Result<CrashBundleOutput, CrashBlackboxError> {
        let bt = Backtrace::force_capture();
        let frames = extract_raw_backtrace_frames(&bt.to_string());
        self.capture_crash(panic_summary, frames)
    }

    pub fn run_guarded<F, R>(&self, f: F) -> Result<R, CrashCaptureOutcome>
    where
        F: FnOnce() -> R + UnwindSafe,
    {
        match catch_unwind(f) {
            Ok(value) => Ok(value),
            Err(payload) => {
                let panic_summary = extract_panic_payload_summary(payload.as_ref());
                let capture_result = self
                    .capture_crash_with_backtrace(&panic_summary)
                    .map(Box::new);
                Err(CrashCaptureOutcome {
                    panic_summary,
                    capture_result,
                })
            }
        }
    }

    pub fn with_locked_state<F, R>(&self, f: F) -> Result<R, CrashBlackboxError>
    where
        F: FnOnce() -> R,
    {
        let _guard = match self.inner.try_lock() {
            Ok(g) => g,
            Err(TryLockError::WouldBlock) => return Err(CrashBlackboxError::LockContended),
            Err(TryLockError::Poisoned(_)) => return Err(CrashBlackboxError::Poisoned),
        };
        Ok(f())
    }

    pub fn with_reentrancy_active<F, R>(&self, f: F) -> Result<R, CrashBlackboxError>
    where
        F: FnOnce() -> R,
    {
        if self
            .capturing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CrashBlackboxError::Reentered);
        }
        let _guard = ReentrancyGuard(&self.capturing);
        Ok(f())
    }
}

#[must_use]
pub fn attach_blackbox_to_crash_runtime(
    builder: CrashRuntimeBuilder,
    recorder: Arc<CrashBlackboxRecorder>,
) -> CrashRuntimeBuilder {
    builder.on_panic(Arc::new(move |report: &PanicReport| {
        let summary = format!("{} @ {}", report.message, report.location);
        let frames = extract_raw_backtrace_frames(&report.backtrace);
        let _ = recorder.capture_crash(&summary, frames);
    }))
}

fn extract_panic_payload_summary(payload: &(dyn Any + Send)) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn extract_raw_backtrace_frames(backtrace_text: &str) -> Vec<BacktraceFrame> {
    let mut frames = Vec::new();
    for line in backtrace_text.lines() {
        for token in line.split_whitespace() {
            let trimmed = token.trim_matches(|ch: char| {
                matches!(ch, ',' | ';' | ':' | '(' | ')' | '[' | ']' | '<' | '>')
            });
            if let Some(hex) = trimmed.strip_prefix("0x")
                && !hex.is_empty()
                && hex.len() <= 16
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                frames.push(BacktraceFrame {
                    index: frames.len(),
                    instruction_addr: format!("0x{}", hex.to_ascii_lowercase()),
                    module_name: String::new(),
                    module_base_addr: "0x0".to_owned(),
                    relative_offset: "0x0".to_owned(),
                });
                break;
            }
        }
    }
    frames
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CrashBlackboxError> {
    let tmp_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .map_or_else(|| "blackbox.tmp".to_owned(), |name| format!("{name}.tmp"));
    let tmp_path = target.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CrashBlackboxError::Io(format!(
            "failed to write temp file `{}`: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CrashBlackboxError::Io(format!(
            "failed to atomically rename `{}` to `{}`: {err}",
            tmp_path.display(),
            target.display()
        )));
    }

    Ok(())
}

fn validate_blake3_hex(field: &str, value: &str) -> Result<(), CrashBlackboxError> {
    let valid = value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(CrashBlackboxError::InvalidConfig(format!(
            "`{field}` must be a 64-character lowercase hex blake3 digest"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum JsonValue {
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn string(value: String) -> Self {
        Self::String(value)
    }

    fn object<const N: usize>(entries: [(&str, JsonValue); N]) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_owned(), v);
        }
        Self::Object(map)
    }

    fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::U64(n) => {
                let _ = write!(out, "{n}");
            }
            Self::String(s) => write_json_escaped(out, s),
            Self::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (idx, item) in items.iter().enumerate() {
                    write_indent(out, indent + 2);
                    item.write_pretty(out, indent + 2);
                    if idx + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                write_indent(out, indent);
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let len = map.len();
                for (idx, (key, val)) in map.iter().enumerate() {
                    write_indent(out, indent + 2);
                    write_json_escaped(out, key);
                    out.push_str(": ");
                    val.write_pretty(out, indent + 2);
                    if idx + 1 < len {
                        out.push(',');
                    }
                    out.push('\n');
                }
                write_indent(out, indent);
                out.push('}');
            }
        }
    }
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone)]
enum ParsedJson {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<ParsedJson>),
    Object(BTreeMap<String, ParsedJson>),
}

impl ParsedJson {
    fn parse(raw: &str) -> Result<Self, CrashBlackboxError> {
        let mut parser = JsonParser {
            bytes: raw.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(CrashBlackboxError::JsonParse(
                "trailing characters after JSON value".to_owned(),
            ));
        }
        Ok(value)
    }

    fn as_object(&self) -> Option<&BTreeMap<String, ParsedJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[ParsedJson]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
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

    fn parse_value(&mut self) -> Result<ParsedJson, CrashBlackboxError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(CrashBlackboxError::JsonParse(
                "unexpected end of JSON input".to_owned(),
            ));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedJson::String),
            b't' => self.consume_literal(b"true", ParsedJson::Bool(true)),
            b'f' => self.consume_literal(b"false", ParsedJson::Bool(false)),
            b'n' => self.consume_literal(b"null", ParsedJson::Null),
            b'0'..=b'9' => self.parse_u64().map(ParsedJson::U64),
            _ => Err(CrashBlackboxError::JsonParse(format!(
                "unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
        }
    }

    fn consume_literal(
        &mut self,
        expected: &[u8],
        val: ParsedJson,
    ) -> Result<ParsedJson, CrashBlackboxError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(CrashBlackboxError::JsonParse(format!(
                "invalid literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<ParsedJson, CrashBlackboxError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CrashBlackboxError::JsonParse(format!(
                    "expected object key string at offset {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(CrashBlackboxError::JsonParse(format!(
                    "expected ':' after key `{key}`"
                )));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(CrashBlackboxError::JsonParse(format!(
                        "expected ',' or '}}' at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(ParsedJson::Object(map))
    }

    fn parse_array(&mut self) -> Result<ParsedJson, CrashBlackboxError> {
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
                    break;
                }
                _ => {
                    return Err(CrashBlackboxError::JsonParse(format!(
                        "expected ',' or ']' at offset {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(ParsedJson::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, CrashBlackboxError> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(CrashBlackboxError::JsonParse(
                            "unterminated escape sequence".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(CrashBlackboxError::JsonParse(
                                    "short \\u escape".to_owned(),
                                ));
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| {
                                    CrashBlackboxError::JsonParse(
                                        "invalid utf8 in \\u escape".to_owned(),
                                    )
                                })?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                CrashBlackboxError::JsonParse(
                                    "invalid hex in \\u escape".to_owned(),
                                )
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                CrashBlackboxError::JsonParse("invalid unicode scalar".to_owned())
                            })?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(CrashBlackboxError::JsonParse(format!(
                                "unsupported escape \\{}",
                                esc as char
                            )));
                        }
                    }
                }
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && self.bytes[self.pos] != b'"'
                        && self.bytes[self.pos] != b'\\'
                    {
                        self.pos += 1;
                    }
                    let slice =
                        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
                            CrashBlackboxError::JsonParse("invalid UTF-8 in JSON string".to_owned())
                        })?;
                    out.push_str(slice);
                }
            }
        }
        Err(CrashBlackboxError::JsonParse(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_u64(&mut self) -> Result<u64, CrashBlackboxError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CrashBlackboxError::JsonParse("invalid UTF-8 in integer".to_owned()))?;
        s.parse::<u64>()
            .map_err(|err| CrashBlackboxError::JsonParse(format!("invalid u64 `{s}`: {err}")))
    }
}

fn require_object<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, CrashBlackboxError> {
    obj.get(key)
        .and_then(ParsedJson::as_object)
        .ok_or_else(|| CrashBlackboxError::JsonParse(format!("missing object field `{key}`")))
}

fn require_array<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a [ParsedJson], CrashBlackboxError> {
    obj.get(key)
        .and_then(ParsedJson::as_array)
        .ok_or_else(|| CrashBlackboxError::JsonParse(format!("missing array field `{key}`")))
}

fn require_string(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashBlackboxError> {
    obj.get(key)
        .and_then(ParsedJson::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| CrashBlackboxError::JsonParse(format!("missing string field `{key}`")))
}

fn require_non_empty_string(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashBlackboxError> {
    let val = require_string(obj, key)?;
    if val.trim().is_empty() {
        return Err(CrashBlackboxError::JsonParse(format!(
            "field `{key}` must not be empty"
        )));
    }
    Ok(val)
}

fn require_blake3_hex(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<String, CrashBlackboxError> {
    let val = require_string(obj, key)?;
    validate_blake3_hex(key, &val).map_err(|err| CrashBlackboxError::JsonParse(err.to_string()))?;
    Ok(val)
}

fn require_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, CrashBlackboxError> {
    obj.get(key)
        .and_then(ParsedJson::as_u64)
        .ok_or_else(|| CrashBlackboxError::JsonParse(format!("missing integer field `{key}`")))
}

fn require_usize(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<usize, CrashBlackboxError> {
    let val = require_u64(obj, key)?;
    usize::try_from(val)
        .map_err(|_| CrashBlackboxError::JsonParse(format!("integer overflow for `{key}`")))
}

fn require_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, CrashBlackboxError> {
    obj.get(key)
        .and_then(ParsedJson::as_bool)
        .ok_or_else(|| CrashBlackboxError::JsonParse(format!("missing bool field `{key}`")))
}

//! Error types for the deterministic input and replay subsystem.

use std::fmt;

use unbound_engine_core::{HashLayer, LayeredWorldHash};

use crate::action_map::{BindingConflict, InputContextId};

/// Errors returned by input configuration, backend initialization, and `.replay` codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    /// The `.replay` byte stream does not start with the expected magic header or is malformed.
    InvalidReplayHeader(&'static str),
    /// The `.replay` format version is not supported by this engine build.
    UnsupportedReplayVersion { found: u16, expected: u16 },
    /// The `.replay` byte stream ended unexpectedly while decoding a field.
    UnexpectedEof,
    /// A UTF-8 string field inside a `.replay` payload could not be decoded.
    InvalidUtf8,
    /// A `.replay` payload or checkpoint hash did not match the expected deterministic hash.
    ChecksumMismatch { expected: u64, actual: u64 },
    /// A `LayeredWorldHash` inside a `.replay` failed its internal `world_hash` integrity check.
    InvalidLayeredWorldHash { tick: Option<u64> },
    /// A 6-layer `.replay` checkpoint diverged from the recorded reference hash.
    LayeredCheckpointMismatch {
        tick: u64,
        expected: Box<LayeredWorldHash>,
        actual: Box<LayeredWorldHash>,
        divergent_layers: Vec<HashLayer>,
    },
    /// A recorded `.replay` frame or checkpoint violated strictly monotonic tick order.
    NonMonotonicTick { previous: u64, current: u64 },
    /// A differential keybinding patch could not be parsed.
    InvalidBindingPatch { line: usize, reason: String },
    /// A RON input configuration document could not be parsed.
    InvalidRonConfig { line: usize, reason: String },
    /// The requested `InputContextId` does not exist inside the target `ActionMap`.
    ContextNotFound(InputContextId),
    /// Rebinding was rejected because one or more physical inputs conflict within the context.
    BindingConflict { conflicts: Vec<BindingConflict> },
    /// Initializing the optional hardware gamepad backend failed.
    BackendInit(String),
    /// Triggering force-feedback rumble on a gamepad failed.
    RumbleFailed(String),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReplayHeader(msg) => write!(f, "invalid replay header: {msg}"),
            Self::UnsupportedReplayVersion { found, expected } => {
                write!(
                    f,
                    "unsupported replay format version {found} (expected {expected})"
                )
            }
            Self::UnexpectedEof => write!(f, "unexpected end of replay stream"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string in replay payload"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(
                    f,
                    "deterministic checksum mismatch: expected 0x{expected:016x}, got 0x{actual:016x}"
                )
            }
            Self::InvalidLayeredWorldHash { tick } => match tick {
                Some(t) => write!(f, "layered world hash integrity check failed at tick {t}"),
                None => write!(f, "layered world hash integrity check failed"),
            },
            Self::LayeredCheckpointMismatch {
                tick,
                divergent_layers,
                ..
            } => {
                let layers: Vec<&str> = divergent_layers.iter().map(|l| l.as_str()).collect();
                write!(
                    f,
                    "layered checkpoint mismatch at tick {tick} (divergent layers: {})",
                    layers.join(", ")
                )
            }
            Self::NonMonotonicTick { previous, current } => {
                write!(
                    f,
                    "non-monotonic replay tick: previous {previous}, current {current}"
                )
            }
            Self::InvalidBindingPatch { line, reason } => {
                write!(f, "invalid binding patch at line {line}: {reason}")
            }
            Self::InvalidRonConfig { line, reason } => {
                write!(f, "invalid RON input config at line {line}: {reason}")
            }
            Self::ContextNotFound(id) => write!(f, "input context {} not found", id.0),
            Self::BindingConflict { conflicts } => {
                write!(
                    f,
                    "binding conflict detected ({} conflicting entry/entries)",
                    conflicts.len()
                )
            }
            Self::BackendInit(msg) => write!(f, "gamepad backend initialization failed: {msg}"),
            Self::RumbleFailed(msg) => write!(f, "gamepad rumble failed: {msg}"),
        }
    }
}

impl std::error::Error for InputError {}

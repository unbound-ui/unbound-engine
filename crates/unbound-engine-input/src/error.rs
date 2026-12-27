use std::fmt;

use unbound_engine_core::{HashLayer, LayeredWorldHash};

use crate::action_map::{BindingConflict, InputContextId};
use crate::replay_mod_fingerprint::ReplayModMismatchReport;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    InvalidReplayHeader(&'static str),
    UnsupportedReplayVersion {
        found: u16,
        expected: u16,
    },
    UnexpectedEof,
    InvalidUtf8,
    ChecksumMismatch {
        expected: u64,
        actual: u64,
    },
    InvalidLayeredWorldHash {
        tick: Option<u64>,
    },
    LayeredCheckpointMismatch {
        tick: u64,
        expected: Box<LayeredWorldHash>,
        actual: Box<LayeredWorldHash>,
        divergent_layers: Vec<HashLayer>,
    },
    NonMonotonicTick {
        previous: u64,
        current: u64,
    },
    InvalidBindingPatch {
        line: usize,
        reason: String,
    },
    InvalidRonConfig {
        line: usize,
        reason: String,
    },
    UnsupportedRemapProfileVersion {
        found: u32,
        expected: u32,
    },
    SnapshotTickNotFound {
        target_tick: u64,
    },
    InvalidTickRange {
        start_tick: u64,
        end_tick: u64,
    },
    ContextNotFound(InputContextId),
    BindingConflict {
        conflicts: Vec<BindingConflict>,
    },
    InvalidModFingerprint(String),
    ModStackMismatch {
        report: Box<ReplayModMismatchReport>,
    },
    BackendInit(String),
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
            Self::UnsupportedRemapProfileVersion { found, expected } => {
                write!(
                    f,
                    "unsupported remap profile schema version {found} (expected {expected})"
                )
            }
            Self::SnapshotTickNotFound { target_tick } => {
                write!(
                    f,
                    "no input runtime snapshot available for tick {target_tick}"
                )
            }
            Self::InvalidTickRange {
                start_tick,
                end_tick,
            } => {
                write!(
                    f,
                    "invalid tick range: start_tick ({start_tick}) > end_tick ({end_tick})"
                )
            }
            Self::ContextNotFound(id) => write!(f, "input context {} not found", id.0),
            Self::BindingConflict { conflicts } => {
                write!(
                    f,
                    "binding conflict detected ({} conflicting entry/entries)",
                    conflicts.len()
                )
            }
            Self::InvalidModFingerprint(reason) => {
                write!(f, "invalid replay mod fingerprint: {reason}")
            }
            Self::ModStackMismatch { report } => write!(f, "{report}"),
            Self::BackendInit(msg) => write!(f, "gamepad backend initialization failed: {msg}"),
            Self::RumbleFailed(msg) => write!(f, "gamepad rumble failed: {msg}"),
        }
    }
}

impl std::error::Error for InputError {}

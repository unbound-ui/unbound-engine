//! Deterministic desync forensics engine for rollback and lockstep networking.
//!
//! Records bounded rolling windows of local and remote per-tick checksums
//! (overall world hash, per-subsystem hashes, and optional context field snapshots),
//! pinpoints the exact first divergent tick and last consistent tick even under
//! out-of-order or delayed remote arrivals, and exports byte-for-byte deterministic
//! [`DesyncForensicsReport`] artifacts sealed with a BLAKE3 digest.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::{
    Blake3Hasher, HashLayer, LayeredWorldHash, WorldHashDiagnostic, hash_to_hex,
};

use crate::types::{NetError, PlayerHandle};

/// Four-byte magic header for canonical binary [`DesyncForensicsReport`] serialization.
pub const DESYNC_FORENSICS_MAGIC: [u8; 4] = *b"UBDF";

/// Format version for canonical binary [`DesyncForensicsReport`] serialization.
pub const DESYNC_FORENSICS_REPORT_VERSION: u32 = 1;

/// Default maximum number of ticks retained per rolling forensics window.
pub const DEFAULT_FORENSICS_WINDOW_CAPACITY: usize = 256;

/// Upper bound on rolling forensics window capacity to prevent unbounded memory growth.
pub const MAX_FORENSICS_WINDOW_CAPACITY: usize = 4096;

/// Default maximum number of subsystem hashes allowed per tick record.
pub const DEFAULT_MAX_SUBSYSTEMS_PER_TICK: usize = 64;

/// Default maximum number of context snapshot fields allowed per tick record.
pub const DEFAULT_MAX_CONTEXT_FIELDS_PER_TICK: usize = 64;

/// Default maximum byte length of a single context field key or value.
pub const DEFAULT_MAX_CONTEXT_VALUE_BYTES: usize = 256;

const MAX_ALLOWED_SUBSYSTEMS_PER_TICK: usize = 512;
const MAX_ALLOWED_CONTEXT_FIELDS_PER_TICK: usize = 512;
const MAX_ALLOWED_CONTEXT_VALUE_BYTES: usize = 4096;

/// Configuration for [`DesyncForensicsEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesyncForensicsConfig {
    /// Maximum number of ticks retained in each rolling window (local and per-peer).
    pub window_capacity: usize,
    /// Maximum number of subsystem hashes accepted in a single [`FrameChecksumRecord`].
    pub max_subsystems_per_tick: usize,
    /// Maximum number of context fields accepted in a single [`FrameChecksumRecord`].
    pub max_context_fields_per_tick: usize,
    /// Maximum UTF-8 byte length for any context key, context value, or subsystem name.
    pub max_context_value_bytes: usize,
}

impl Default for DesyncForensicsConfig {
    fn default() -> Self {
        Self {
            window_capacity: DEFAULT_FORENSICS_WINDOW_CAPACITY,
            max_subsystems_per_tick: DEFAULT_MAX_SUBSYSTEMS_PER_TICK,
            max_context_fields_per_tick: DEFAULT_MAX_CONTEXT_FIELDS_PER_TICK,
            max_context_value_bytes: DEFAULT_MAX_CONTEXT_VALUE_BYTES,
        }
    }
}

impl DesyncForensicsConfig {
    /// Validates all configuration bounds.
    pub fn validate(&self) -> Result<(), NetError> {
        if !(1..=MAX_FORENSICS_WINDOW_CAPACITY).contains(&self.window_capacity) {
            return Err(NetError::InvalidConfig {
                field: "window_capacity",
                reason: format!(
                    "must be in 1..={MAX_FORENSICS_WINDOW_CAPACITY}, got {}",
                    self.window_capacity
                ),
            });
        }
        if !(1..=MAX_ALLOWED_SUBSYSTEMS_PER_TICK).contains(&self.max_subsystems_per_tick) {
            return Err(NetError::InvalidConfig {
                field: "max_subsystems_per_tick",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_SUBSYSTEMS_PER_TICK}, got {}",
                    self.max_subsystems_per_tick
                ),
            });
        }
        if !(1..=MAX_ALLOWED_CONTEXT_FIELDS_PER_TICK).contains(&self.max_context_fields_per_tick) {
            return Err(NetError::InvalidConfig {
                field: "max_context_fields_per_tick",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CONTEXT_FIELDS_PER_TICK}, got {}",
                    self.max_context_fields_per_tick
                ),
            });
        }
        if !(1..=MAX_ALLOWED_CONTEXT_VALUE_BYTES).contains(&self.max_context_value_bytes) {
            return Err(NetError::InvalidConfig {
                field: "max_context_value_bytes",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CONTEXT_VALUE_BYTES}, got {}",
                    self.max_context_value_bytes
                ),
            });
        }
        Ok(())
    }
}

/// Per-tick deterministic checksum and diagnostic context snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameChecksumRecord {
    /// Simulation tick index.
    pub tick: u64,
    /// Overall world checksum for this tick.
    pub world_hash: [u8; 32],
    /// Optional structured six-layer world hash from `unbound-engine-core`.
    pub layered_hash: Option<LayeredWorldHash>,
    /// Deterministic map of subsystem name to 32-byte checksum.
    pub subsystem_hashes: BTreeMap<String, [u8; 32]>,
    /// Deterministic map of diagnostic context field name to string snapshot value.
    pub context_fields: BTreeMap<String, String>,
}

impl FrameChecksumRecord {
    /// Creates a record with an explicit overall world hash and empty subsystem/context maps.
    #[must_use]
    pub fn new(tick: u64, world_hash: [u8; 32]) -> Self {
        Self {
            tick,
            world_hash,
            layered_hash: None,
            subsystem_hashes: BTreeMap::new(),
            context_fields: BTreeMap::new(),
        }
    }

    /// Creates a record populated from a [`LayeredWorldHash`], projecting all six
    /// canonical [`HashLayer`] entries into `subsystem_hashes`.
    #[must_use]
    pub fn from_layered(tick: u64, layered: LayeredWorldHash) -> Self {
        let mut subsystem_hashes = BTreeMap::new();
        for layer in HashLayer::ALL {
            subsystem_hashes.insert(layer.as_str().to_string(), layered.layer_hash(layer));
        }
        Self {
            tick,
            world_hash: layered.world_hash,
            layered_hash: Some(layered),
            subsystem_hashes,
            context_fields: BTreeMap::new(),
        }
    }

    /// Creates a record from an ordered map of subsystem hashes, deriving `world_hash`
    /// deterministically via BLAKE3.
    #[must_use]
    pub fn from_subsystems(tick: u64, subsystem_hashes: BTreeMap<String, [u8; 32]>) -> Self {
        let mut record = Self {
            tick,
            world_hash: [0_u8; 32],
            layered_hash: None,
            subsystem_hashes,
            context_fields: BTreeMap::new(),
        };
        record.world_hash = record.compute_canonical_world_hash();
        record
    }

    /// Attaches or replaces a subsystem hash entry.
    #[must_use]
    pub fn with_subsystem(mut self, name: impl Into<String>, hash: [u8; 32]) -> Self {
        self.subsystem_hashes.insert(name.into(), hash);
        self
    }

    /// Attaches or replaces a diagnostic context field entry.
    #[must_use]
    pub fn with_context(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.context_fields.insert(key.into(), value.into());
        self
    }

    /// Computes a deterministic BLAKE3 aggregate hash over `subsystem_hashes` in key order.
    #[must_use]
    pub fn compute_canonical_world_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.subsystem_hashes.len() as u64);
        for (name, hash) in &self.subsystem_hashes {
            hasher.write_str(name);
            hasher.write_bytes(hash);
        }
        hasher.finalize()
    }

    /// Returns `true` when overall world hash, optional layered hash, and all subsystem
    /// hashes match `other`.
    #[must_use]
    pub fn matches_checksum(&self, other: &Self) -> bool {
        self.world_hash == other.world_hash
            && self.layered_hash == other.layered_hash
            && self.subsystem_hashes == other.subsystem_hashes
    }

    fn validate_against(&self, config: &DesyncForensicsConfig) -> Result<(), NetError> {
        if self.subsystem_hashes.len() > config.max_subsystems_per_tick {
            return Err(NetError::InvalidConfig {
                field: "subsystem_hashes",
                reason: format!(
                    "count {} exceeds max_subsystems_per_tick={}",
                    self.subsystem_hashes.len(),
                    config.max_subsystems_per_tick
                ),
            });
        }
        for name in self.subsystem_hashes.keys() {
            if name.len() > config.max_context_value_bytes {
                return Err(NetError::InvalidConfig {
                    field: "subsystem_hashes",
                    reason: format!(
                        "subsystem name length {} exceeds max_context_value_bytes={}",
                        name.len(),
                        config.max_context_value_bytes
                    ),
                });
            }
        }
        if self.context_fields.len() > config.max_context_fields_per_tick {
            return Err(NetError::InvalidConfig {
                field: "context_fields",
                reason: format!(
                    "count {} exceeds max_context_fields_per_tick={}",
                    self.context_fields.len(),
                    config.max_context_fields_per_tick
                ),
            });
        }
        for (key, value) in &self.context_fields {
            if key.len() > config.max_context_value_bytes {
                return Err(NetError::InvalidConfig {
                    field: "context_fields",
                    reason: format!(
                        "context key length {} exceeds max_context_value_bytes={}",
                        key.len(),
                        config.max_context_value_bytes
                    ),
                });
            }
            if value.len() > config.max_context_value_bytes {
                return Err(NetError::InvalidConfig {
                    field: "context_fields",
                    reason: format!(
                        "context value length {} exceeds max_context_value_bytes={}",
                        value.len(),
                        config.max_context_value_bytes
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Difference entry for a single subsystem checksum at the first divergent tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemHashDiff {
    /// Subsystem identifier (ordered deterministically by name).
    pub subsystem: String,
    /// Local subsystem hash, or `None` if absent on the local side.
    pub local_hash: Option<[u8; 32]>,
    /// Remote subsystem hash, or `None` if absent on the remote side.
    pub remote_hash: Option<[u8; 32]>,
}

impl SubsystemHashDiff {
    /// Returns the lowercase hex encoding of `local_hash`, if present.
    #[must_use]
    pub fn local_hash_hex(&self) -> Option<String> {
        self.local_hash.as_ref().map(hash_to_hex)
    }

    /// Returns the lowercase hex encoding of `remote_hash`, if present.
    #[must_use]
    pub fn remote_hash_hex(&self) -> Option<String> {
        self.remote_hash.as_ref().map(hash_to_hex)
    }

    /// Formats a deterministic one-line diff summary for logs and diagnostics.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let local = self.local_hash_hex().map_or_else(
            || "<missing>".to_string(),
            |hex| format!("{}..", &hex[..16]),
        );
        let remote = self.remote_hash_hex().map_or_else(
            || "<missing>".to_string(),
            |hex| format!("{}..", &hex[..16]),
        );
        format!("{}: local={local} remote={remote}", self.subsystem)
    }
}

/// Difference entry for a diagnostic context snapshot field at the first divergent tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextFieldDiff {
    /// Context field name (ordered deterministically by name).
    pub field: String,
    /// Local field value, or `None` if absent locally.
    pub local_value: Option<String>,
    /// Remote field value, or `None` if absent remotely.
    pub remote_value: Option<String>,
}

impl ContextFieldDiff {
    /// Formats a deterministic one-line context diff summary.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let local = self.local_value.as_deref().unwrap_or("<missing>");
        let remote = self.remote_value.as_deref().unwrap_or("<missing>");
        format!("{}: local={local} remote={remote}", self.field)
    }
}

/// Overall comparison verdict of a [`DesyncForensicsReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForensicsStatus {
    /// No overlapping ticks exist between local and remote windows yet.
    InsufficientData = 0,
    /// Every overlapping tick matches across overall and subsystem checksums.
    Consistent = 1,
    /// At least one overlapping tick diverged between local and remote.
    Diverged = 2,
}

impl ForensicsStatus {
    /// Returns the canonical wire tag byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a canonical wire tag byte.
    #[must_use]
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::InsufficientData),
            1 => Some(Self::Consistent),
            2 => Some(Self::Diverged),
            _ => None,
        }
    }

    /// Returns the canonical ASCII status name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientData => "insufficient_data",
            Self::Consistent => "consistent",
            Self::Diverged => "diverged",
        }
    }
}

/// Incremental alert emitted immediately when a newly completed tick pair diverges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncAlert {
    /// Tick whose arrival completed the comparison and triggered this alert.
    pub tick: u64,
    /// Remote peer whose checksum diverged from the local peer.
    pub remote_peer: PlayerHandle,
    /// Earliest divergent tick currently known in the aligned window.
    pub first_divergent_tick: u64,
    /// Latest consistent tick strictly preceding `first_divergent_tick`, if any.
    pub last_consistent_tick: Option<u64>,
    /// Subsystem names that diverged at `first_divergent_tick` (sorted).
    pub divergent_subsystems: Vec<String>,
}

/// Rolling window retention statistics for a local/remote peer pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForensicsWindowStats {
    /// Number of local ticks currently retained in the window.
    pub local_retained_ticks: usize,
    /// Number of remote ticks currently retained for the queried peer.
    pub remote_retained_ticks: usize,
    /// Total local ticks evicted due to capacity limits or explicit pruning.
    pub local_evicted_ticks: u64,
    /// Total remote ticks evicted for the queried peer.
    pub remote_evicted_ticks: u64,
    /// Total out-of-order stale samples dropped because they fell behind the evicted horizon.
    pub dropped_stale_samples: u64,
    /// Oldest retained local tick, if any.
    pub oldest_local_tick: Option<u64>,
    /// Latest retained local tick, if any.
    pub latest_local_tick: Option<u64>,
    /// Oldest retained remote tick for the queried peer, if any.
    pub oldest_remote_tick: Option<u64>,
    /// Latest retained remote tick for the queried peer, if any.
    pub latest_remote_tick: Option<u64>,
}

/// Structured, deterministically serializable desync forensics report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesyncForensicsReport {
    /// Wire format version (see [`DESYNC_FORENSICS_REPORT_VERSION`]).
    pub format_version: u32,
    /// Local peer handle.
    pub local_peer: PlayerHandle,
    /// Remote peer handle compared against `local_peer`.
    pub remote_peer: PlayerHandle,
    /// High-level forensics status.
    pub status: ForensicsStatus,
    /// Configured rolling window capacity.
    pub window_capacity: usize,
    /// Number of historical ticks evicted before this report was generated.
    pub evicted_tick_count: u64,
    /// `true` when at least one tick has been evicted from the rolling window.
    pub window_truncated: bool,
    /// `true` when `window_truncated` is set and the earliest compared tick already diverged,
    /// indicating the true root divergence may predate the retained window.
    pub divergence_may_predate_window: bool,
    /// Oldest tick present in the aligned comparison window, if any.
    pub oldest_retained_tick: Option<u64>,
    /// Latest tick present in the aligned comparison window, if any.
    pub latest_retained_tick: Option<u64>,
    /// Total number of ticks present on both local and remote sides.
    pub compared_tick_count: usize,
    /// Number of compared ticks whose checksums matched.
    pub consistent_tick_count: usize,
    /// Number of compared ticks whose checksums diverged.
    pub divergent_tick_count: usize,
    /// Last tick where local and remote were consistent prior to `first_divergent_tick`
    /// (or the latest compared tick when status is [`ForensicsStatus::Consistent`]).
    pub last_consistent_tick: Option<u64>,
    /// Exact earliest tick where local and remote diverged, if any.
    pub first_divergent_tick: Option<u64>,
    /// Local overall world hash at `first_divergent_tick`, if diverged.
    pub first_divergent_local_hash: Option<[u8; 32]>,
    /// Remote overall world hash at `first_divergent_tick`, if diverged.
    pub first_divergent_remote_hash: Option<[u8; 32]>,
    /// Per-subsystem checksum diffs at `first_divergent_tick` (sorted by subsystem name).
    pub divergent_subsystems: Vec<SubsystemHashDiff>,
    /// Per-field context snapshot diffs at `first_divergent_tick` (sorted by field name).
    pub context_diffs: Vec<ContextFieldDiff>,
    /// Structured six-layer diagnostic when both sides supplied [`LayeredWorldHash`].
    pub layered_diagnostic: Option<WorldHashDiagnostic>,
    /// BLAKE3 digest sealing the canonical binary payload of this report.
    pub report_digest: [u8; 32],
}

impl DesyncForensicsReport {
    /// Returns `true` when a divergence was detected.
    #[must_use]
    pub const fn is_diverged(&self) -> bool {
        matches!(self.status, ForensicsStatus::Diverged)
    }

    /// Returns `true` when all compared ticks were consistent.
    #[must_use]
    pub const fn is_consistent(&self) -> bool {
        matches!(self.status, ForensicsStatus::Consistent)
    }

    /// Recomputes the canonical payload digest and verifies it matches `self.report_digest`.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.compute_payload_digest() == self.report_digest
    }

    /// Returns the lowercase hex representation of `self.report_digest`.
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        hash_to_hex(&self.report_digest)
    }

    /// Serializes this report into a canonical, byte-for-byte deterministic binary format.
    #[must_use]
    pub fn to_deterministic_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_payload_into(&mut out);
        out.extend_from_slice(&self.report_digest);
        out
    }

    /// Deserializes a report produced by [`Self::to_deterministic_bytes`] and validates
    /// magic bytes, format version, trailing bytes, and the BLAKE3 report digest.
    pub fn from_deterministic_bytes(bytes: &[u8]) -> Result<Self, NetError> {
        let mut cursor = ReportCursor::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != DESYNC_FORENSICS_MAGIC {
            return Err(NetError::CodecError {
                reason: "invalid desync forensics report magic".to_string(),
            });
        }
        let format_version = cursor.read_u32()?;
        if format_version != DESYNC_FORENSICS_REPORT_VERSION {
            return Err(NetError::CodecError {
                reason: format!("unsupported desync forensics report version {format_version}"),
            });
        }
        let local_peer = PlayerHandle(cursor.read_u8()?);
        let remote_peer = PlayerHandle(cursor.read_u8()?);
        let status_tag = cursor.read_u8()?;
        let status = ForensicsStatus::from_u8(status_tag).ok_or_else(|| NetError::CodecError {
            reason: format!("invalid forensics status tag {status_tag}"),
        })?;
        let window_capacity =
            usize::try_from(cursor.read_u64()?).map_err(|_| NetError::CodecError {
                reason: "window_capacity overflows usize".to_string(),
            })?;
        let evicted_tick_count = cursor.read_u64()?;
        let window_truncated = cursor.read_bool()?;
        let divergence_may_predate_window = cursor.read_bool()?;
        let oldest_retained_tick = cursor.read_opt_u64()?;
        let latest_retained_tick = cursor.read_opt_u64()?;
        let compared_tick_count =
            usize::try_from(cursor.read_u64()?).map_err(|_| NetError::CodecError {
                reason: "compared_tick_count overflows usize".to_string(),
            })?;
        let consistent_tick_count =
            usize::try_from(cursor.read_u64()?).map_err(|_| NetError::CodecError {
                reason: "consistent_tick_count overflows usize".to_string(),
            })?;
        let divergent_tick_count =
            usize::try_from(cursor.read_u64()?).map_err(|_| NetError::CodecError {
                reason: "divergent_tick_count overflows usize".to_string(),
            })?;
        let last_consistent_tick = cursor.read_opt_u64()?;
        let first_divergent_tick = cursor.read_opt_u64()?;
        let first_divergent_local_hash = cursor.read_opt_hash()?;
        let first_divergent_remote_hash = cursor.read_opt_hash()?;

        let subsystem_count =
            usize::try_from(cursor.read_u32()?).map_err(|_| NetError::CodecError {
                reason: "subsystem_count overflows usize".to_string(),
            })?;
        if subsystem_count > MAX_ALLOWED_SUBSYSTEMS_PER_TICK * 2 {
            return Err(NetError::CodecError {
                reason: format!("subsystem_count {subsystem_count} exceeds safety limit"),
            });
        }
        let mut divergent_subsystems = Vec::with_capacity(subsystem_count);
        for _ in 0..subsystem_count {
            let subsystem = cursor.read_string()?;
            let local_hash = cursor.read_opt_hash()?;
            let remote_hash = cursor.read_opt_hash()?;
            divergent_subsystems.push(SubsystemHashDiff {
                subsystem,
                local_hash,
                remote_hash,
            });
        }

        let context_count =
            usize::try_from(cursor.read_u32()?).map_err(|_| NetError::CodecError {
                reason: "context_count overflows usize".to_string(),
            })?;
        if context_count > MAX_ALLOWED_CONTEXT_FIELDS_PER_TICK * 2 {
            return Err(NetError::CodecError {
                reason: format!("context_count {context_count} exceeds safety limit"),
            });
        }
        let mut context_diffs = Vec::with_capacity(context_count);
        for _ in 0..context_count {
            let field = cursor.read_string()?;
            let local_value = cursor.read_opt_string()?;
            let remote_value = cursor.read_opt_string()?;
            context_diffs.push(ContextFieldDiff {
                field,
                local_value,
                remote_value,
            });
        }

        let layered_diagnostic = cursor.read_opt_layered_diagnostic()?;
        let report_digest = cursor.read_exact::<32>()?;
        if !cursor.is_eof() {
            return Err(NetError::CodecError {
                reason: format!(
                    "unexpected trailing {} bytes in desync forensics report",
                    cursor.remaining()
                ),
            });
        }

        let report = Self {
            format_version,
            local_peer,
            remote_peer,
            status,
            window_capacity,
            evicted_tick_count,
            window_truncated,
            divergence_may_predate_window,
            oldest_retained_tick,
            latest_retained_tick,
            compared_tick_count,
            consistent_tick_count,
            divergent_tick_count,
            last_consistent_tick,
            first_divergent_tick,
            first_divergent_local_hash,
            first_divergent_remote_hash,
            divergent_subsystems,
            context_diffs,
            layered_diagnostic,
            report_digest,
        };
        if !report.verify_digest() {
            return Err(NetError::CodecError {
                reason: "desync forensics report digest verification failed".to_string(),
            });
        }
        Ok(report)
    }

    /// Formats a human-readable, deterministic multi-line forensics summary.
    #[must_use]
    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let digest_hex = self.report_digest_hex();
        let _ = write!(
            out,
            "desync_forensics v{} local={} remote={} status={} compared={} consistent={} divergent={} evicted={} truncated={} digest={}..",
            self.format_version,
            self.local_peer,
            self.remote_peer,
            self.status.as_str(),
            self.compared_tick_count,
            self.consistent_tick_count,
            self.divergent_tick_count,
            self.evicted_tick_count,
            self.window_truncated,
            &digest_hex[..16]
        );
        if let Some(last_ok) = self.last_consistent_tick {
            let _ = write!(out, "\nlast_consistent_tick={last_ok}");
        }
        if let Some(first_div) = self.first_divergent_tick {
            let _ = write!(
                out,
                "\nfirst_divergent_tick={first_div} may_predate_window={}",
                self.divergence_may_predate_window
            );
        }
        if !self.divergent_subsystems.is_empty() {
            out.push_str("\ndivergent_subsystems:");
            for diff in &self.divergent_subsystems {
                let _ = write!(out, "\n  - {}", diff.summary_line());
            }
        }
        if !self.context_diffs.is_empty() {
            out.push_str("\ncontext_diffs:");
            for diff in &self.context_diffs {
                let _ = write!(out, "\n  - {}", diff.summary_line());
            }
        }
        if let Some(diag) = &self.layered_diagnostic {
            let _ = write!(out, "\nlayered_diagnostic: {}", diag.format_report());
        }
        out
    }

    fn compute_payload_digest(&self) -> [u8; 32] {
        let mut payload = Vec::new();
        self.encode_payload_into(&mut payload);
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&payload);
        hasher.finalize()
    }

    fn encode_payload_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&DESYNC_FORENSICS_MAGIC);
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.push(self.local_peer.0);
        out.push(self.remote_peer.0);
        out.push(self.status.as_u8());
        out.extend_from_slice(&(self.window_capacity as u64).to_le_bytes());
        out.extend_from_slice(&self.evicted_tick_count.to_le_bytes());
        out.push(u8::from(self.window_truncated));
        out.push(u8::from(self.divergence_may_predate_window));
        encode_opt_u64(out, self.oldest_retained_tick);
        encode_opt_u64(out, self.latest_retained_tick);
        out.extend_from_slice(&(self.compared_tick_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.consistent_tick_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.divergent_tick_count as u64).to_le_bytes());
        encode_opt_u64(out, self.last_consistent_tick);
        encode_opt_u64(out, self.first_divergent_tick);
        encode_opt_hash(out, self.first_divergent_local_hash);
        encode_opt_hash(out, self.first_divergent_remote_hash);

        out.extend_from_slice(&(self.divergent_subsystems.len() as u32).to_le_bytes());
        for diff in &self.divergent_subsystems {
            encode_string(out, &diff.subsystem);
            encode_opt_hash(out, diff.local_hash);
            encode_opt_hash(out, diff.remote_hash);
        }

        out.extend_from_slice(&(self.context_diffs.len() as u32).to_le_bytes());
        for diff in &self.context_diffs {
            encode_string(out, &diff.field);
            encode_opt_string(out, diff.local_value.as_deref());
            encode_opt_string(out, diff.remote_value.as_deref());
        }

        encode_opt_layered_diagnostic(out, self.layered_diagnostic.as_ref());
    }
}

/// Locates `(last_consistent_tick, first_divergent_tick)` across the overlapping ticks of
/// `local` and `remote`.
///
/// Uses binary search (`partition_point`) over the sorted aligned tick sequence to locate
/// the monotonic divergence boundary in O(log N) steps, and verifies the prefix so even
/// non-monotonic single-tick anomalies that later re-converge still report the exact
/// earliest divergent tick.
#[must_use]
pub fn binary_search_first_divergent_tick(
    local: &BTreeMap<u64, FrameChecksumRecord>,
    remote: &BTreeMap<u64, FrameChecksumRecord>,
) -> (Option<u64>, Option<u64>) {
    let aligned_ticks: Vec<u64> = local
        .keys()
        .copied()
        .filter(|tick| remote.contains_key(tick))
        .collect();
    if aligned_ticks.is_empty() {
        return (None, None);
    }

    // Binary search for the first index where the aligned pair diverges under monotonic
    // prefix assumption (all consistent ticks followed by divergent ticks).
    let mono_idx = aligned_ticks.partition_point(|tick| {
        local
            .get(tick)
            .zip(remote.get(tick))
            .is_some_and(|(l, r)| l.matches_checksum(r))
    });

    // Guard against non-monotonic transient divergences (e.g., an earlier tick diverged
    // and a later tick happened to match, which can mislead pure monotone partition_point).
    let earliest_div_idx = (0..mono_idx)
        .find(|&idx| {
            let tick = aligned_ticks[idx];
            !local[&tick].matches_checksum(&remote[&tick])
        })
        .or((mono_idx < aligned_ticks.len()).then_some(mono_idx));

    match earliest_div_idx {
        Some(div_idx) => {
            let first_div = aligned_ticks[div_idx];
            let last_consistent = if div_idx > 0 {
                Some(aligned_ticks[div_idx - 1])
            } else {
                None
            };
            (last_consistent, Some(first_div))
        }
        None => (aligned_ticks.last().copied(), None),
    }
}

/// Builds a complete deterministic [`DesyncForensicsReport`] from local and remote tick maps.
#[must_use]
pub fn analyze_tick_sequences(
    local_peer: PlayerHandle,
    remote_peer: PlayerHandle,
    local: &BTreeMap<u64, FrameChecksumRecord>,
    remote: &BTreeMap<u64, FrameChecksumRecord>,
    window_capacity: usize,
    evicted_tick_count: u64,
) -> DesyncForensicsReport {
    let aligned_ticks: Vec<u64> = local
        .keys()
        .copied()
        .filter(|tick| remote.contains_key(tick))
        .collect();

    let compared_tick_count = aligned_ticks.len();
    let oldest_retained_tick = aligned_ticks.first().copied();
    let latest_retained_tick = aligned_ticks.last().copied();
    let window_truncated = evicted_tick_count > 0;

    let mut consistent_tick_count = 0_usize;
    let mut divergent_tick_count = 0_usize;
    for &tick in &aligned_ticks {
        if local[&tick].matches_checksum(&remote[&tick]) {
            consistent_tick_count += 1;
        } else {
            divergent_tick_count += 1;
        }
    }

    let (last_consistent_tick, first_divergent_tick) =
        binary_search_first_divergent_tick(local, remote);

    let status = if compared_tick_count == 0 {
        ForensicsStatus::InsufficientData
    } else if first_divergent_tick.is_some() {
        ForensicsStatus::Diverged
    } else {
        ForensicsStatus::Consistent
    };

    let divergence_may_predate_window = window_truncated
        && first_divergent_tick.is_some()
        && first_divergent_tick == oldest_retained_tick;

    let (
        first_divergent_local_hash,
        first_divergent_remote_hash,
        divergent_subsystems,
        context_diffs,
        layered_diagnostic,
    ) = if let Some(div_tick) = first_divergent_tick {
        let local_rec = &local[&div_tick];
        let remote_rec = &remote[&div_tick];
        let subs = diff_subsystems(&local_rec.subsystem_hashes, &remote_rec.subsystem_hashes);
        let ctx = diff_context_fields(&local_rec.context_fields, &remote_rec.context_fields);
        let layered_diag = match (local_rec.layered_hash, remote_rec.layered_hash) {
            (Some(local_layered), Some(remote_layered)) => {
                Some(local_layered.diagnose_against(&remote_layered))
            }
            _ => None,
        };
        (
            Some(local_rec.world_hash),
            Some(remote_rec.world_hash),
            subs,
            ctx,
            layered_diag,
        )
    } else {
        (None, None, Vec::new(), Vec::new(), None)
    };

    let mut report = DesyncForensicsReport {
        format_version: DESYNC_FORENSICS_REPORT_VERSION,
        local_peer,
        remote_peer,
        status,
        window_capacity,
        evicted_tick_count,
        window_truncated,
        divergence_may_predate_window,
        oldest_retained_tick,
        latest_retained_tick,
        compared_tick_count,
        consistent_tick_count,
        divergent_tick_count,
        last_consistent_tick,
        first_divergent_tick,
        first_divergent_local_hash,
        first_divergent_remote_hash,
        divergent_subsystems,
        context_diffs,
        layered_diagnostic,
        report_digest: [0_u8; 32],
    };
    report.report_digest = report.compute_payload_digest();
    report
}

#[derive(Debug, Clone, Default)]
struct PeerWindow {
    frames: BTreeMap<u64, FrameChecksumRecord>,
    evicted_ticks: u64,
    evicted_up_to_tick: Option<u64>,
    dropped_stale_samples: u64,
}

impl PeerWindow {
    fn insert_bounded(&mut self, record: FrameChecksumRecord, capacity: usize) -> bool {
        if self.frames.len() >= capacity
            && !self.frames.contains_key(&record.tick)
            && let Some(evicted_horizon) = self.evicted_up_to_tick
            && record.tick <= evicted_horizon
        {
            self.dropped_stale_samples = self.dropped_stale_samples.saturating_add(1);
            return false;
        }

        // Also drop out-of-order samples older than the oldest retained tick when full.
        if self.frames.len() >= capacity
            && !self.frames.contains_key(&record.tick)
            && let Some(&oldest) = self.frames.keys().next()
            && record.tick < oldest
        {
            self.dropped_stale_samples = self.dropped_stale_samples.saturating_add(1);
            return false;
        }

        self.frames.insert(record.tick, record);
        while self.frames.len() > capacity {
            if let Some((evicted_tick, _)) = self.frames.pop_first() {
                self.evicted_ticks = self.evicted_ticks.saturating_add(1);
                self.evicted_up_to_tick = Some(
                    self.evicted_up_to_tick
                        .map_or(evicted_tick, |prev| prev.max(evicted_tick)),
                );
            }
        }
        true
    }

    fn prune_before(&mut self, min_retained_tick: u64) -> u64 {
        let mut removed = 0_u64;
        while let Some(&oldest) = self.frames.keys().next() {
            if oldest < min_retained_tick {
                self.frames.pop_first();
                removed = removed.saturating_add(1);
                self.evicted_ticks = self.evicted_ticks.saturating_add(1);
                self.evicted_up_to_tick = Some(
                    self.evicted_up_to_tick
                        .map_or(oldest, |prev| prev.max(oldest)),
                );
            } else {
                break;
            }
        }
        removed
    }

    fn clear(&mut self) {
        self.frames.clear();
        self.evicted_ticks = 0;
        self.evicted_up_to_tick = None;
        self.dropped_stale_samples = 0;
    }
}

/// Stateful, PIE-isolated deterministic desync forensics engine.
///
/// Maintains bounded rolling windows for the local peer and every tracked remote peer,
/// handles out-of-order and delayed remote hash arrivals, and produces reproducible
/// [`DesyncForensicsReport`] artifacts with zero global mutable state.
#[derive(Debug, Clone)]
pub struct DesyncForensicsEngine {
    local_peer: PlayerHandle,
    config: DesyncForensicsConfig,
    local_window: PeerWindow,
    remote_windows: BTreeMap<PlayerHandle, PeerWindow>,
}

impl DesyncForensicsEngine {
    /// Creates a new forensics engine for `local_peer` using `config`.
    pub fn new(local_peer: PlayerHandle, config: DesyncForensicsConfig) -> Result<Self, NetError> {
        config.validate()?;
        Ok(Self {
            local_peer,
            config,
            local_window: PeerWindow::default(),
            remote_windows: BTreeMap::new(),
        })
    }

    /// Creates a new forensics engine with [`DesyncForensicsConfig::default`].
    #[must_use]
    pub fn with_default_config(local_peer: PlayerHandle) -> Self {
        Self {
            local_peer,
            config: DesyncForensicsConfig::default(),
            local_window: PeerWindow::default(),
            remote_windows: BTreeMap::new(),
        }
    }

    /// Returns the local peer handle.
    #[must_use]
    pub const fn local_peer(&self) -> PlayerHandle {
        self.local_peer
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> &DesyncForensicsConfig {
        &self.config
    }

    /// Records a local tick checksum and immediately evaluates any remote peers that
    /// already delivered a checksum for the same tick.
    ///
    /// Returned [`DesyncAlert`] entries are ordered deterministically by `remote_peer`.
    pub fn record_local_frame(
        &mut self,
        record: FrameChecksumRecord,
    ) -> Result<Vec<DesyncAlert>, NetError> {
        record.validate_against(&self.config)?;
        let tick = record.tick;
        if !self
            .local_window
            .insert_bounded(record, self.config.window_capacity)
        {
            return Ok(Vec::new());
        }

        let mut alerts = Vec::new();
        for (&remote_peer, remote_window) in &self.remote_windows {
            if let (Some(local_rec), Some(remote_rec)) = (
                self.local_window.frames.get(&tick),
                remote_window.frames.get(&tick),
            ) && !local_rec.matches_checksum(remote_rec)
            {
                let (last_consistent_tick, first_divergent_tick) =
                    binary_search_first_divergent_tick(
                        &self.local_window.frames,
                        &remote_window.frames,
                    );
                if let Some(first_div) = first_divergent_tick {
                    let subs = diff_subsystems(
                        &self.local_window.frames[&first_div].subsystem_hashes,
                        &remote_window.frames[&first_div].subsystem_hashes,
                    )
                    .into_iter()
                    .map(|diff| diff.subsystem)
                    .collect();
                    alerts.push(DesyncAlert {
                        tick,
                        remote_peer,
                        first_divergent_tick: first_div,
                        last_consistent_tick,
                        divergent_subsystems: subs,
                    });
                }
            }
        }
        Ok(alerts)
    }

    /// Records a remote peer's tick checksum (supporting out-of-order and delayed backfill).
    ///
    /// Returns `Some(DesyncAlert)` immediately when the local window already holds `record.tick`
    /// and the pair diverges.
    pub fn record_remote_frame(
        &mut self,
        remote_peer: PlayerHandle,
        record: FrameChecksumRecord,
    ) -> Result<Option<DesyncAlert>, NetError> {
        record.validate_against(&self.config)?;
        let tick = record.tick;
        let remote_window = self.remote_windows.entry(remote_peer).or_default();
        if !remote_window.insert_bounded(record, self.config.window_capacity) {
            return Ok(None);
        }

        if let (Some(local_rec), Some(remote_rec)) = (
            self.local_window.frames.get(&tick),
            remote_window.frames.get(&tick),
        ) && !local_rec.matches_checksum(remote_rec)
        {
            let (last_consistent_tick, first_divergent_tick) = binary_search_first_divergent_tick(
                &self.local_window.frames,
                &remote_window.frames,
            );
            if let Some(first_div) = first_divergent_tick {
                let subs = diff_subsystems(
                    &self.local_window.frames[&first_div].subsystem_hashes,
                    &remote_window.frames[&first_div].subsystem_hashes,
                )
                .into_iter()
                .map(|diff| diff.subsystem)
                .collect();
                return Ok(Some(DesyncAlert {
                    tick,
                    remote_peer,
                    first_divergent_tick: first_div,
                    last_consistent_tick,
                    divergent_subsystems: subs,
                }));
            }
        }

        Ok(None)
    }

    /// Builds a deterministic [`DesyncForensicsReport`] comparing the local window against
    /// `remote_peer`.
    #[must_use]
    pub fn build_report(&self, remote_peer: PlayerHandle) -> DesyncForensicsReport {
        if let Some(remote_window) = self.remote_windows.get(&remote_peer) {
            let evicted = self
                .local_window
                .evicted_ticks
                .max(remote_window.evicted_ticks);
            analyze_tick_sequences(
                self.local_peer,
                remote_peer,
                &self.local_window.frames,
                &remote_window.frames,
                self.config.window_capacity,
                evicted,
            )
        } else {
            let empty = BTreeMap::new();
            analyze_tick_sequences(
                self.local_peer,
                remote_peer,
                &self.local_window.frames,
                &empty,
                self.config.window_capacity,
                self.local_window.evicted_ticks,
            )
        }
    }

    /// Builds deterministic reports for all tracked remote peers in [`PlayerHandle`] order.
    #[must_use]
    pub fn build_all_reports(&self) -> BTreeMap<PlayerHandle, DesyncForensicsReport> {
        self.remote_windows
            .keys()
            .copied()
            .map(|peer| (peer, self.build_report(peer)))
            .collect()
    }

    /// Returns retention and eviction statistics for the local window and `remote_peer`.
    #[must_use]
    pub fn window_stats(&self, remote_peer: PlayerHandle) -> ForensicsWindowStats {
        let remote = self.remote_windows.get(&remote_peer);
        ForensicsWindowStats {
            local_retained_ticks: self.local_window.frames.len(),
            remote_retained_ticks: remote.map_or(0, |w| w.frames.len()),
            local_evicted_ticks: self.local_window.evicted_ticks,
            remote_evicted_ticks: remote.map_or(0, |w| w.evicted_ticks),
            dropped_stale_samples: self
                .local_window
                .dropped_stale_samples
                .saturating_add(remote.map_or(0, |w| w.dropped_stale_samples)),
            oldest_local_tick: self.local_window.frames.keys().next().copied(),
            latest_local_tick: self.local_window.frames.keys().next_back().copied(),
            oldest_remote_tick: remote.and_then(|w| w.frames.keys().next().copied()),
            latest_remote_tick: remote.and_then(|w| w.frames.keys().next_back().copied()),
        }
    }

    /// Returns all remote peers that have submitted at least one checksum record.
    #[must_use]
    pub fn tracked_peers(&self) -> Vec<PlayerHandle> {
        self.remote_windows.keys().copied().collect()
    }

    /// Explicitly prunes all ticks strictly earlier than `min_retained_tick` from local
    /// and all remote windows, returning total pruned entries.
    pub fn prune_before_tick(&mut self, min_retained_tick: u64) -> u64 {
        let mut pruned = self.local_window.prune_before(min_retained_tick);
        for remote_window in self.remote_windows.values_mut() {
            pruned = pruned.saturating_add(remote_window.prune_before(min_retained_tick));
        }
        pruned
    }

    /// Resets all retained windows, peers, eviction counters, and stale-drop counters
    /// for clean PIE / session isolation.
    pub fn reset(&mut self) {
        self.local_window.clear();
        self.remote_windows.clear();
    }

    /// Computes a deterministic BLAKE3 hash of the entire engine state (config, local window,
    /// remote windows, and eviction counters).
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(u32::from(self.local_peer.0));
        hasher.write_u64(self.config.window_capacity as u64);
        hasher.write_u64(self.config.max_subsystems_per_tick as u64);
        hasher.write_u64(self.config.max_context_fields_per_tick as u64);
        hasher.write_u64(self.config.max_context_value_bytes as u64);
        hash_peer_window(&mut hasher, &self.local_window);
        hasher.write_u64(self.remote_windows.len() as u64);
        for (&peer, window) in &self.remote_windows {
            hasher.write_u32(u32::from(peer.0));
            hash_peer_window(&mut hasher, window);
        }
        hasher.finalize()
    }
}

fn hash_peer_window(hasher: &mut Blake3Hasher, window: &PeerWindow) {
    hasher.write_u64(window.evicted_ticks);
    hasher.write_bool(window.evicted_up_to_tick.is_some());
    if let Some(tick) = window.evicted_up_to_tick {
        hasher.write_u64(tick);
    }
    hasher.write_u64(window.dropped_stale_samples);
    hasher.write_u64(window.frames.len() as u64);
    for (&tick, rec) in &window.frames {
        hasher.write_u64(tick);
        hasher.write_bytes(&rec.world_hash);
        hasher.write_bool(rec.layered_hash.is_some());
        if let Some(layered) = rec.layered_hash {
            for layer in HashLayer::ALL {
                hasher.write_bytes(&layered.layer_hash(layer));
            }
            hasher.write_bytes(&layered.world_hash);
        }
        hasher.write_u64(rec.subsystem_hashes.len() as u64);
        for (name, hash) in &rec.subsystem_hashes {
            hasher.write_str(name);
            hasher.write_bytes(hash);
        }
        hasher.write_u64(rec.context_fields.len() as u64);
        for (key, val) in &rec.context_fields {
            hasher.write_str(key);
            hasher.write_str(val);
        }
    }
}

fn diff_subsystems(
    local: &BTreeMap<String, [u8; 32]>,
    remote: &BTreeMap<String, [u8; 32]>,
) -> Vec<SubsystemHashDiff> {
    let mut keys = BTreeSet::new();
    keys.extend(local.keys().cloned());
    keys.extend(remote.keys().cloned());
    let mut diffs = Vec::new();
    for subsystem in keys {
        let local_hash = local.get(&subsystem).copied();
        let remote_hash = remote.get(&subsystem).copied();
        if local_hash != remote_hash {
            diffs.push(SubsystemHashDiff {
                subsystem,
                local_hash,
                remote_hash,
            });
        }
    }
    diffs
}

fn diff_context_fields(
    local: &BTreeMap<String, String>,
    remote: &BTreeMap<String, String>,
) -> Vec<ContextFieldDiff> {
    let mut keys = BTreeSet::new();
    keys.extend(local.keys().cloned());
    keys.extend(remote.keys().cloned());
    let mut diffs = Vec::new();
    for field in keys {
        let local_value = local.get(&field).cloned();
        let remote_value = remote.get(&field).cloned();
        if local_value != remote_value {
            diffs.push(ContextFieldDiff {
                field,
                local_value,
                remote_value,
            });
        }
    }
    diffs
}

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn encode_opt_hash(out: &mut Vec<u8>, value: Option<[u8; 32]>) {
    match value {
        Some(h) => {
            out.push(1);
            out.extend_from_slice(&h);
        }
        None => out.push(0),
    }
}

fn encode_string(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_opt_string(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            encode_string(out, s);
        }
        None => out.push(0),
    }
}

fn layer_to_u8(layer: HashLayer) -> u8 {
    match layer {
        HashLayer::Ecs => 0,
        HashLayer::Physics => 1,
        HashLayer::Nav => 2,
        HashLayer::Input => 3,
        HashLayer::RngClock => 4,
        HashLayer::Animation => 5,
    }
}

fn layer_from_u8(tag: u8) -> Result<HashLayer, NetError> {
    match tag {
        0 => Ok(HashLayer::Ecs),
        1 => Ok(HashLayer::Physics),
        2 => Ok(HashLayer::Nav),
        3 => Ok(HashLayer::Input),
        4 => Ok(HashLayer::RngClock),
        5 => Ok(HashLayer::Animation),
        _ => Err(NetError::CodecError {
            reason: format!("invalid HashLayer tag {tag}"),
        }),
    }
}

fn encode_opt_layered_diagnostic(out: &mut Vec<u8>, diag: Option<&WorldHashDiagnostic>) {
    match diag {
        None => out.push(0),
        Some(d) => {
            out.push(1);
            out.push(u8::from(d.expected_valid));
            out.push(u8::from(d.actual_valid));
            out.push(u8::from(d.world_hash_matches));
            match d.first_divergent {
                Some(layer) => {
                    out.push(1);
                    out.push(layer_to_u8(layer));
                }
                None => out.push(0),
            }
            out.push(d.divergent_mask);
            out.push(d.divergent_layers.len() as u8);
            for diff in &d.divergent_layers {
                out.push(layer_to_u8(diff.layer));
                out.extend_from_slice(&diff.expected);
                out.extend_from_slice(&diff.actual);
            }
            out.push(d.matching_layers.len() as u8);
            for &layer in &d.matching_layers {
                out.push(layer_to_u8(layer));
            }
        }
    }
}

struct ReportCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ReportCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], NetError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| NetError::CodecError {
                reason: "desync forensics report cursor overflow".to_string(),
            })?;
        if end > self.bytes.len() {
            return Err(NetError::CodecError {
                reason: format!(
                    "unexpected EOF reading {len} bytes at offset {}",
                    self.offset
                ),
            });
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], NetError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, NetError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, NetError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(NetError::CodecError {
                reason: format!("invalid boolean tag {other}"),
            }),
        }
    }

    fn read_u32(&mut self) -> Result<u32, NetError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, NetError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, NetError> {
        if self.read_bool()? {
            Ok(Some(self.read_u64()?))
        } else {
            Ok(None)
        }
    }

    fn read_opt_hash(&mut self) -> Result<Option<[u8; 32]>, NetError> {
        if self.read_bool()? {
            Ok(Some(self.read_exact::<32>()?))
        } else {
            Ok(None)
        }
    }

    fn read_string(&mut self) -> Result<String, NetError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| NetError::CodecError {
            reason: "string length overflows usize".to_string(),
        })?;
        if len > MAX_ALLOWED_CONTEXT_VALUE_BYTES {
            return Err(NetError::CodecError {
                reason: format!("string length {len} exceeds safety limit"),
            });
        }
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
            .map(ToString::to_string)
            .map_err(|_| NetError::CodecError {
                reason: "invalid UTF-8 string in desync forensics report".to_string(),
            })
    }

    fn read_opt_string(&mut self) -> Result<Option<String>, NetError> {
        if self.read_bool()? {
            Ok(Some(self.read_string()?))
        } else {
            Ok(None)
        }
    }

    fn read_opt_layered_diagnostic(&mut self) -> Result<Option<WorldHashDiagnostic>, NetError> {
        if !self.read_bool()? {
            return Ok(None);
        }
        let expected_valid = self.read_bool()?;
        let actual_valid = self.read_bool()?;
        let world_hash_matches = self.read_bool()?;
        let first_divergent = if self.read_bool()? {
            Some(layer_from_u8(self.read_u8()?)?)
        } else {
            None
        };
        let divergent_mask = self.read_u8()?;
        let div_len = usize::from(self.read_u8()?);
        if div_len > HashLayer::ALL.len() {
            return Err(NetError::CodecError {
                reason: format!("invalid divergent_layers length {div_len}"),
            });
        }
        let mut divergent_layers = Vec::with_capacity(div_len);
        for _ in 0..div_len {
            let layer = layer_from_u8(self.read_u8()?)?;
            let expected = self.read_exact::<32>()?;
            let actual = self.read_exact::<32>()?;
            divergent_layers.push(unbound_engine_core::LayerHashDiff {
                layer,
                expected,
                actual,
            });
        }
        let match_len = usize::from(self.read_u8()?);
        if match_len > HashLayer::ALL.len() {
            return Err(NetError::CodecError {
                reason: format!("invalid matching_layers length {match_len}"),
            });
        }
        let mut matching_layers = Vec::with_capacity(match_len);
        for _ in 0..match_len {
            matching_layers.push(layer_from_u8(self.read_u8()?)?);
        }
        Ok(Some(WorldHashDiagnostic {
            expected_valid,
            actual_valid,
            world_hash_matches,
            first_divergent,
            divergent_layers,
            matching_layers,
            divergent_mask,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_byte(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    #[test]
    fn config_validation_rejects_zero_and_oversized_bounds() {
        let mut cfg = DesyncForensicsConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.window_capacity = 0;
        assert!(matches!(
            cfg.validate(),
            Err(NetError::InvalidConfig {
                field: "window_capacity",
                ..
            })
        ));

        cfg.window_capacity = MAX_FORENSICS_WINDOW_CAPACITY + 1;
        assert!(matches!(
            cfg.validate(),
            Err(NetError::InvalidConfig {
                field: "window_capacity",
                ..
            })
        ));
    }

    #[test]
    fn binary_search_handles_transient_non_monotonic_divergence() {
        let mut local = BTreeMap::new();
        let mut remote = BTreeMap::new();
        for tick in 0..10 {
            let h = hash_byte(tick as u8);
            local.insert(tick, FrameChecksumRecord::new(tick, h));
            let remote_h = if tick == 3 { hash_byte(0xFF) } else { h };
            remote.insert(tick, FrameChecksumRecord::new(tick, remote_h));
        }
        let (last_ok, first_div) = binary_search_first_divergent_tick(&local, &remote);
        assert_eq!(last_ok, Some(2));
        assert_eq!(first_div, Some(3));
    }

    #[test]
    fn deterministic_report_roundtrip_and_tamper_detection() {
        let mut engine = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
        for tick in 1..=5 {
            let local_lwh = LayeredWorldHash::from_layers(
                hash_byte(tick as u8),
                hash_byte(tick as u8 + 1),
                hash_byte(tick as u8 + 2),
                hash_byte(tick as u8 + 3),
                hash_byte(tick as u8 + 4),
                hash_byte(tick as u8 + 5),
            );
            let mut remote_lwh = local_lwh;
            if tick >= 4 {
                remote_lwh.set_layer(HashLayer::Physics, hash_byte(0xEE));
            }
            engine
                .record_local_frame(
                    FrameChecksumRecord::from_layered(tick, local_lwh)
                        .with_context("entity_count", format!("{}", 100 + tick)),
                )
                .unwrap();
            engine
                .record_remote_frame(
                    PlayerHandle(1),
                    FrameChecksumRecord::from_layered(tick, remote_lwh).with_context(
                        "entity_count",
                        format!("{}", if tick >= 4 { 999 } else { 100 + tick }),
                    ),
                )
                .unwrap();
        }

        let report = engine.build_report(PlayerHandle(1));
        assert!(report.is_diverged());
        assert!(report.verify_digest());

        let bytes = report.to_deterministic_bytes();
        let decoded = DesyncForensicsReport::from_deterministic_bytes(&bytes).unwrap();
        assert_eq!(decoded, report);

        let mut tampered = bytes.clone();
        tampered[12] ^= 0x01;
        assert!(matches!(
            DesyncForensicsReport::from_deterministic_bytes(&tampered),
            Err(NetError::CodecError { .. })
        ));
    }
}

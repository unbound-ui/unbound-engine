//! Deterministic world chunk Write-Ahead Log (WAL) with chained BLAKE3 integrity,
//! crash-truncation recovery, baseline compaction, and zero-residue PIE participation.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

/// Domain-separation prefix for all `WorldChunkWal` BLAKE3 hashes.
pub const WORLD_CHUNK_WAL_DOMAIN: &str = "unbound.persist.world_chunk_wal.v1";

/// 4-byte little-endian magic header identifying a `WorldChunkWal` binary frame.
pub const WAL_RECORD_MAGIC: [u8; 4] = *b"UCWL";

/// Current binary WAL record format version.
pub const WAL_FORMAT_VERSION: u16 = 1;

/// Reserved flags field value for format version 1.
pub const WAL_FORMAT_FLAGS_V1: u16 = 0;

/// Fixed binary header size in bytes:
/// `magic(4) + version(2) + flags(2) + lsn(8) + prev_record_hash(32) + payload_len(4) = 52`.
pub const WAL_RECORD_HEADER_LEN: usize = 52;

/// Fixed binary trailer size in bytes (32-byte BLAKE3 chained record hash).
pub const WAL_RECORD_TRAILER_LEN: usize = 32;

/// Minimum possible valid frame size in bytes (header + trailer, 0-byte payload).
pub const WAL_MIN_RECORD_LEN: usize = WAL_RECORD_HEADER_LEN + WAL_RECORD_TRAILER_LEN;

/// Genesis chain hash used as `prev_record_hash` for LSN 1.
pub const WAL_GENESIS_HASH: [u8; 32] = [0_u8; 32];

/// Default maximum total frame size in bytes (4 MiB).
pub const DEFAULT_WAL_MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum uncompacted record count before compaction is recommended.
pub const DEFAULT_WAL_MAX_UNCOMPACTED_RECORDS: usize = 4096;

const OP_TAG_PUT_CHUNK_PATCH: u8 = 1;
const OP_TAG_DELETE_CHUNK: u8 = 2;
const OP_TAG_CHECKPOINT_BARRIER: u8 = 3;

/// Deterministic 3D world chunk coordinate ordered lexicographically `(x, y, z)`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct ChunkCoord {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl ChunkCoord {
    /// Creates a new chunk coordinate.
    #[must_use]
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }
}

/// Monotonically increasing Log Sequence Number (LSN) for WAL records.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct WalLsn(pub u64);

impl WalLsn {
    /// Zero LSN representing an empty log with no committed records.
    pub const ZERO: Self = Self(0);

    /// Returns the underlying raw `u64` sequence number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Returns the next consecutive LSN, or `None` on overflow.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// Logical mutation or barrier recorded in a `WorldChunkWal` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalOp {
    /// Inserts or replaces the serialized patch bytes for a world chunk.
    PutChunkPatch { coord: ChunkCoord, bytes: Vec<u8> },
    /// Deletes a previously stored chunk from the world state.
    DeleteChunk { coord: ChunkCoord },
    /// Records a deterministic checkpoint barrier referencing a snapshot LSN.
    CheckpointBarrier { snapshot_lsn: WalLsn },
}

/// Configuration parameters governing `WorldChunkWal` limits and recovery behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalConfig {
    /// Maximum allowed total frame size in bytes (header + payload + trailer).
    pub max_record_bytes: usize,
    /// Maximum uncompacted records before `needs_compaction()` returns `true`.
    pub max_uncompacted_records: usize,
    /// When `true`, `replay_bytes` truncates corrupt or half-written tails/mid-stream
    /// segments and reports them in `WalRecoveryReport` instead of failing with `Err`.
    pub auto_truncate_corrupt_tail: bool,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            max_record_bytes: DEFAULT_WAL_MAX_RECORD_BYTES,
            max_uncompacted_records: DEFAULT_WAL_MAX_UNCOMPACTED_RECORDS,
            auto_truncate_corrupt_tail: true,
        }
    }
}

impl WalConfig {
    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), WalError> {
        if self.max_record_bytes <= WAL_MIN_RECORD_LEN {
            return Err(WalError::InvalidConfig {
                reason: "max_record_bytes must exceed WAL_MIN_RECORD_LEN",
            });
        }
        if self.max_uncompacted_records == 0 {
            return Err(WalError::InvalidConfig {
                reason: "max_uncompacted_records must be greater than zero",
            });
        }
        Ok(())
    }
}

/// Structured errors returned by `WorldChunkWal` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalError {
    /// Supplied `WalConfig` violates invariants.
    InvalidConfig { reason: &'static str },
    /// Encoded or declared record exceeds `max_record_bytes` (also guards against OOM).
    RecordTooLarge {
        declared_bytes: usize,
        max_record_bytes: usize,
    },
    /// LSN counter reached `u64::MAX`.
    LsnOverflow,
    /// Record header magic bytes do not match `WAL_RECORD_MAGIC`.
    InvalidMagic { offset: usize, found: [u8; 4] },
    /// Record format version is unsupported.
    UnsupportedVersion { offset: usize, found: u16 },
    /// Record reserved flags field is non-zero.
    InvalidFlags { offset: usize, found: u16 },
    /// Input stream ended mid-header, mid-payload, or mid-trailer.
    TruncatedRecord {
        offset: usize,
        remaining_bytes: usize,
        needed_bytes: usize,
    },
    /// Record LSN did not advance monotonically by 1.
    NonMonotonicLsn {
        offset: usize,
        expected: WalLsn,
        found: WalLsn,
    },
    /// Record `prev_record_hash` does not match the preceding valid record hash.
    BrokenHashChain { offset: usize, lsn: WalLsn },
    /// Record BLAKE3 checksum failed verification.
    HashMismatch { offset: usize, lsn: WalLsn },
    /// Record payload could not be decoded into a valid `WalOp`.
    MalformedPayload {
        offset: usize,
        lsn: WalLsn,
        reason: &'static str,
    },
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid WAL config: {reason}"),
            Self::RecordTooLarge {
                declared_bytes,
                max_record_bytes,
            } => write!(
                f,
                "WAL record size {declared_bytes} exceeds max_record_bytes {max_record_bytes}"
            ),
            Self::LsnOverflow => write!(f, "WAL LSN overflowed u64::MAX"),
            Self::InvalidMagic { offset, found } => {
                write!(f, "invalid WAL magic at offset {offset}: {found:?}")
            }
            Self::UnsupportedVersion { offset, found } => {
                write!(f, "unsupported WAL version {found} at offset {offset}")
            }
            Self::InvalidFlags { offset, found } => {
                write!(f, "invalid WAL flags {found:#06x} at offset {offset}")
            }
            Self::TruncatedRecord {
                offset,
                remaining_bytes,
                needed_bytes,
            } => write!(
                f,
                "truncated WAL record at offset {offset}: {remaining_bytes} bytes remaining, need {needed_bytes}"
            ),
            Self::NonMonotonicLsn {
                offset,
                expected,
                found,
            } => write!(
                f,
                "non-monotonic WAL LSN at offset {offset}: expected {}, found {}",
                expected.get(),
                found.get()
            ),
            Self::BrokenHashChain { offset, lsn } => write!(
                f,
                "broken WAL hash chain at offset {offset} for LSN {}",
                lsn.get()
            ),
            Self::HashMismatch { offset, lsn } => write!(
                f,
                "WAL BLAKE3 hash mismatch at offset {offset} for LSN {}",
                lsn.get()
            ),
            Self::MalformedPayload {
                offset,
                lsn,
                reason,
            } => write!(
                f,
                "malformed WAL payload at offset {offset} for LSN {}: {reason}",
                lsn.get()
            ),
        }
    }
}

impl std::error::Error for WalError {}

/// Classification of corruption or truncation encountered during WAL replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WalCorruptionKind {
    /// Fewer than `WAL_RECORD_HEADER_LEN` bytes remained at the tail.
    TruncatedHeader,
    /// Frame header was present, but payload or 32-byte trailer was incomplete.
    TruncatedPayloadOrTrailer,
    /// Declared `payload_len` would produce a frame exceeding `max_record_bytes`.
    DeclaredLengthExceedsLimit,
    /// Magic bytes did not match `WAL_RECORD_MAGIC`.
    InvalidMagic,
    /// Format version was unsupported.
    UnsupportedVersion,
    /// Reserved flags field was non-zero.
    InvalidFlags,
    /// LSN was not equal to `prev_lsn + 1`.
    NonMonotonicLsn,
    /// `prev_record_hash` did not match the previous valid record's hash.
    BrokenHashChain,
    /// Recomputed BLAKE3 digest did not match the stored trailer hash.
    HashMismatch,
    /// Payload bytes were structurally invalid for the encoded operation tag.
    MalformedPayload,
}

/// Diagnostic details for a truncated or corrupted segment dropped during replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalCorruptionInfo {
    /// Byte offset in the input stream where corruption/truncation began.
    pub offset: usize,
    /// Zero-based index of the first invalid record.
    pub record_index: usize,
    /// Specific failure category.
    pub kind: WalCorruptionKind,
    /// Total number of trailing bytes discarded from `offset` through EOF.
    pub truncated_bytes: usize,
    /// `true` when corruption occurred with bytes remaining beyond the failing frame
    /// (e.g., mid-stream tampering that invalidated subsequent records).
    pub is_mid_stream: bool,
}

/// Result of replaying a raw WAL byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecoveryReport {
    /// Deterministically reconstructed active chunk table.
    pub chunks: BTreeMap<ChunkCoord, Vec<u8>>,
    /// Number of valid records applied prior to EOF or truncation.
    pub applied_records: usize,
    /// Byte length of the valid prefix retained from the input stream.
    pub valid_bytes_len: usize,
    /// Number of trailing bytes discarded due to crash truncation or corruption.
    pub truncated_tail_bytes: usize,
    /// LSN of the last valid record (`WalLsn::ZERO` if none).
    pub last_valid_lsn: WalLsn,
    /// Chained BLAKE3 hash of the last valid record (`WAL_GENESIS_HASH` if none).
    pub last_valid_hash: [u8; 32],
    /// Snapshot LSN from the most recent valid `CheckpointBarrier`, if any.
    pub last_checkpoint_lsn: Option<WalLsn>,
    /// Populated when truncation or corruption was detected and handled.
    pub corruption: Option<WalCorruptionInfo>,
    /// Domain-isolated BLAKE3 hash of the logical chunk state (`chunks`).
    pub logical_state_hash: [u8; 32],
}

impl WalRecoveryReport {
    /// Returns `true` when the entire input stream replayed with zero truncation or corruption.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.corruption.is_none() && self.truncated_tail_bytes == 0
    }
}

/// Summary produced by [`WorldChunkWal::compact_to_baseline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalCompactionReport {
    /// Number of WAL records prior to compaction.
    pub records_before: usize,
    /// Number of WAL records after compaction.
    pub records_after: usize,
    /// Encoded WAL byte length prior to compaction.
    pub bytes_before: usize,
    /// Encoded WAL byte length after compaction.
    pub bytes_after: usize,
    /// Number of live chunks retained in the compacted baseline.
    pub active_chunks: usize,
    /// LSN recorded in the trailing checkpoint barrier (`WalLsn::ZERO` if empty).
    pub barrier_lsn: WalLsn,
    /// Domain-isolated BLAKE3 hash of the logical chunk state after compaction.
    pub logical_state_hash: [u8; 32],
}

#[derive(Debug, Clone)]
struct WorldChunkWalPieSnapshot {
    buffer: Vec<u8>,
    chunks: BTreeMap<ChunkCoord, Vec<u8>>,
    last_lsn: WalLsn,
    tail_hash: [u8; 32],
    record_count: usize,
    uncompacted_records: usize,
    last_checkpoint_lsn: Option<WalLsn>,
}

/// Deterministic append-only Write-Ahead Log for streaming world chunk mutations.
#[derive(Debug, Clone)]
pub struct WorldChunkWal {
    config: WalConfig,
    buffer: Vec<u8>,
    chunks: BTreeMap<ChunkCoord, Vec<u8>>,
    last_lsn: WalLsn,
    tail_hash: [u8; 32],
    record_count: usize,
    uncompacted_records: usize,
    last_checkpoint_lsn: Option<WalLsn>,
    pie_snapshot: Option<WorldChunkWalPieSnapshot>,
}

impl Default for WorldChunkWal {
    fn default() -> Self {
        Self {
            config: WalConfig::default(),
            buffer: Vec::new(),
            chunks: BTreeMap::new(),
            last_lsn: WalLsn::ZERO,
            tail_hash: WAL_GENESIS_HASH,
            record_count: 0,
            uncompacted_records: 0,
            last_checkpoint_lsn: None,
            pie_snapshot: None,
        }
    }
}

impl WorldChunkWal {
    /// Creates an empty `WorldChunkWal` with the provided validated configuration.
    pub fn new(config: WalConfig) -> Result<Self, WalError> {
        config.validate()?;
        Ok(Self {
            config,
            ..Self::default()
        })
    }

    /// Returns the active WAL configuration.
    #[must_use]
    pub const fn config(&self) -> &WalConfig {
        &self.config
    }

    /// Returns the LSN of the last committed record (`WalLsn::ZERO` when empty).
    #[must_use]
    pub const fn last_lsn(&self) -> WalLsn {
        self.last_lsn
    }

    /// Returns the chained BLAKE3 hash of the last committed record.
    #[must_use]
    pub const fn tail_hash(&self) -> [u8; 32] {
        self.tail_hash
    }

    /// Returns the total number of records currently in the WAL buffer.
    #[must_use]
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Returns the number of records appended since the last compaction.
    #[must_use]
    pub const fn uncompacted_record_count(&self) -> usize {
        self.uncompacted_records
    }

    /// Returns `true` when uncompacted records have reached `config.max_uncompacted_records`.
    #[must_use]
    pub const fn needs_compaction(&self) -> bool {
        self.uncompacted_records >= self.config.max_uncompacted_records
    }

    /// Returns the most recent checkpoint barrier LSN, if any.
    #[must_use]
    pub const fn last_checkpoint_lsn(&self) -> Option<WalLsn> {
        self.last_checkpoint_lsn
    }

    /// Returns the encoded append-only WAL byte stream.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.buffer
    }

    /// Returns the deterministic active chunk table.
    #[must_use]
    pub const fn chunks(&self) -> &BTreeMap<ChunkCoord, Vec<u8>> {
        &self.chunks
    }

    /// Looks up a single active chunk's payload bytes.
    #[must_use]
    pub fn chunk(&self, coord: ChunkCoord) -> Option<&[u8]> {
        self.chunks.get(&coord).map(Vec::as_slice)
    }

    /// Appends a single `WalOp`, advancing the monotonic LSN and chained BLAKE3 hash.
    pub fn append_op(&mut self, op: WalOp) -> Result<WalLsn, WalError> {
        let next_lsn = self.last_lsn.next().ok_or(WalError::LsnOverflow)?;
        let payload = encode_payload(&op, self.config.max_record_bytes)?;
        let frame_len =
            WAL_MIN_RECORD_LEN
                .checked_add(payload.len())
                .ok_or(WalError::RecordTooLarge {
                    declared_bytes: usize::MAX,
                    max_record_bytes: self.config.max_record_bytes,
                })?;
        if frame_len > self.config.max_record_bytes {
            return Err(WalError::RecordTooLarge {
                declared_bytes: frame_len,
                max_record_bytes: self.config.max_record_bytes,
            });
        }

        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| WalError::RecordTooLarge {
                declared_bytes: frame_len,
                max_record_bytes: self.config.max_record_bytes,
            })?;

        let header = encode_header(next_lsn, self.tail_hash, payload_len_u32);
        let record_hash = compute_record_hash(&header, &payload);

        self.buffer.reserve(frame_len);
        self.buffer.extend_from_slice(&header);
        self.buffer.extend_from_slice(&payload);
        self.buffer.extend_from_slice(&record_hash);

        apply_op_to_state(&mut self.chunks, &mut self.last_checkpoint_lsn, op);
        self.last_lsn = next_lsn;
        self.tail_hash = record_hash;
        self.record_count = self.record_count.saturating_add(1);
        self.uncompacted_records = self.uncompacted_records.saturating_add(1);

        Ok(next_lsn)
    }

    /// Replays a raw WAL byte stream into this instance, replacing its in-memory state
    /// with the verified prefix and returning a structured [`WalRecoveryReport`].
    pub fn replay_bytes(&mut self, raw: &[u8]) -> Result<WalRecoveryReport, WalError> {
        let report = Self::replay_bytes_with_config(raw, &self.config)?;
        let valid_slice = raw.get(..report.valid_bytes_len).unwrap_or(&[]);
        self.buffer.clear();
        self.buffer.extend_from_slice(valid_slice);
        self.chunks = report.chunks.clone();
        self.last_lsn = report.last_valid_lsn;
        self.tail_hash = report.last_valid_hash;
        self.record_count = report.applied_records;
        self.uncompacted_records = report.applied_records;
        self.last_checkpoint_lsn = report.last_checkpoint_lsn;
        Ok(report)
    }

    /// Statelessly validates and replays a raw WAL byte stream under the given `WalConfig`.
    pub fn replay_bytes_with_config(
        raw: &[u8],
        config: &WalConfig,
    ) -> Result<WalRecoveryReport, WalError> {
        config.validate()?;

        let mut chunks: BTreeMap<ChunkCoord, Vec<u8>> = BTreeMap::new();
        let mut last_lsn = WalLsn::ZERO;
        let mut last_hash = WAL_GENESIS_HASH;
        let mut last_checkpoint_lsn: Option<WalLsn> = None;
        let mut applied_records: usize = 0;
        let mut offset: usize = 0;
        let mut corruption: Option<WalCorruptionInfo> = None;

        while offset < raw.len() {
            let remaining = raw.len().saturating_sub(offset);
            let record_index = applied_records;

            if remaining < WAL_RECORD_HEADER_LEN {
                let err = WalError::TruncatedRecord {
                    offset,
                    remaining_bytes: remaining,
                    needed_bytes: WAL_RECORD_HEADER_LEN,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::TruncatedHeader,
                    truncated_bytes: remaining,
                    is_mid_stream: false,
                });
                break;
            }

            let Some(header_bytes) = raw.get(offset..offset.saturating_add(WAL_RECORD_HEADER_LEN))
            else {
                break;
            };
            let header = parse_header(header_bytes);

            if header.magic != WAL_RECORD_MAGIC {
                let err = WalError::InvalidMagic {
                    offset,
                    found: header.magic,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::InvalidMagic,
                    truncated_bytes: remaining,
                    is_mid_stream: remaining > WAL_MIN_RECORD_LEN,
                });
                break;
            }

            if header.version != WAL_FORMAT_VERSION {
                let err = WalError::UnsupportedVersion {
                    offset,
                    found: header.version,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::UnsupportedVersion,
                    truncated_bytes: remaining,
                    is_mid_stream: remaining > WAL_MIN_RECORD_LEN,
                });
                break;
            }

            if header.flags != WAL_FORMAT_FLAGS_V1 {
                let err = WalError::InvalidFlags {
                    offset,
                    found: header.flags,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::InvalidFlags,
                    truncated_bytes: remaining,
                    is_mid_stream: remaining > WAL_MIN_RECORD_LEN,
                });
                break;
            }

            let payload_len = usize::try_from(header.payload_len).unwrap_or(usize::MAX);
            let frame_len = WAL_MIN_RECORD_LEN.saturating_add(payload_len);
            if frame_len > config.max_record_bytes {
                let err = WalError::RecordTooLarge {
                    declared_bytes: frame_len,
                    max_record_bytes: config.max_record_bytes,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::DeclaredLengthExceedsLimit,
                    truncated_bytes: remaining,
                    is_mid_stream: false,
                });
                break;
            }

            if remaining < frame_len {
                let err = WalError::TruncatedRecord {
                    offset,
                    remaining_bytes: remaining,
                    needed_bytes: frame_len,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::TruncatedPayloadOrTrailer,
                    truncated_bytes: remaining,
                    is_mid_stream: false,
                });
                break;
            }

            let has_following_bytes = remaining > frame_len;
            let expected_lsn = match last_lsn.next() {
                Some(lsn) => lsn,
                None => return Err(WalError::LsnOverflow),
            };

            if header.lsn != expected_lsn {
                let err = WalError::NonMonotonicLsn {
                    offset,
                    expected: expected_lsn,
                    found: header.lsn,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::NonMonotonicLsn,
                    truncated_bytes: remaining,
                    is_mid_stream: has_following_bytes,
                });
                break;
            }

            if header.prev_record_hash != last_hash {
                let err = WalError::BrokenHashChain {
                    offset,
                    lsn: header.lsn,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::BrokenHashChain,
                    truncated_bytes: remaining,
                    is_mid_stream: has_following_bytes,
                });
                break;
            }

            let payload_start = offset.saturating_add(WAL_RECORD_HEADER_LEN);
            let payload_end = payload_start.saturating_add(payload_len);
            let trailer_end = payload_end.saturating_add(WAL_RECORD_TRAILER_LEN);
            let (Some(payload_bytes), Some(trailer_bytes)) = (
                raw.get(payload_start..payload_end),
                raw.get(payload_end..trailer_end),
            ) else {
                break;
            };

            let computed_hash = compute_record_hash(header_bytes, payload_bytes);
            if trailer_bytes != computed_hash.as_slice() {
                let err = WalError::HashMismatch {
                    offset,
                    lsn: header.lsn,
                };
                if !config.auto_truncate_corrupt_tail {
                    return Err(err);
                }
                corruption = Some(WalCorruptionInfo {
                    offset,
                    record_index,
                    kind: WalCorruptionKind::HashMismatch,
                    truncated_bytes: remaining,
                    is_mid_stream: has_following_bytes,
                });
                break;
            }

            let op = match decode_payload(payload_bytes, offset, header.lsn) {
                Ok(op) => op,
                Err(err) => {
                    if !config.auto_truncate_corrupt_tail {
                        return Err(err);
                    }
                    corruption = Some(WalCorruptionInfo {
                        offset,
                        record_index,
                        kind: WalCorruptionKind::MalformedPayload,
                        truncated_bytes: remaining,
                        is_mid_stream: has_following_bytes,
                    });
                    break;
                }
            };

            apply_op_to_state(&mut chunks, &mut last_checkpoint_lsn, op);
            last_lsn = header.lsn;
            last_hash = computed_hash;
            applied_records = applied_records.saturating_add(1);
            offset = trailer_end;
        }

        let truncated_tail_bytes = raw.len().saturating_sub(offset);
        let logical_state_hash = compute_logical_state_hash(&chunks);

        Ok(WalRecoveryReport {
            chunks,
            applied_records,
            valid_bytes_len: offset,
            truncated_tail_bytes,
            last_valid_lsn: last_lsn,
            last_valid_hash: last_hash,
            last_checkpoint_lsn,
            corruption,
            logical_state_hash,
        })
    }

    /// Compacts all historical patches and deletions into a minimal canonical baseline WAL.
    ///
    /// Preserves the exact logical chunk state (`logical_state_hash()` is bit-for-bit identical
    /// before and after compaction, as well as after replaying the compacted bytes).
    pub fn compact_to_baseline(&mut self) -> Result<WalCompactionReport, WalError> {
        let records_before = self.record_count;
        let bytes_before = self.buffer.len();
        let active_chunks = self.chunks.len();

        let mut compacted = Self::new(self.config)?;
        for (&coord, bytes) in &self.chunks {
            compacted.append_op(WalOp::PutChunkPatch {
                coord,
                bytes: bytes.clone(),
            })?;
        }

        let barrier_lsn = compacted.last_lsn;
        if active_chunks > 0 {
            compacted.append_op(WalOp::CheckpointBarrier {
                snapshot_lsn: barrier_lsn,
            })?;
        }

        self.buffer = compacted.buffer;
        self.chunks = compacted.chunks;
        self.last_lsn = compacted.last_lsn;
        self.tail_hash = compacted.tail_hash;
        self.record_count = compacted.record_count;
        self.uncompacted_records = 0;
        self.last_checkpoint_lsn = compacted.last_checkpoint_lsn;

        let logical_state_hash = self.logical_state_hash();

        Ok(WalCompactionReport {
            records_before,
            records_after: self.record_count,
            bytes_before,
            bytes_after: self.buffer.len(),
            active_chunks,
            barrier_lsn,
            logical_state_hash,
        })
    }

    /// Computes the domain-isolated BLAKE3 hash of the logical active chunk map only.
    ///
    /// Guaranteed to be bit-for-bit identical between an uncompacted WAL replay and its
    /// compacted baseline replay.
    #[must_use]
    pub fn logical_state_hash(&self) -> [u8; 32] {
        compute_logical_state_hash(&self.chunks)
    }

    /// Computes the domain-isolated BLAKE3 state hash covering `last_lsn`, `tail_hash`,
    /// and the sorted active chunk summaries.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(WORLD_CHUNK_WAL_DOMAIN.as_bytes());
        hasher.update(b"\0state\0");
        hasher.update(&self.last_lsn.get().to_le_bytes());
        hasher.update(&self.tail_hash);
        let logical_digest = compute_logical_state_hash(&self.chunks);
        hasher.update(&logical_digest);
        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for WorldChunkWal {
    fn participant_name(&self) -> &'static str {
        "WorldChunkWal"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WorldChunkWalPieSnapshot {
            buffer: self.buffer.clone(),
            chunks: self.chunks.clone(),
            last_lsn: self.last_lsn,
            tail_hash: self.tail_hash,
            record_count: self.record_count,
            uncompacted_records: self.uncompacted_records,
            last_checkpoint_lsn: self.last_checkpoint_lsn,
        });
    }

    fn reset_pie_state(&mut self) {
        self.buffer.clear();
        self.chunks.clear();
        self.last_lsn = WalLsn::ZERO;
        self.tail_hash = WAL_GENESIS_HASH;
        self.record_count = 0;
        self.uncompacted_records = 0;
        self.last_checkpoint_lsn = None;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.buffer = saved.buffer;
            self.chunks = saved.chunks;
            self.last_lsn = saved.last_lsn;
            self.tail_hash = saved.tail_hash;
            self.record_count = saved.record_count;
            self.uncompacted_records = saved.uncompacted_records;
            self.last_checkpoint_lsn = saved.last_checkpoint_lsn;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Computes the domain-isolated BLAKE3 hash over a sorted `BTreeMap<ChunkCoord, Vec<u8>>`.
#[must_use]
pub fn compute_logical_state_hash(chunks: &BTreeMap<ChunkCoord, Vec<u8>>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(WORLD_CHUNK_WAL_DOMAIN.as_bytes());
    hasher.update(b"\0logical_state\0");
    let count_u64 = u64::try_from(chunks.len()).unwrap_or(u64::MAX);
    hasher.update(&count_u64.to_le_bytes());
    for (coord, bytes) in chunks {
        hasher.update(&coord.x.to_le_bytes());
        hasher.update(&coord.y.to_le_bytes());
        hasher.update(&coord.z.to_le_bytes());
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(&len_u64.to_le_bytes());
        hasher.update(bytes);
    }
    *hasher.finalize().as_bytes()
}

struct ParsedHeader {
    magic: [u8; 4],
    version: u16,
    flags: u16,
    lsn: WalLsn,
    prev_record_hash: [u8; 32],
    payload_len: u32,
}

fn encode_header(
    lsn: WalLsn,
    prev_record_hash: [u8; 32],
    payload_len: u32,
) -> [u8; WAL_RECORD_HEADER_LEN] {
    let mut header = [0_u8; WAL_RECORD_HEADER_LEN];
    header[0..4].copy_from_slice(&WAL_RECORD_MAGIC);
    header[4..6].copy_from_slice(&WAL_FORMAT_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&WAL_FORMAT_FLAGS_V1.to_le_bytes());
    header[8..16].copy_from_slice(&lsn.get().to_le_bytes());
    header[16..48].copy_from_slice(&prev_record_hash);
    header[48..52].copy_from_slice(&payload_len.to_le_bytes());
    header
}

fn parse_header(bytes: &[u8]) -> ParsedHeader {
    let mut magic = [0_u8; 4];
    if let Some(s) = bytes.get(0..4) {
        magic.copy_from_slice(s);
    }
    let version = read_u16_le(bytes, 4).unwrap_or(0);
    let flags = read_u16_le(bytes, 6).unwrap_or(0);
    let lsn = WalLsn(read_u64_le(bytes, 8).unwrap_or(0));
    let mut prev_record_hash = [0_u8; 32];
    if let Some(s) = bytes.get(16..48) {
        prev_record_hash.copy_from_slice(s);
    }
    let payload_len = read_u32_le(bytes, 48).unwrap_or(0);
    ParsedHeader {
        magic,
        version,
        flags,
        lsn,
        prev_record_hash,
        payload_len,
    }
}

fn compute_record_hash(header: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(WORLD_CHUNK_WAL_DOMAIN.as_bytes());
    hasher.update(b"\0record\0");
    hasher.update(header);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn encode_payload(op: &WalOp, max_record_bytes: usize) -> Result<Vec<u8>, WalError> {
    let max_payload_bytes = max_record_bytes.saturating_sub(WAL_MIN_RECORD_LEN);
    match op {
        WalOp::PutChunkPatch { coord, bytes } => {
            let needed = 17_usize
                .checked_add(bytes.len())
                .ok_or(WalError::RecordTooLarge {
                    declared_bytes: usize::MAX,
                    max_record_bytes,
                })?;
            if needed > max_payload_bytes {
                return Err(WalError::RecordTooLarge {
                    declared_bytes: WAL_MIN_RECORD_LEN.saturating_add(needed),
                    max_record_bytes,
                });
            }
            let data_len = u32::try_from(bytes.len()).map_err(|_| WalError::RecordTooLarge {
                declared_bytes: WAL_MIN_RECORD_LEN.saturating_add(needed),
                max_record_bytes,
            })?;
            let mut out = Vec::with_capacity(needed);
            out.push(OP_TAG_PUT_CHUNK_PATCH);
            out.extend_from_slice(&coord.x.to_le_bytes());
            out.extend_from_slice(&coord.y.to_le_bytes());
            out.extend_from_slice(&coord.z.to_le_bytes());
            out.extend_from_slice(&data_len.to_le_bytes());
            out.extend_from_slice(bytes);
            Ok(out)
        }
        WalOp::DeleteChunk { coord } => {
            let needed = 13_usize;
            if needed > max_payload_bytes {
                return Err(WalError::RecordTooLarge {
                    declared_bytes: WAL_MIN_RECORD_LEN.saturating_add(needed),
                    max_record_bytes,
                });
            }
            let mut out = Vec::with_capacity(needed);
            out.push(OP_TAG_DELETE_CHUNK);
            out.extend_from_slice(&coord.x.to_le_bytes());
            out.extend_from_slice(&coord.y.to_le_bytes());
            out.extend_from_slice(&coord.z.to_le_bytes());
            Ok(out)
        }
        WalOp::CheckpointBarrier { snapshot_lsn } => {
            let needed = 9_usize;
            if needed > max_payload_bytes {
                return Err(WalError::RecordTooLarge {
                    declared_bytes: WAL_MIN_RECORD_LEN.saturating_add(needed),
                    max_record_bytes,
                });
            }
            let mut out = Vec::with_capacity(needed);
            out.push(OP_TAG_CHECKPOINT_BARRIER);
            out.extend_from_slice(&snapshot_lsn.get().to_le_bytes());
            Ok(out)
        }
    }
}

fn decode_payload(payload: &[u8], offset: usize, lsn: WalLsn) -> Result<WalOp, WalError> {
    let Some(&tag) = payload.first() else {
        return Err(WalError::MalformedPayload {
            offset,
            lsn,
            reason: "empty payload",
        });
    };

    match tag {
        OP_TAG_PUT_CHUNK_PATCH => {
            let (Some(x), Some(y), Some(z), Some(data_len)) = (
                read_i32_le(payload, 1),
                read_i32_le(payload, 5),
                read_i32_le(payload, 9),
                read_u32_le(payload, 13),
            ) else {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "truncated PutChunkPatch header",
                });
            };
            let data_len_usize = usize::try_from(data_len).unwrap_or(usize::MAX);
            let expected_len = 17_usize.saturating_add(data_len_usize);
            if payload.len() != expected_len {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "PutChunkPatch byte length mismatch",
                });
            }
            let Some(data) = payload.get(17..expected_len) else {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "PutChunkPatch slice out of bounds",
                });
            };
            Ok(WalOp::PutChunkPatch {
                coord: ChunkCoord::new(x, y, z),
                bytes: data.to_vec(),
            })
        }
        OP_TAG_DELETE_CHUNK => {
            if payload.len() != 13 {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "DeleteChunk payload length must be 13 bytes",
                });
            }
            let (Some(x), Some(y), Some(z)) = (
                read_i32_le(payload, 1),
                read_i32_le(payload, 5),
                read_i32_le(payload, 9),
            ) else {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "truncated DeleteChunk coord",
                });
            };
            Ok(WalOp::DeleteChunk {
                coord: ChunkCoord::new(x, y, z),
            })
        }
        OP_TAG_CHECKPOINT_BARRIER => {
            if payload.len() != 9 {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "CheckpointBarrier payload length must be 9 bytes",
                });
            }
            let Some(snapshot_lsn) = read_u64_le(payload, 1) else {
                return Err(WalError::MalformedPayload {
                    offset,
                    lsn,
                    reason: "truncated CheckpointBarrier snapshot_lsn",
                });
            };
            Ok(WalOp::CheckpointBarrier {
                snapshot_lsn: WalLsn(snapshot_lsn),
            })
        }
        _ => Err(WalError::MalformedPayload {
            offset,
            lsn,
            reason: "unknown WalOp tag",
        }),
    }
}

fn apply_op_to_state(
    chunks: &mut BTreeMap<ChunkCoord, Vec<u8>>,
    last_checkpoint_lsn: &mut Option<WalLsn>,
    op: WalOp,
) {
    match op {
        WalOp::PutChunkPatch { coord, bytes } => {
            chunks.insert(coord, bytes);
        }
        WalOp::DeleteChunk { coord } => {
            chunks.remove(&coord);
        }
        WalOp::CheckpointBarrier { snapshot_lsn } => {
            *last_checkpoint_lsn = Some(snapshot_lsn);
        }
    }
}

fn read_u16_le(bytes: &[u8], start: usize) -> Option<u16> {
    let slice = bytes.get(start..start.checked_add(2)?)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], start: usize) -> Option<u32> {
    let slice = bytes.get(start..start.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_i32_le(bytes: &[u8], start: usize) -> Option<i32> {
    let slice = bytes.get(start..start.checked_add(4)?)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

fn read_u64_le(bytes: &[u8], start: usize) -> Option<u64> {
    let slice = bytes.get(start..start.checked_add(8)?)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

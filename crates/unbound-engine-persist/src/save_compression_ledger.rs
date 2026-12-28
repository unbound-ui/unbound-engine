use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::{PieParticipant, hash_to_hex};

pub const SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION: u32 = 1;
pub const SAVE_COMPRESSION_LEDGER_STATE_DOMAIN: &str = "unbound.persist.save_compression_ledger.v1";
pub const DEFAULT_COMPRESSION_CHUNK_SIZE: usize = 4096;
pub const DEFAULT_MAX_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_CHUNK_COUNT: usize = 4096;

const RLE_REPEAT_FLAG: u8 = 0x80;
const RLE_MIN_REPEAT_LEN: usize = 3;
const RLE_MAX_REPEAT_LEN: usize = 130;
const RLE_MAX_LITERAL_LEN: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChunkDigest([u8; 32]);

impl ChunkDigest {
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    #[must_use]
    pub const fn from_raw(raw: [u8; 32]) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hash_to_hex(&self.0)
    }
}

impl fmt::Display for ChunkDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CompressionCodec {
    Raw,
    DeterministicRle,
}

impl CompressionCodec {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Raw => 0,
            Self::DeterministicRle => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressedChunkRecord {
    pub codec: CompressionCodec,
    pub raw_len: usize,
    pub compressed_bytes: Vec<u8>,
    pub digest: ChunkDigest,
}

impl CompressedChunkRecord {
    #[must_use]
    pub fn compressed_len(&self) -> usize {
        self.compressed_bytes.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveBlockManifest {
    pub schema_version: u32,
    pub chunks: Vec<ChunkDigest>,
    pub total_raw_bytes: usize,
}

impl SaveBlockManifest {
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    #[must_use]
    pub fn unique_chunk_count(&self) -> usize {
        let mut unique = BTreeSet::new();
        for &digest in &self.chunks {
            unique.insert(digest);
        }
        unique.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionLedgerConfig {
    pub chunk_size: usize,
    pub max_expanded_bytes: usize,
    pub max_chunk_count: usize,
}

impl CompressionLedgerConfig {
    pub fn new(
        chunk_size: usize,
        max_expanded_bytes: usize,
        max_chunk_count: usize,
    ) -> Result<Self, CompressionLedgerError> {
        let config = Self {
            chunk_size,
            max_expanded_bytes,
            max_chunk_count,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), CompressionLedgerError> {
        if self.chunk_size == 0 {
            return Err(CompressionLedgerError::ZeroChunkSize);
        }
        if self.max_expanded_bytes == 0 {
            return Err(CompressionLedgerError::InvalidMaxExpandedBytes);
        }
        if self.max_chunk_count == 0 {
            return Err(CompressionLedgerError::InvalidMaxChunkCount);
        }
        if self.chunk_size > self.max_expanded_bytes {
            return Err(CompressionLedgerError::ChunkSizeExceedsMaxExpandedBytes {
                chunk_size: self.chunk_size,
                max_expanded_bytes: self.max_expanded_bytes,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompressionLedgerStats {
    pub unique_chunks: usize,
    pub total_ingested_chunks: u64,
    pub deduplicated_chunk_hits: u64,
    pub total_raw_bytes_stored: u64,
    pub total_compressed_bytes_stored: u64,
    pub rle_chunk_count: usize,
    pub raw_chunk_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressionLedgerError {
    ZeroChunkSize,
    InvalidMaxExpandedBytes,
    InvalidMaxChunkCount,
    ChunkSizeExceedsMaxExpandedBytes {
        chunk_size: usize,
        max_expanded_bytes: usize,
    },
    EmptyPayload,
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    PayloadTooLarge {
        actual: usize,
        max_allowed: usize,
    },
    ChunkCountExceeded {
        actual: usize,
        max_allowed: usize,
    },
    ChunkPoolCapacityExceeded {
        required: usize,
        max_allowed: usize,
    },
    MissingChunk {
        digest: ChunkDigest,
    },
    DeclaredExpandedLengthExceeded {
        digest: ChunkDigest,
        declared: usize,
        max_allowed: usize,
    },
    ExpandedLengthMismatch {
        digest: ChunkDigest,
        expected: usize,
        actual: usize,
    },
    TotalExpandedLengthMismatch {
        declared_total: usize,
        actual_total: usize,
    },
    MalformedRleStream {
        digest: ChunkDigest,
        offset: usize,
        reason: &'static str,
    },
    DigestMismatch {
        expected: ChunkDigest,
        actual: ChunkDigest,
    },
}

impl fmt::Display for CompressionLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroChunkSize => f.write_str("compression ledger chunk_size must be > 0"),
            Self::InvalidMaxExpandedBytes => {
                f.write_str("compression ledger max_expanded_bytes must be > 0")
            }
            Self::InvalidMaxChunkCount => {
                f.write_str("compression ledger max_chunk_count must be > 0")
            }
            Self::ChunkSizeExceedsMaxExpandedBytes {
                chunk_size,
                max_expanded_bytes,
            } => write!(
                f,
                "chunk_size ({chunk_size}) exceeds max_expanded_bytes ({max_expanded_bytes})"
            ),
            Self::EmptyPayload => f.write_str("save payload must not be empty"),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported save block manifest schema_version {actual}, expected {expected}"
            ),
            Self::PayloadTooLarge {
                actual,
                max_allowed,
            } => write!(
                f,
                "payload size ({actual} bytes) exceeds max_expanded_bytes ({max_allowed} bytes)"
            ),
            Self::ChunkCountExceeded {
                actual,
                max_allowed,
            } => write!(
                f,
                "chunk count ({actual}) exceeds max_chunk_count ({max_allowed})"
            ),
            Self::ChunkPoolCapacityExceeded {
                required,
                max_allowed,
            } => write!(
                f,
                "chunk pool capacity ({required}) exceeds max_chunk_count ({max_allowed})"
            ),
            Self::MissingChunk { digest } => write!(f, "missing chunk digest {digest}"),
            Self::DeclaredExpandedLengthExceeded {
                digest,
                declared,
                max_allowed,
            } => write!(
                f,
                "chunk {digest} declared expanded length ({declared}) exceeds limit ({max_allowed})"
            ),
            Self::ExpandedLengthMismatch {
                digest,
                expected,
                actual,
            } => write!(
                f,
                "chunk {digest} expanded length mismatch: expected {expected}, actual {actual}"
            ),
            Self::TotalExpandedLengthMismatch {
                declared_total,
                actual_total,
            } => write!(
                f,
                "manifest total_raw_bytes mismatch: declared {declared_total}, actual {actual_total}"
            ),
            Self::MalformedRleStream {
                digest,
                offset,
                reason,
            } => write!(
                f,
                "malformed deterministic RLE stream in chunk {digest} at byte {offset}: {reason}"
            ),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "chunk digest mismatch: expected {expected}, actual {actual}"
            ),
        }
    }
}

impl std::error::Error for CompressionLedgerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveCompressionLedgerState {
    config: CompressionLedgerConfig,
    chunks: BTreeMap<ChunkDigest, CompressedChunkRecord>,
    total_ingested_chunks: u64,
    deduplicated_chunk_hits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveCompressionLedger {
    state: SaveCompressionLedgerState,
    pie_snapshot: Option<SaveCompressionLedgerState>,
}

impl SaveCompressionLedger {
    pub fn new(config: CompressionLedgerConfig) -> Result<Self, CompressionLedgerError> {
        config.validate()?;
        Ok(Self {
            state: SaveCompressionLedgerState {
                config,
                chunks: BTreeMap::new(),
                total_ingested_chunks: 0,
                deduplicated_chunk_hits: 0,
            },
            pie_snapshot: None,
        })
    }

    pub fn from_parts(
        config: CompressionLedgerConfig,
        chunks: BTreeMap<ChunkDigest, CompressedChunkRecord>,
    ) -> Result<Self, CompressionLedgerError> {
        config.validate()?;
        if chunks.len() > config.max_chunk_count {
            return Err(CompressionLedgerError::ChunkPoolCapacityExceeded {
                required: chunks.len(),
                max_allowed: config.max_chunk_count,
            });
        }
        Ok(Self {
            state: SaveCompressionLedgerState {
                config,
                chunks,
                total_ingested_chunks: 0,
                deduplicated_chunk_hits: 0,
            },
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> CompressionLedgerConfig {
        self.state.config
    }

    #[must_use]
    pub const fn chunks(&self) -> &BTreeMap<ChunkDigest, CompressedChunkRecord> {
        &self.state.chunks
    }

    #[must_use]
    pub fn get_chunk(&self, digest: &ChunkDigest) -> Option<&CompressedChunkRecord> {
        self.state.chunks.get(digest)
    }

    pub fn clear(&mut self) {
        self.state.chunks.clear();
        self.state.total_ingested_chunks = 0;
        self.state.deduplicated_chunk_hits = 0;
    }

    #[must_use]
    pub fn stats(&self) -> CompressionLedgerStats {
        let mut total_raw_bytes_stored: u64 = 0;
        let mut total_compressed_bytes_stored: u64 = 0;
        let mut rle_chunk_count: usize = 0;
        let mut raw_chunk_count: usize = 0;

        for record in self.state.chunks.values() {
            let raw_u64 = u64::try_from(record.raw_len).unwrap_or(u64::MAX);
            let comp_u64 = u64::try_from(record.compressed_bytes.len()).unwrap_or(u64::MAX);
            total_raw_bytes_stored = total_raw_bytes_stored.saturating_add(raw_u64);
            total_compressed_bytes_stored = total_compressed_bytes_stored.saturating_add(comp_u64);
            match record.codec {
                CompressionCodec::Raw => raw_chunk_count = raw_chunk_count.saturating_add(1),
                CompressionCodec::DeterministicRle => {
                    rle_chunk_count = rle_chunk_count.saturating_add(1);
                }
            }
        }

        CompressionLedgerStats {
            unique_chunks: self.state.chunks.len(),
            total_ingested_chunks: self.state.total_ingested_chunks,
            deduplicated_chunk_hits: self.state.deduplicated_chunk_hits,
            total_raw_bytes_stored,
            total_compressed_bytes_stored,
            rle_chunk_count,
            raw_chunk_count,
        }
    }

    pub fn ingest_payload(
        &mut self,
        payload: &[u8],
    ) -> Result<SaveBlockManifest, CompressionLedgerError> {
        self.state.config.validate()?;
        if payload.is_empty() {
            return Err(CompressionLedgerError::EmptyPayload);
        }
        if payload.len() > self.state.config.max_expanded_bytes {
            return Err(CompressionLedgerError::PayloadTooLarge {
                actual: payload.len(),
                max_allowed: self.state.config.max_expanded_bytes,
            });
        }

        let chunk_count = payload.len().div_ceil(self.state.config.chunk_size);
        if chunk_count > self.state.config.max_chunk_count {
            return Err(CompressionLedgerError::ChunkCountExceeded {
                actual: chunk_count,
                max_allowed: self.state.config.max_chunk_count,
            });
        }

        let mut manifest_chunks = Vec::with_capacity(chunk_count);
        let mut staged_new_chunks: BTreeMap<ChunkDigest, CompressedChunkRecord> = BTreeMap::new();
        let mut dedup_hits_delta: u64 = 0;

        for slice in payload.chunks(self.state.config.chunk_size) {
            let digest = ChunkDigest::from_bytes(slice);
            manifest_chunks.push(digest);

            if self.state.chunks.contains_key(&digest) || staged_new_chunks.contains_key(&digest) {
                dedup_hits_delta = dedup_hits_delta.saturating_add(1);
                continue;
            }

            let required_pool_len = self
                .state
                .chunks
                .len()
                .saturating_add(staged_new_chunks.len())
                .saturating_add(1);
            if required_pool_len > self.state.config.max_chunk_count {
                return Err(CompressionLedgerError::ChunkPoolCapacityExceeded {
                    required: required_pool_len,
                    max_allowed: self.state.config.max_chunk_count,
                });
            }

            let record = encode_chunk_record(slice, digest);
            staged_new_chunks.insert(digest, record);
        }

        self.state.chunks.extend(staged_new_chunks);
        let ingested_delta = u64::try_from(chunk_count).unwrap_or(u64::MAX);
        self.state.total_ingested_chunks = self
            .state
            .total_ingested_chunks
            .saturating_add(ingested_delta);
        self.state.deduplicated_chunk_hits = self
            .state
            .deduplicated_chunk_hits
            .saturating_add(dedup_hits_delta);

        Ok(SaveBlockManifest {
            schema_version: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
            chunks: manifest_chunks,
            total_raw_bytes: payload.len(),
        })
    }

    pub fn reconstruct_payload(
        &self,
        manifest: &SaveBlockManifest,
    ) -> Result<Vec<u8>, CompressionLedgerError> {
        self.state.config.validate()?;
        if manifest.schema_version != SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION {
            return Err(CompressionLedgerError::UnsupportedSchemaVersion {
                expected: SAVE_COMPRESSION_LEDGER_SCHEMA_VERSION,
                actual: manifest.schema_version,
            });
        }
        if manifest.chunks.is_empty() || manifest.total_raw_bytes == 0 {
            return Err(CompressionLedgerError::EmptyPayload);
        }
        if manifest.chunks.len() > self.state.config.max_chunk_count {
            return Err(CompressionLedgerError::ChunkCountExceeded {
                actual: manifest.chunks.len(),
                max_allowed: self.state.config.max_chunk_count,
            });
        }
        if manifest.total_raw_bytes > self.state.config.max_expanded_bytes {
            return Err(CompressionLedgerError::PayloadTooLarge {
                actual: manifest.total_raw_bytes,
                max_allowed: self.state.config.max_expanded_bytes,
            });
        }

        let mut planned_total: usize = 0;
        let single_chunk_limit = self
            .state
            .config
            .chunk_size
            .min(self.state.config.max_expanded_bytes);

        for &digest in &manifest.chunks {
            let record = self
                .state
                .chunks
                .get(&digest)
                .ok_or(CompressionLedgerError::MissingChunk { digest })?;
            if record.digest != digest {
                return Err(CompressionLedgerError::DigestMismatch {
                    expected: digest,
                    actual: record.digest,
                });
            }
            if record.raw_len == 0 || record.raw_len > single_chunk_limit {
                return Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
                    digest,
                    declared: record.raw_len,
                    max_allowed: single_chunk_limit,
                });
            }
            planned_total = planned_total.checked_add(record.raw_len).ok_or(
                CompressionLedgerError::PayloadTooLarge {
                    actual: usize::MAX,
                    max_allowed: self.state.config.max_expanded_bytes,
                },
            )?;
            if planned_total > self.state.config.max_expanded_bytes {
                return Err(CompressionLedgerError::PayloadTooLarge {
                    actual: planned_total,
                    max_allowed: self.state.config.max_expanded_bytes,
                });
            }
        }

        if planned_total != manifest.total_raw_bytes {
            return Err(CompressionLedgerError::TotalExpandedLengthMismatch {
                declared_total: manifest.total_raw_bytes,
                actual_total: planned_total,
            });
        }

        let mut output = Vec::with_capacity(manifest.total_raw_bytes);
        for &digest in &manifest.chunks {
            let record = self
                .state
                .chunks
                .get(&digest)
                .ok_or(CompressionLedgerError::MissingChunk { digest })?;
            let decoded = decode_and_verify_chunk(digest, record, single_chunk_limit)?;
            output.extend_from_slice(&decoded);
        }

        if output.len() != manifest.total_raw_bytes {
            return Err(CompressionLedgerError::TotalExpandedLengthMismatch {
                declared_total: manifest.total_raw_bytes,
                actual_total: output.len(),
            });
        }

        Ok(output)
    }

    pub fn verify_manifest_integrity(
        &self,
        manifest: &SaveBlockManifest,
    ) -> Result<(), CompressionLedgerError> {
        let _ = self.reconstruct_payload(manifest)?;
        Ok(())
    }

    pub fn verify_chunk(&self, digest: ChunkDigest) -> Result<(), CompressionLedgerError> {
        self.state.config.validate()?;
        let single_chunk_limit = self
            .state
            .config
            .chunk_size
            .min(self.state.config.max_expanded_bytes);
        let record = self
            .state
            .chunks
            .get(&digest)
            .ok_or(CompressionLedgerError::MissingChunk { digest })?;
        let _ = decode_and_verify_chunk(digest, record, single_chunk_limit)?;
        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_COMPRESSION_LEDGER_STATE_DOMAIN.as_bytes());
        hasher.update(b"\0config\0");
        write_usize_le(&mut hasher, self.state.config.chunk_size);
        write_usize_le(&mut hasher, self.state.config.max_expanded_bytes);
        write_usize_le(&mut hasher, self.state.config.max_chunk_count);

        hasher.update(b"\0meta\0");
        hasher.update(&self.state.total_ingested_chunks.to_le_bytes());
        hasher.update(&self.state.deduplicated_chunk_hits.to_le_bytes());

        hasher.update(b"\0chunks\0");
        write_usize_le(&mut hasher, self.state.chunks.len());
        for (digest, record) in &self.state.chunks {
            hasher.update(digest.as_bytes());
            hasher.update(&[record.codec.tag()]);
            write_usize_le(&mut hasher, record.raw_len);
            hasher.update(record.digest.as_bytes());
            write_usize_le(&mut hasher, record.compressed_bytes.len());
            hasher.update(&record.compressed_bytes);
        }

        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for SaveCompressionLedger {
    fn participant_name(&self) -> &'static str {
        "SaveCompressionLedger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.state.chunks.clear();
        self.state.total_ingested_chunks = 0;
        self.state.deduplicated_chunk_hits = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
pub fn encode_deterministic_rle(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut literal_buf: Vec<u8> = Vec::new();
    let mut index = 0;

    while index < input.len() {
        let byte = input[index];
        let mut run_len = 1;
        while index + run_len < input.len()
            && input[index + run_len] == byte
            && run_len < RLE_MAX_REPEAT_LEN
        {
            run_len += 1;
        }

        if run_len >= RLE_MIN_REPEAT_LEN {
            flush_rle_literals(&mut output, &mut literal_buf);
            let encoded_count = u8::try_from(run_len - RLE_MIN_REPEAT_LEN).unwrap_or(0x7F);
            output.push(RLE_REPEAT_FLAG | encoded_count);
            output.push(byte);
            index += run_len;
        } else {
            literal_buf.push(byte);
            if literal_buf.len() == RLE_MAX_LITERAL_LEN {
                flush_rle_literals(&mut output, &mut literal_buf);
            }
            index += 1;
        }
    }

    flush_rle_literals(&mut output, &mut literal_buf);
    output
}

fn flush_rle_literals(output: &mut Vec<u8>, literal_buf: &mut Vec<u8>) {
    if literal_buf.is_empty() {
        return;
    }
    let encoded_len = u8::try_from(literal_buf.len() - 1).unwrap_or(0x7F);
    output.push(encoded_len);
    output.extend_from_slice(literal_buf);
    literal_buf.clear();
}

pub fn decode_deterministic_rle(
    digest: ChunkDigest,
    encoded: &[u8],
    expected_len: usize,
    max_expanded_bytes: usize,
) -> Result<Vec<u8>, CompressionLedgerError> {
    if expected_len > max_expanded_bytes {
        return Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
            digest,
            declared: expected_len,
            max_allowed: max_expanded_bytes,
        });
    }
    if encoded.is_empty() && expected_len > 0 {
        return Err(CompressionLedgerError::MalformedRleStream {
            digest,
            offset: 0,
            reason: "empty RLE stream for non-empty chunk",
        });
    }

    let mut output = Vec::with_capacity(expected_len);
    let mut offset = 0;

    while offset < encoded.len() {
        let header = encoded[offset];
        offset += 1;

        if header & RLE_REPEAT_FLAG != 0 {
            let count = usize::from(header & !RLE_REPEAT_FLAG) + RLE_MIN_REPEAT_LEN;
            let Some(&value) = encoded.get(offset) else {
                return Err(CompressionLedgerError::MalformedRleStream {
                    digest,
                    offset: offset.saturating_sub(1),
                    reason: "truncated repeat run byte",
                });
            };
            offset += 1;

            let next_len = output.len().checked_add(count).ok_or(
                CompressionLedgerError::DeclaredExpandedLengthExceeded {
                    digest,
                    declared: usize::MAX,
                    max_allowed: max_expanded_bytes,
                },
            )?;
            if next_len > max_expanded_bytes {
                return Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
                    digest,
                    declared: next_len,
                    max_allowed: max_expanded_bytes,
                });
            }
            if next_len > expected_len {
                return Err(CompressionLedgerError::ExpandedLengthMismatch {
                    digest,
                    expected: expected_len,
                    actual: next_len,
                });
            }
            output.resize(next_len, value);
        } else {
            let count = usize::from(header) + 1;
            let Some(end) = offset.checked_add(count) else {
                return Err(CompressionLedgerError::MalformedRleStream {
                    digest,
                    offset: offset.saturating_sub(1),
                    reason: "literal length overflow",
                });
            };
            let Some(literals) = encoded.get(offset..end) else {
                return Err(CompressionLedgerError::MalformedRleStream {
                    digest,
                    offset: offset.saturating_sub(1),
                    reason: "truncated literal run",
                });
            };
            offset = end;

            let next_len = output.len().checked_add(count).ok_or(
                CompressionLedgerError::DeclaredExpandedLengthExceeded {
                    digest,
                    declared: usize::MAX,
                    max_allowed: max_expanded_bytes,
                },
            )?;
            if next_len > max_expanded_bytes {
                return Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
                    digest,
                    declared: next_len,
                    max_allowed: max_expanded_bytes,
                });
            }
            if next_len > expected_len {
                return Err(CompressionLedgerError::ExpandedLengthMismatch {
                    digest,
                    expected: expected_len,
                    actual: next_len,
                });
            }
            output.extend_from_slice(literals);
        }
    }

    if output.len() != expected_len {
        return Err(CompressionLedgerError::ExpandedLengthMismatch {
            digest,
            expected: expected_len,
            actual: output.len(),
        });
    }

    Ok(output)
}

fn encode_chunk_record(raw_chunk: &[u8], digest: ChunkDigest) -> CompressedChunkRecord {
    let rle_encoded = encode_deterministic_rle(raw_chunk);
    if rle_encoded.len() < raw_chunk.len() {
        CompressedChunkRecord {
            codec: CompressionCodec::DeterministicRle,
            raw_len: raw_chunk.len(),
            compressed_bytes: rle_encoded,
            digest,
        }
    } else {
        CompressedChunkRecord {
            codec: CompressionCodec::Raw,
            raw_len: raw_chunk.len(),
            compressed_bytes: raw_chunk.to_vec(),
            digest,
        }
    }
}

fn decode_and_verify_chunk(
    expected_digest: ChunkDigest,
    record: &CompressedChunkRecord,
    max_chunk_expanded_bytes: usize,
) -> Result<Vec<u8>, CompressionLedgerError> {
    if record.digest != expected_digest {
        return Err(CompressionLedgerError::DigestMismatch {
            expected: expected_digest,
            actual: record.digest,
        });
    }
    if record.raw_len == 0 || record.raw_len > max_chunk_expanded_bytes {
        return Err(CompressionLedgerError::DeclaredExpandedLengthExceeded {
            digest: expected_digest,
            declared: record.raw_len,
            max_allowed: max_chunk_expanded_bytes,
        });
    }

    let decoded = match record.codec {
        CompressionCodec::Raw => {
            if record.compressed_bytes.len() != record.raw_len {
                return Err(CompressionLedgerError::ExpandedLengthMismatch {
                    digest: expected_digest,
                    expected: record.raw_len,
                    actual: record.compressed_bytes.len(),
                });
            }
            record.compressed_bytes.clone()
        }
        CompressionCodec::DeterministicRle => decode_deterministic_rle(
            expected_digest,
            &record.compressed_bytes,
            record.raw_len,
            max_chunk_expanded_bytes,
        )?,
    };

    if decoded.len() != record.raw_len {
        return Err(CompressionLedgerError::ExpandedLengthMismatch {
            digest: expected_digest,
            expected: record.raw_len,
            actual: decoded.len(),
        });
    }

    let actual_digest = ChunkDigest::from_bytes(&decoded);
    if actual_digest != expected_digest {
        return Err(CompressionLedgerError::DigestMismatch {
            expected: expected_digest,
            actual: actual_digest,
        });
    }

    Ok(decoded)
}

fn write_usize_le(hasher: &mut blake3::Hasher, value: usize) {
    let as_u64 = u64::try_from(value).unwrap_or(u64::MAX);
    hasher.update(&as_u64.to_le_bytes());
}

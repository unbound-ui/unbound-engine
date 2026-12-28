use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::Blake3Hasher;

use crate::error::InputError;

pub const REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION: u32 = 1;

pub const REPLAY_MAX_ACTIVE_MODS: usize = 99;

pub const REPLAY_MOD_ID_MIN_LEN: usize = 2;

pub const REPLAY_MOD_ID_MAX_LEN: usize = 64;

pub const REPLAY_MOD_VERSION_MAX_LEN: usize = 64;

pub const REPLAY_DIGEST_HEX_LEN: usize = 64;

const REPLAY_STACK_DIGEST_DOMAIN: &[u8] = b"unbound-engine-input:replay-mod-stack-fingerprint:v1\0";

const HEX_LOWER_DIGITS: &[u8; 16] = b"0123456789abcdef";

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub fn parse_digest_hex_32(input: &str, context: &str) -> Result<[u8; 32], InputError> {
    let raw = input.as_bytes();
    if raw.len() != REPLAY_DIGEST_HEX_LEN {
        return Err(InputError::InvalidModFingerprint(format!(
            "{context}: expected {REPLAY_DIGEST_HEX_LEN}-char lowercase hex digest, got length {}",
            raw.len()
        )));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0]).ok_or_else(|| {
            InputError::InvalidModFingerprint(format!(
                "{context}: invalid lowercase hex byte at index {}",
                idx * 2
            ))
        })?;
        let lo = decode_lower_hex_nibble(chunk[1]).ok_or_else(|| {
            InputError::InvalidModFingerprint(format!(
                "{context}: invalid lowercase hex byte at index {}",
                idx * 2 + 1
            ))
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

#[must_use]
pub const fn format_digest_hex_32_buf(bytes: &[u8; 32]) -> [u8; REPLAY_DIGEST_HEX_LEN] {
    let mut out = [0_u8; REPLAY_DIGEST_HEX_LEN];
    let mut idx = 0;
    while idx < 32 {
        let byte = bytes[idx];
        out[idx * 2] = HEX_LOWER_DIGITS[(byte >> 4) as usize];
        out[idx * 2 + 1] = HEX_LOWER_DIGITS[(byte & 0x0f) as usize];
        idx += 1;
    }
    out
}

pub fn format_digest_hex_32_into(bytes: &[u8; 32], out: &mut String) {
    out.clear();
    if out.capacity() < REPLAY_DIGEST_HEX_LEN {
        out.reserve(REPLAY_DIGEST_HEX_LEN);
    }
    for &byte in bytes {
        out.push(char::from(HEX_LOWER_DIGITS[(byte >> 4) as usize]));
        out.push(char::from(HEX_LOWER_DIGITS[(byte & 0x0f) as usize]));
    }
}

#[must_use]
pub fn format_digest_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(REPLAY_DIGEST_HEX_LEN);
    format_digest_hex_32_into(bytes, &mut out);
    out
}

pub fn validate_replay_mod_id(mod_id: &str) -> Result<(), InputError> {
    let bytes = mod_id.as_bytes();
    if bytes.len() < REPLAY_MOD_ID_MIN_LEN || bytes.len() > REPLAY_MOD_ID_MAX_LEN {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod id {mod_id:?} length must be within {REPLAY_MOD_ID_MIN_LEN}..={REPLAY_MOD_ID_MAX_LEN}"
        )));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod id {mod_id:?} must start with lowercase ASCII alphanumeric character"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod id {mod_id:?} contains unsupported character (allowed: [a-z0-9._-])"
        )));
    }
    Ok(())
}

pub fn validate_replay_mod_version(version: &str) -> Result<(), InputError> {
    if version.is_empty() || version.len() > REPLAY_MOD_VERSION_MAX_LEN {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} must be 1..={REPLAY_MOD_VERSION_MAX_LEN} bytes"
        )));
    }
    let (without_build, build_meta) = match version.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (version, None),
    };
    let (core, pre_release) = match without_build.split_once('-') {
        Some((head, pre)) => (head, Some(pre)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} is missing major segment"
        )));
    };
    let Some(minor) = parts.next() else {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} is missing minor segment"
        )));
    };
    let Some(patch) = parts.next() else {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} is missing patch segment"
        )));
    };
    if parts.next().is_some() {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} has more than 3 core SemVer segments"
        )));
    }
    for segment in [major, minor, patch] {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InputError::InvalidModFingerprint(format!(
                "mod version {version:?} has non-numeric core segment {segment:?}"
            )));
        }
        if segment.len() > 1 && segment.starts_with('0') {
            return Err(InputError::InvalidModFingerprint(format!(
                "mod version {version:?} has leading zero in core segment {segment:?}"
            )));
        }
        segment.parse::<u64>().map_err(|_| {
            InputError::InvalidModFingerprint(format!(
                "mod version {version:?} core segment {segment:?} overflows u64"
            ))
        })?;
    }
    if let Some(pre) = pre_release {
        validate_semver_suffix(version, pre, "pre-release")?;
    }
    if let Some(build) = build_meta {
        validate_semver_suffix(version, build, "build metadata")?;
    }
    Ok(())
}

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> Result<(), InputError> {
    if suffix.is_empty() {
        return Err(InputError::InvalidModFingerprint(format!(
            "mod version {version:?} has empty {label} suffix"
        )));
    }
    for ident in suffix.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(InputError::InvalidModFingerprint(format!(
                "mod version {version:?} has invalid {label} identifier {ident:?}"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReplayModEntryFingerprint {
    pub mod_id: String,
    pub version: String,
    pub manifest_sha256: [u8; 32],
}

impl ReplayModEntryFingerprint {
    pub fn new(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256: [u8; 32],
    ) -> Result<Self, InputError> {
        let entry = Self {
            mod_id: mod_id.into(),
            version: version.into(),
            manifest_sha256,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn from_hex(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256_hex: &str,
    ) -> Result<Self, InputError> {
        let manifest_sha256 = parse_digest_hex_32(manifest_sha256_hex, "manifest_sha256")?;
        Self::new(mod_id, version, manifest_sha256)
    }

    pub fn validate(&self) -> Result<(), InputError> {
        validate_replay_mod_id(&self.mod_id)?;
        validate_replay_mod_version(&self.version)?;
        Ok(())
    }

    #[must_use]
    pub fn manifest_sha256_hex(&self) -> String {
        format_digest_hex_32(&self.manifest_sha256)
    }

    pub fn manifest_sha256_hex_into(&self, out: &mut String) {
        format_digest_hex_32_into(&self.manifest_sha256, out);
    }

    #[must_use]
    pub const fn manifest_sha256_hex_buf(&self) -> [u8; REPLAY_DIGEST_HEX_LEN] {
        format_digest_hex_32_buf(&self.manifest_sha256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModStackFingerprint {
    pub schema_version: u32,
    pub active_mods: Vec<ReplayModEntryFingerprint>,
    pub vfs_snapshot_blake3: [u8; 32],
}

impl ReplayModStackFingerprint {
    pub fn new(
        active_mods: Vec<ReplayModEntryFingerprint>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> Result<Self, InputError> {
        let fingerprint = Self {
            schema_version: REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION,
            active_mods,
            vfs_snapshot_blake3,
        };
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    pub fn from_hex(
        active_mods: Vec<ReplayModEntryFingerprint>,
        vfs_snapshot_blake3_hex: &str,
    ) -> Result<Self, InputError> {
        let vfs_snapshot_blake3 =
            parse_digest_hex_32(vfs_snapshot_blake3_hex, "vfs_snapshot_blake3")?;
        Self::new(active_mods, vfs_snapshot_blake3)
    }

    pub fn canonicalize_sorted_by_id(
        mut active_mods: Vec<ReplayModEntryFingerprint>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> Result<Self, InputError> {
        active_mods.sort_by(|lhs, rhs| lhs.mod_id.cmp(&rhs.mod_id));
        Self::new(active_mods, vfs_snapshot_blake3)
    }

    #[must_use]
    pub const fn vanilla(vfs_snapshot_blake3: [u8; 32]) -> Self {
        Self {
            schema_version: REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION,
            active_mods: Vec::new(),
            vfs_snapshot_blake3,
        }
    }

    #[must_use]
    pub fn is_vanilla(&self) -> bool {
        self.active_mods.is_empty()
    }

    #[must_use]
    pub fn active_mod_count(&self) -> usize {
        self.active_mods.len()
    }

    #[must_use]
    pub fn vfs_snapshot_blake3_hex(&self) -> String {
        format_digest_hex_32(&self.vfs_snapshot_blake3)
    }

    pub fn vfs_snapshot_blake3_hex_into(&self, out: &mut String) {
        format_digest_hex_32_into(&self.vfs_snapshot_blake3, out);
    }

    #[must_use]
    pub const fn vfs_snapshot_blake3_hex_buf(&self) -> [u8; REPLAY_DIGEST_HEX_LEN] {
        format_digest_hex_32_buf(&self.vfs_snapshot_blake3)
    }

    pub fn validate(&self) -> Result<(), InputError> {
        if self.schema_version != REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION {
            return Err(InputError::InvalidModFingerprint(format!(
                "unsupported replay mod fingerprint schema_version {} (expected {REPLAY_MOD_FINGERPRINT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.active_mods.len() > REPLAY_MAX_ACTIVE_MODS {
            return Err(InputError::InvalidModFingerprint(format!(
                "active_mods count {} exceeds REPLAY_MAX_ACTIVE_MODS ({REPLAY_MAX_ACTIVE_MODS})",
                self.active_mods.len()
            )));
        }
        let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
        for entry in &self.active_mods {
            entry.validate()?;
            if !seen_ids.insert(entry.mod_id.as_str()) {
                return Err(InputError::InvalidModFingerprint(format!(
                    "duplicate mod id {:?} in ReplayModStackFingerprint",
                    entry.mod_id
                )));
            }
        }
        Ok(())
    }

    pub fn compute_stack_digest(&self) -> Result<[u8; 32], InputError> {
        self.validate()?;
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(REPLAY_STACK_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_bytes(&self.vfs_snapshot_blake3);
        hasher.write_u64(self.active_mods.len() as u64);
        for (rank, entry) in self.active_mods.iter().enumerate() {
            hasher.write_u64(rank as u64);
            hasher.write_str(&entry.mod_id);
            hasher.write_str(&entry.version);
            hasher.write_bytes(&entry.manifest_sha256);
        }
        Ok(hasher.finalize())
    }

    pub fn compute_stack_digest_hex(&self) -> Result<String, InputError> {
        let digest = self.compute_stack_digest()?;
        Ok(format_digest_hex_32(&digest))
    }

    pub fn compute_stack_digest_hex_into(&self, out: &mut String) -> Result<(), InputError> {
        let digest = self.compute_stack_digest()?;
        format_digest_hex_32_into(&digest, out);
        Ok(())
    }

    pub fn verify_stack_digest(&self, expected: &[u8; 32]) -> Result<bool, InputError> {
        let actual = self.compute_stack_digest()?;
        Ok(actual == *expected)
    }

    pub fn verify_stack_digest_hex(&self, expected_hex: &str) -> Result<bool, InputError> {
        let expected = parse_digest_hex_32(expected_hex, "stack_digest")?;
        self.verify_stack_digest(&expected)
    }

    pub(crate) fn encoded_byte_len(&self) -> usize {
        let mut total = 1usize + 4 + 32 + 4;
        for entry in &self.active_mods {
            total = total
                .saturating_add(4)
                .saturating_add(entry.mod_id.len())
                .saturating_add(4)
                .saturating_add(entry.version.len())
                .saturating_add(32);
        }
        total
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplayModMismatchPolicy {
    #[default]
    Strict,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplayModMismatchKind {
    MissingMod {
        mod_id: String,
        expected_rank: usize,
        expected_version: String,
        expected_manifest_sha256: [u8; 32],
    },
    ExtraMod {
        mod_id: String,
        actual_rank: usize,
        actual_version: String,
        actual_manifest_sha256: [u8; 32],
    },
    VersionMismatch {
        mod_id: String,
        expected_version: String,
        actual_version: String,
    },
    ManifestDigestMismatch {
        mod_id: String,
        expected_manifest_sha256: [u8; 32],
        actual_manifest_sha256: [u8; 32],
    },
    LoadOrderMismatch {
        mod_id: String,
        expected_rank: usize,
        actual_rank: usize,
    },
    VfsSnapshotHashMismatch {
        expected_vfs_snapshot_blake3: [u8; 32],
        actual_vfs_snapshot_blake3: [u8; 32],
    },
}

impl fmt::Display for ReplayModMismatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMod {
                mod_id,
                expected_rank,
                expected_version,
                expected_manifest_sha256,
            } => write!(
                f,
                "missing mod '{mod_id}' (expected rank {expected_rank}, version {expected_version}, manifest_sha256={})",
                format_digest_hex_32(expected_manifest_sha256)
            ),
            Self::ExtraMod {
                mod_id,
                actual_rank,
                actual_version,
                actual_manifest_sha256,
            } => write!(
                f,
                "extra mod '{mod_id}' (active rank {actual_rank}, version {actual_version}, manifest_sha256={})",
                format_digest_hex_32(actual_manifest_sha256)
            ),
            Self::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => write!(
                f,
                "mod '{mod_id}' version mismatch (recorded {expected_version}, active {actual_version})"
            ),
            Self::ManifestDigestMismatch {
                mod_id,
                expected_manifest_sha256,
                actual_manifest_sha256,
            } => write!(
                f,
                "mod '{mod_id}' manifest SHA-256 mismatch (recorded {}, active {})",
                format_digest_hex_32(expected_manifest_sha256),
                format_digest_hex_32(actual_manifest_sha256)
            ),
            Self::LoadOrderMismatch {
                mod_id,
                expected_rank,
                actual_rank,
            } => write!(
                f,
                "mod '{mod_id}' load order mismatch (recorded rank {expected_rank}, active rank {actual_rank})"
            ),
            Self::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3,
            } => write!(
                f,
                "VFS snapshot BLAKE3 mismatch (recorded {}, active {})",
                format_digest_hex_32(expected_vfs_snapshot_blake3),
                format_digest_hex_32(actual_vfs_snapshot_blake3)
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayModMismatchReport {
    pub legacy_baseline: bool,
    pub recorded: Option<ReplayModStackFingerprint>,
    pub current: Option<ReplayModStackFingerprint>,
    pub mismatches: Vec<ReplayModMismatchKind>,
}

impl ReplayModMismatchReport {
    #[must_use]
    pub fn is_compatible(&self) -> bool {
        self.mismatches.is_empty()
    }

    #[must_use]
    pub fn mismatch_count(&self) -> usize {
        self.mismatches.len()
    }

    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        self.mismatches.iter().map(ToString::to_string).collect()
    }

    pub fn enforce(&self, policy: ReplayModMismatchPolicy) -> Result<(), InputError> {
        if !self.is_compatible() && policy == ReplayModMismatchPolicy::Strict {
            return Err(InputError::ModStackMismatch {
                report: Box::new(self.clone()),
            });
        }
        Ok(())
    }
}

impl fmt::Display for ReplayModMismatchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mismatches.is_empty() {
            return write!(f, "replay mod stack compatible (0 mismatches)");
        }
        write!(
            f,
            "replay mod stack incompatible with {} mismatch(es): ",
            self.mismatches.len()
        )?;
        for (idx, mismatch) in self.mismatches.iter().enumerate() {
            if idx > 0 {
                write!(f, "; ")?;
            }
            write!(f, "{mismatch}")?;
        }
        Ok(())
    }
}

pub fn compare_replay_mod_fingerprints(
    recorded: Option<&ReplayModStackFingerprint>,
    current: Option<&ReplayModStackFingerprint>,
) -> Result<ReplayModMismatchReport, InputError> {
    if let Some(rec_fp) = recorded {
        rec_fp.validate()?;
    }
    if let Some(cur_fp) = current {
        cur_fp.validate()?;
    }

    let legacy_baseline = recorded.is_none();
    let mut mismatches = Vec::new();

    match (recorded, current) {
        (None, None) => {}
        (None, Some(cur_fp)) => {
            for (rank, entry) in cur_fp.active_mods.iter().enumerate() {
                mismatches.push(ReplayModMismatchKind::ExtraMod {
                    mod_id: entry.mod_id.clone(),
                    actual_rank: rank,
                    actual_version: entry.version.clone(),
                    actual_manifest_sha256: entry.manifest_sha256,
                });
            }
        }
        (Some(rec_fp), None) => {
            for (rank, entry) in rec_fp.active_mods.iter().enumerate() {
                mismatches.push(ReplayModMismatchKind::MissingMod {
                    mod_id: entry.mod_id.clone(),
                    expected_rank: rank,
                    expected_version: entry.version.clone(),
                    expected_manifest_sha256: entry.manifest_sha256,
                });
            }
        }
        (Some(rec_fp), Some(cur_fp)) => {
            let mut rec_by_id: BTreeMap<&str, (usize, &ReplayModEntryFingerprint)> =
                BTreeMap::new();
            for (rank, entry) in rec_fp.active_mods.iter().enumerate() {
                rec_by_id.insert(entry.mod_id.as_str(), (rank, entry));
            }
            let mut cur_by_id: BTreeMap<&str, (usize, &ReplayModEntryFingerprint)> =
                BTreeMap::new();
            for (rank, entry) in cur_fp.active_mods.iter().enumerate() {
                cur_by_id.insert(entry.mod_id.as_str(), (rank, entry));
            }

            let mut rec_common_order: BTreeMap<&str, usize> = BTreeMap::new();
            let mut rec_common_idx = 0usize;
            for entry in &rec_fp.active_mods {
                if cur_by_id.contains_key(entry.mod_id.as_str()) {
                    rec_common_order.insert(entry.mod_id.as_str(), rec_common_idx);
                    rec_common_idx += 1;
                }
            }
            let mut cur_common_order: BTreeMap<&str, usize> = BTreeMap::new();
            let mut cur_common_idx = 0usize;
            for entry in &cur_fp.active_mods {
                if rec_by_id.contains_key(entry.mod_id.as_str()) {
                    cur_common_order.insert(entry.mod_id.as_str(), cur_common_idx);
                    cur_common_idx += 1;
                }
            }

            let mut all_ids: BTreeSet<&str> = BTreeSet::new();
            all_ids.extend(rec_by_id.keys().copied());
            all_ids.extend(cur_by_id.keys().copied());

            for mod_id in all_ids {
                match (rec_by_id.get(mod_id), cur_by_id.get(mod_id)) {
                    (Some(&(rec_rank, rec_entry)), None) => {
                        mismatches.push(ReplayModMismatchKind::MissingMod {
                            mod_id: rec_entry.mod_id.clone(),
                            expected_rank: rec_rank,
                            expected_version: rec_entry.version.clone(),
                            expected_manifest_sha256: rec_entry.manifest_sha256,
                        });
                    }
                    (None, Some(&(cur_rank, cur_entry))) => {
                        mismatches.push(ReplayModMismatchKind::ExtraMod {
                            mod_id: cur_entry.mod_id.clone(),
                            actual_rank: cur_rank,
                            actual_version: cur_entry.version.clone(),
                            actual_manifest_sha256: cur_entry.manifest_sha256,
                        });
                    }
                    (Some(&(rec_rank, rec_entry)), Some(&(cur_rank, cur_entry))) => {
                        if rec_entry.version != cur_entry.version {
                            mismatches.push(ReplayModMismatchKind::VersionMismatch {
                                mod_id: rec_entry.mod_id.clone(),
                                expected_version: rec_entry.version.clone(),
                                actual_version: cur_entry.version.clone(),
                            });
                        }
                        if rec_entry.manifest_sha256 != cur_entry.manifest_sha256 {
                            mismatches.push(ReplayModMismatchKind::ManifestDigestMismatch {
                                mod_id: rec_entry.mod_id.clone(),
                                expected_manifest_sha256: rec_entry.manifest_sha256,
                                actual_manifest_sha256: cur_entry.manifest_sha256,
                            });
                        }
                        if rec_common_order.get(mod_id) != cur_common_order.get(mod_id) {
                            mismatches.push(ReplayModMismatchKind::LoadOrderMismatch {
                                mod_id: rec_entry.mod_id.clone(),
                                expected_rank: rec_rank,
                                actual_rank: cur_rank,
                            });
                        }
                    }
                    (None, None) => {}
                }
            }

            if rec_fp.vfs_snapshot_blake3 != cur_fp.vfs_snapshot_blake3 {
                mismatches.push(ReplayModMismatchKind::VfsSnapshotHashMismatch {
                    expected_vfs_snapshot_blake3: rec_fp.vfs_snapshot_blake3,
                    actual_vfs_snapshot_blake3: cur_fp.vfs_snapshot_blake3,
                });
            }
        }
    }

    Ok(ReplayModMismatchReport {
        legacy_baseline,
        recorded: recorded.cloned(),
        current: current.cloned(),
        mismatches,
    })
}

pub fn check_replay_mod_compatibility(
    recorded: Option<&ReplayModStackFingerprint>,
    current: Option<&ReplayModStackFingerprint>,
    policy: ReplayModMismatchPolicy,
) -> Result<ReplayModMismatchReport, InputError> {
    let report = compare_replay_mod_fingerprints(recorded, current)?;
    report.enforce(policy)?;
    Ok(report)
}

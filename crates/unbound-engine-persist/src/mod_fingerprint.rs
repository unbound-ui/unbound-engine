use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    parse_ron_strict_bytes, parse_ron_strict_with_depth, to_canonical_ron_string,
};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, SlotPreview, encode_hex, encode_hex_into};
use crate::error::{PersistError, PersistResult};
use crate::slot_manager::SLOT_ACTIVE_MODS_DIGEST_TAG;

pub const SLOT_MOD_FINGERPRINT_TAG: &str = "unbound.mod_fingerprint";

pub const MOD_FINGERPRINT_SCHEMA_VERSION: u32 = 1;

pub const MAX_ACTIVE_MODS: usize = 99;

pub const MOD_ID_MIN_LEN: usize = 2;

pub const MOD_ID_MAX_LEN: usize = 64;

pub const DIGEST_HEX_LEN: usize = 64;

const STACK_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-stack-fingerprint:v1\0";

mod hex32_serde {
    use super::{DIGEST_HEX_LEN, decode_hex_32_raw, encode_hex};
    use serde::{Deserializer, Serializer, de};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_hex(bytes))
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    formatter,
                    "a {DIGEST_HEX_LEN}-character lowercase hexadecimal 32-byte digest"
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_hex_32_raw(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

fn decode_hex_32_raw(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != DIGEST_HEX_LEN {
        return Err(format!(
            "expected {DIGEST_HEX_LEN}-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2))?;
        let lo = decode_lower_hex_nibble(chunk[1])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2 + 1))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub fn parse_digest_hex_32(input: &str, context: &str) -> PersistResult<[u8; 32]> {
    decode_hex_32_raw(input)
        .map_err(|reason| PersistError::MalformedPayload(format!("{context}: {reason}")))
}

#[must_use]
pub fn format_digest_hex_32(bytes: &[u8; 32]) -> String {
    encode_hex(bytes)
}

pub fn validate_mod_id(id: &str) -> PersistResult<()> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(PersistError::MalformedPayload(format!(
            "mod id {id:?} length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        )));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(PersistError::MalformedPayload(format!(
            "mod id {id:?} must start with lowercase ASCII alphanumeric character"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(PersistError::MalformedPayload(format!(
            "mod id {id:?} contains unsupported character (allowed: [a-z0-9._-])"
        )));
    }
    Ok(())
}

pub fn validate_mod_version(version: &str) -> PersistResult<()> {
    if version.is_empty() || version.len() > 64 {
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} must be 1..=64 bytes"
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
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} is missing major segment"
        )));
    };
    let Some(minor) = parts.next() else {
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} is missing minor segment"
        )));
    };
    let Some(patch) = parts.next() else {
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} is missing patch segment"
        )));
    };
    if parts.next().is_some() {
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} has more than 3 core SemVer segments"
        )));
    }
    for segment in [major, minor, patch] {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PersistError::MalformedPayload(format!(
                "mod version {version:?} has non-numeric core segment {segment:?}"
            )));
        }
        if segment.len() > 1 && segment.starts_with('0') {
            return Err(PersistError::MalformedPayload(format!(
                "mod version {version:?} has leading zero in core segment {segment:?}"
            )));
        }
        segment.parse::<u64>().map_err(|_| {
            PersistError::MalformedPayload(format!(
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

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> PersistResult<()> {
    if suffix.is_empty() {
        return Err(PersistError::MalformedPayload(format!(
            "mod version {version:?} has empty {label} suffix"
        )));
    }
    for ident in suffix.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(PersistError::MalformedPayload(format!(
                "mod version {version:?} has invalid {label} identifier {ident:?}"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModFingerprintEntry {
    pub id: String,
    pub version: String,
    #[serde(with = "hex32_serde")]
    pub manifest_sha256: [u8; 32],
}

impl ModFingerprintEntry {
    pub fn new(
        id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256: [u8; 32],
    ) -> PersistResult<Self> {
        let entry = Self {
            id: id.into(),
            version: version.into(),
            manifest_sha256,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn from_hex(
        id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256_hex: &str,
    ) -> PersistResult<Self> {
        let manifest_sha256 = parse_digest_hex_32(manifest_sha256_hex, "manifest_sha256")?;
        Self::new(id, version, manifest_sha256)
    }

    pub fn validate(&self) -> PersistResult<()> {
        validate_mod_id(&self.id)?;
        validate_mod_version(&self.version)?;
        Ok(())
    }

    #[must_use]
    pub fn manifest_sha256_hex(&self) -> String {
        encode_hex(&self.manifest_sha256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModStackFingerprint {
    pub schema_version: u32,
    pub active_mods: Vec<ModFingerprintEntry>,
    #[serde(with = "hex32_serde")]
    pub vfs_snapshot_blake3: [u8; 32],
}

impl ModStackFingerprint {
    pub fn new(
        active_mods: Vec<ModFingerprintEntry>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> PersistResult<Self> {
        let fingerprint = Self {
            schema_version: MOD_FINGERPRINT_SCHEMA_VERSION,
            active_mods,
            vfs_snapshot_blake3,
        };
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    pub fn from_unsorted(
        mut active_mods: Vec<ModFingerprintEntry>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> PersistResult<Self> {
        active_mods.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
        Self::new(active_mods, vfs_snapshot_blake3)
    }

    #[must_use]
    pub const fn vanilla(vfs_snapshot_blake3: [u8; 32]) -> Self {
        Self {
            schema_version: MOD_FINGERPRINT_SCHEMA_VERSION,
            active_mods: Vec::new(),
            vfs_snapshot_blake3,
        }
    }

    #[must_use]
    pub fn is_vanilla(&self) -> bool {
        self.active_mods.is_empty()
    }

    #[must_use]
    pub fn vfs_snapshot_blake3_hex(&self) -> String {
        encode_hex(&self.vfs_snapshot_blake3)
    }

    pub fn validate(&self) -> PersistResult<()> {
        if self.schema_version != MOD_FINGERPRINT_SCHEMA_VERSION {
            return Err(PersistError::MalformedPayload(format!(
                "unsupported mod fingerprint schema_version {} (expected {MOD_FINGERPRINT_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        if self.active_mods.len() > MAX_ACTIVE_MODS {
            return Err(PersistError::MalformedPayload(format!(
                "active_mods count {} exceeds MAX_ACTIVE_MODS ({MAX_ACTIVE_MODS})",
                self.active_mods.len()
            )));
        }
        let mut prev_id: Option<&str> = None;
        for entry in &self.active_mods {
            entry.validate()?;
            if let Some(prev) = prev_id {
                match prev.cmp(entry.id.as_str()) {
                    Ordering::Equal => {
                        return Err(PersistError::MalformedPayload(format!(
                            "duplicate mod id {:?} in ModStackFingerprint",
                            entry.id
                        )));
                    }
                    Ordering::Greater => {
                        return Err(PersistError::MalformedPayload(format!(
                            "active_mods must be strictly sorted by id: {:?} appeared before {:?}",
                            prev, entry.id
                        )));
                    }
                    Ordering::Less => {}
                }
            }
            prev_id = Some(entry.id.as_str());
        }
        Ok(())
    }

    pub fn compute_stack_digest(&self) -> PersistResult<[u8; 32]> {
        self.validate()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(STACK_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.vfs_snapshot_blake3);
        hasher.update(&(self.active_mods.len() as u64).to_le_bytes());
        for entry in &self.active_mods {
            hasher.update(&(entry.id.len() as u64).to_le_bytes());
            hasher.update(entry.id.as_bytes());
            hasher.update(&(entry.version.len() as u64).to_le_bytes());
            hasher.update(entry.version.as_bytes());
            hasher.update(&entry.manifest_sha256);
        }
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn compute_stack_digest_hex(&self) -> PersistResult<String> {
        let digest = self.compute_stack_digest()?;
        Ok(encode_hex(&digest))
    }

    pub fn compute_stack_digest_hex_into(&self, out: &mut String) -> PersistResult<()> {
        let digest = self.compute_stack_digest()?;
        encode_hex_into(&digest, out);
        Ok(())
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        self.validate()?;
        to_canonical_ron_string(self)
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let fingerprint: Self =
            parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    pub fn from_ron_bytes(bytes: &[u8], context: &str) -> PersistResult<Self> {
        let fingerprint: Self = parse_ron_strict_bytes(bytes, context)?;
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    pub fn from_preview(preview: &SlotPreview) -> PersistResult<Option<Self>> {
        let Some(raw) = preview.tags.get(SLOT_MOD_FINGERPRINT_TAG) else {
            return Ok(None);
        };
        let fingerprint = Self::from_ron_str(raw, SLOT_MOD_FINGERPRINT_TAG)?;
        Ok(Some(fingerprint))
    }

    pub fn stamp_into_preview(&self, preview: &mut SlotPreview) -> PersistResult<()> {
        let encoded = self.to_canonical_ron_string()?;
        let digest_hex = self.compute_stack_digest_hex()?;
        upsert_tag(&mut preview.tags, SLOT_MOD_FINGERPRINT_TAG, &encoded);
        upsert_tag(&mut preview.tags, SLOT_ACTIVE_MODS_DIGEST_TAG, &digest_hex);
        Ok(())
    }
}

fn upsert_tag(tags: &mut std::collections::BTreeMap<String, String>, key: &str, value: &str) {
    if let Some(existing) = tags.get_mut(key) {
        existing.clear();
        existing.push_str(value);
    } else {
        tags.insert(key.to_owned(), value.to_owned());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ModMismatchPolicy {
    #[default]
    Strict,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModMismatchKind {
    MissingMod {
        mod_id: String,
        expected_version: String,
        #[serde(with = "hex32_serde")]
        expected_manifest_sha256: [u8; 32],
    },
    ExtraMod {
        mod_id: String,
        actual_version: String,
        #[serde(with = "hex32_serde")]
        actual_manifest_sha256: [u8; 32],
    },
    VersionMismatch {
        mod_id: String,
        expected_version: String,
        actual_version: String,
    },
    ManifestDigestMismatch {
        mod_id: String,
        #[serde(with = "hex32_serde")]
        expected_manifest_sha256: [u8; 32],
        #[serde(with = "hex32_serde")]
        actual_manifest_sha256: [u8; 32],
    },
    VfsSnapshotHashMismatch {
        #[serde(with = "hex32_serde")]
        expected_vfs_snapshot_blake3: [u8; 32],
        #[serde(with = "hex32_serde")]
        actual_vfs_snapshot_blake3: [u8; 32],
    },
}

impl fmt::Display for ModMismatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingMod {
                mod_id,
                expected_version,
                expected_manifest_sha256,
            } => write!(
                f,
                "missing mod '{mod_id}' (expected version {expected_version}, manifest_sha256={})",
                encode_hex(expected_manifest_sha256)
            ),
            Self::ExtraMod {
                mod_id,
                actual_version,
                actual_manifest_sha256,
            } => write!(
                f,
                "extra mod '{mod_id}' (active version {actual_version}, manifest_sha256={})",
                encode_hex(actual_manifest_sha256)
            ),
            Self::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => write!(
                f,
                "mod '{mod_id}' version mismatch (saved {expected_version}, active {actual_version})"
            ),
            Self::ManifestDigestMismatch {
                mod_id,
                expected_manifest_sha256,
                actual_manifest_sha256,
            } => write!(
                f,
                "mod '{mod_id}' manifest SHA-256 mismatch (saved {}, active {})",
                encode_hex(expected_manifest_sha256),
                encode_hex(actual_manifest_sha256)
            ),
            Self::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3,
            } => write!(
                f,
                "VFS snapshot BLAKE3 mismatch (saved {}, active {})",
                encode_hex(expected_vfs_snapshot_blake3),
                encode_hex(actual_vfs_snapshot_blake3)
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCompatibilityReport {
    pub legacy_baseline: bool,
    pub saved: Option<ModStackFingerprint>,
    pub current: Option<ModStackFingerprint>,
    pub mismatches: Vec<ModMismatchKind>,
}

impl ModCompatibilityReport {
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

    pub fn enforce(&self, policy: ModMismatchPolicy) -> PersistResult<()> {
        if !self.is_compatible() && policy == ModMismatchPolicy::Strict {
            return Err(PersistError::ModStackIncompatible {
                report: Box::new(self.clone()),
            });
        }
        Ok(())
    }
}

impl fmt::Display for ModCompatibilityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mismatches.is_empty() {
            return write!(f, "mod stack compatible (0 mismatches)");
        }
        write!(
            f,
            "mod stack incompatible with {} mismatch(es): ",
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

pub fn compare_mod_fingerprints(
    saved: Option<&ModStackFingerprint>,
    current: Option<&ModStackFingerprint>,
) -> PersistResult<ModCompatibilityReport> {
    if let Some(saved_fp) = saved {
        saved_fp.validate()?;
    }
    if let Some(current_fp) = current {
        current_fp.validate()?;
    }

    let legacy_baseline = saved.is_none();
    let mut mismatches = Vec::new();

    match (saved, current) {
        (None, None) => {}
        (None, Some(current_fp)) => {
            for entry in &current_fp.active_mods {
                mismatches.push(ModMismatchKind::ExtraMod {
                    mod_id: entry.id.clone(),
                    actual_version: entry.version.clone(),
                    actual_manifest_sha256: entry.manifest_sha256,
                });
            }
        }
        (Some(saved_fp), None) => {
            for entry in &saved_fp.active_mods {
                mismatches.push(ModMismatchKind::MissingMod {
                    mod_id: entry.id.clone(),
                    expected_version: entry.version.clone(),
                    expected_manifest_sha256: entry.manifest_sha256,
                });
            }
        }
        (Some(saved_fp), Some(current_fp)) => {
            let mut s_idx = 0usize;
            let mut c_idx = 0usize;
            while s_idx < saved_fp.active_mods.len() && c_idx < current_fp.active_mods.len() {
                let s_entry = &saved_fp.active_mods[s_idx];
                let c_entry = &current_fp.active_mods[c_idx];
                match s_entry.id.cmp(&c_entry.id) {
                    Ordering::Less => {
                        mismatches.push(ModMismatchKind::MissingMod {
                            mod_id: s_entry.id.clone(),
                            expected_version: s_entry.version.clone(),
                            expected_manifest_sha256: s_entry.manifest_sha256,
                        });
                        s_idx += 1;
                    }
                    Ordering::Greater => {
                        mismatches.push(ModMismatchKind::ExtraMod {
                            mod_id: c_entry.id.clone(),
                            actual_version: c_entry.version.clone(),
                            actual_manifest_sha256: c_entry.manifest_sha256,
                        });
                        c_idx += 1;
                    }
                    Ordering::Equal => {
                        if s_entry.version != c_entry.version {
                            mismatches.push(ModMismatchKind::VersionMismatch {
                                mod_id: s_entry.id.clone(),
                                expected_version: s_entry.version.clone(),
                                actual_version: c_entry.version.clone(),
                            });
                        }
                        if s_entry.manifest_sha256 != c_entry.manifest_sha256 {
                            mismatches.push(ModMismatchKind::ManifestDigestMismatch {
                                mod_id: s_entry.id.clone(),
                                expected_manifest_sha256: s_entry.manifest_sha256,
                                actual_manifest_sha256: c_entry.manifest_sha256,
                            });
                        }
                        s_idx += 1;
                        c_idx += 1;
                    }
                }
            }
            for s_entry in &saved_fp.active_mods[s_idx..] {
                mismatches.push(ModMismatchKind::MissingMod {
                    mod_id: s_entry.id.clone(),
                    expected_version: s_entry.version.clone(),
                    expected_manifest_sha256: s_entry.manifest_sha256,
                });
            }
            for c_entry in &current_fp.active_mods[c_idx..] {
                mismatches.push(ModMismatchKind::ExtraMod {
                    mod_id: c_entry.id.clone(),
                    actual_version: c_entry.version.clone(),
                    actual_manifest_sha256: c_entry.manifest_sha256,
                });
            }
            if saved_fp.vfs_snapshot_blake3 != current_fp.vfs_snapshot_blake3 {
                mismatches.push(ModMismatchKind::VfsSnapshotHashMismatch {
                    expected_vfs_snapshot_blake3: saved_fp.vfs_snapshot_blake3,
                    actual_vfs_snapshot_blake3: current_fp.vfs_snapshot_blake3,
                });
            }
        }
    }

    Ok(ModCompatibilityReport {
        legacy_baseline,
        saved: saved.cloned(),
        current: current.cloned(),
        mismatches,
    })
}

pub fn check_preview_mod_compatibility(
    preview: &SlotPreview,
    current: Option<&ModStackFingerprint>,
    policy: ModMismatchPolicy,
) -> PersistResult<ModCompatibilityReport> {
    let saved = ModStackFingerprint::from_preview(preview)?;
    let report = compare_mod_fingerprints(saved.as_ref(), current)?;
    report.enforce(policy)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash(seed: u8) -> [u8; 32] {
        *blake3::hash(&[seed]).as_bytes()
    }

    #[test]
    fn mod_id_and_version_validation_enforces_strict_format() {
        assert!(validate_mod_id("core.balance-v1_0").is_ok());
        assert!(validate_mod_id("ab").is_ok());
        assert!(validate_mod_id("a").is_err());
        assert!(validate_mod_id("UpperCase").is_err());
        assert!(validate_mod_id("-leading-dash").is_err());
        assert!(validate_mod_id("has space").is_err());

        assert!(validate_mod_version("1.2.3").is_ok());
        assert!(validate_mod_version("0.0.1-alpha.1+build.42").is_ok());
        assert!(validate_mod_version("1.2").is_err());
        assert!(validate_mod_version("01.2.3").is_err());
        assert!(validate_mod_version("v1.2.3").is_err());
        assert!(validate_mod_version("1.2.3-").is_err());
    }

    #[test]
    fn fingerprint_rejects_unsorted_and_duplicate_entries() {
        let mod_a = ModFingerprintEntry::new("alpha.mod", "1.0.0", sample_hash(1)).unwrap();
        let mod_b = ModFingerprintEntry::new("beta.mod", "1.0.0", sample_hash(2)).unwrap();

        let unsorted = ModStackFingerprint::new(vec![mod_b.clone(), mod_a.clone()], sample_hash(9));
        assert!(matches!(unsorted, Err(PersistError::MalformedPayload(_))));

        let duplicate =
            ModStackFingerprint::new(vec![mod_a.clone(), mod_a.clone()], sample_hash(9));
        assert!(matches!(duplicate, Err(PersistError::MalformedPayload(_))));

        let canonical =
            ModStackFingerprint::from_unsorted(vec![mod_b, mod_a], sample_hash(9)).unwrap();
        assert_eq!(canonical.active_mods[0].id, "alpha.mod");
        assert_eq!(canonical.active_mods[1].id, "beta.mod");
    }

    #[test]
    fn stack_digest_is_deterministic_and_roundtrips_canonical_ron() {
        let mod_a = ModFingerprintEntry::new("alpha.mod", "1.0.0", sample_hash(10)).unwrap();
        let mod_b = ModFingerprintEntry::new("beta.mod", "2.1.3", sample_hash(20)).unwrap();
        let fp1 = ModStackFingerprint::from_unsorted(
            vec![mod_b.clone(), mod_a.clone()],
            sample_hash(99),
        )
        .unwrap();
        let fp2 = ModStackFingerprint::new(vec![mod_a, mod_b], sample_hash(99)).unwrap();

        assert_eq!(
            fp1.compute_stack_digest().unwrap(),
            fp2.compute_stack_digest().unwrap()
        );

        let ron1 = fp1.to_canonical_ron_string().unwrap();
        let decoded = ModStackFingerprint::from_ron_str(&ron1, "test").unwrap();
        assert_eq!(decoded, fp1);
        let ron2 = decoded.to_canonical_ron_string().unwrap();
        assert_eq!(ron1, ron2);
    }

    #[test]
    fn compare_detects_all_five_mismatch_kinds_deterministically() {
        let saved = ModStackFingerprint::new(
            vec![
                ModFingerprintEntry::new("alpha.mod", "1.0.0", sample_hash(1)).unwrap(),
                ModFingerprintEntry::new("beta.mod", "1.0.0", sample_hash(2)).unwrap(),
                ModFingerprintEntry::new("gamma.mod", "1.0.0", sample_hash(3)).unwrap(),
            ],
            sample_hash(100),
        )
        .unwrap();
        let current = ModStackFingerprint::new(
            vec![
                ModFingerprintEntry::new("beta.mod", "2.0.0", sample_hash(2)).unwrap(),
                ModFingerprintEntry::new("delta.mod", "1.0.0", sample_hash(4)).unwrap(),
                ModFingerprintEntry::new("gamma.mod", "1.0.0", sample_hash(33)).unwrap(),
            ],
            sample_hash(200),
        )
        .unwrap();

        let report = compare_mod_fingerprints(Some(&saved), Some(&current)).unwrap();
        assert!(!report.is_compatible());
        assert!(!report.legacy_baseline);
        assert_eq!(report.mismatch_count(), 5);
        assert!(matches!(
            &report.mismatches[0],
            ModMismatchKind::MissingMod { mod_id, .. } if mod_id == "alpha.mod"
        ));
        assert!(matches!(
            &report.mismatches[1],
            ModMismatchKind::VersionMismatch { mod_id, expected_version, actual_version }
            if mod_id == "beta.mod" && expected_version == "1.0.0" && actual_version == "2.0.0"
        ));
        assert!(matches!(
            &report.mismatches[2],
            ModMismatchKind::ExtraMod { mod_id, .. } if mod_id == "delta.mod"
        ));
        assert!(matches!(
            &report.mismatches[3],
            ModMismatchKind::ManifestDigestMismatch { mod_id, .. } if mod_id == "gamma.mod"
        ));
        assert!(matches!(
            &report.mismatches[4],
            ModMismatchKind::VfsSnapshotHashMismatch { .. }
        ));

        assert!(matches!(
            report.enforce(ModMismatchPolicy::Strict),
            Err(PersistError::ModStackIncompatible { .. })
        ));
        assert!(report.enforce(ModMismatchPolicy::Warn).is_ok());
    }

    #[test]
    fn legacy_save_without_fingerprint_is_compatible_with_vanilla_runtime() {
        let report_none = compare_mod_fingerprints(None, None).unwrap();
        assert!(report_none.is_compatible());
        assert!(report_none.legacy_baseline);

        let vanilla = ModStackFingerprint::vanilla(sample_hash(7));
        let report_vanilla = compare_mod_fingerprints(None, Some(&vanilla)).unwrap();
        assert!(report_vanilla.is_compatible());
        assert!(report_vanilla.legacy_baseline);

        let modded = ModStackFingerprint::new(
            vec![ModFingerprintEntry::new("extra.mod", "1.0.0", sample_hash(8)).unwrap()],
            sample_hash(9),
        )
        .unwrap();
        let report_modded = compare_mod_fingerprints(None, Some(&modded)).unwrap();
        assert!(!report_modded.is_compatible());
        assert!(report_modded.legacy_baseline);
        assert_eq!(report_modded.mismatch_count(), 1);
        assert!(matches!(
            &report_modded.mismatches[0],
            ModMismatchKind::ExtraMod { mod_id, .. } if mod_id == "extra.mod"
        ));
    }
}

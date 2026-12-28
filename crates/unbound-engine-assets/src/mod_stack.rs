use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::path::PathBuf;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::mod_manifest::{
    MAX_ACTIVE_MODS, MOD_MANIFEST_FILE_NAME, ModCapability, ModDiagnostic, ModDiagnosticCode,
    ModId, ModManifest, ModSemVer, ModValidationOptions, is_reserved_mod_path, is_valid_hex_digest,
    resolve_mod_load_order, verify_mod_directory,
};
use crate::virtual_mounts::{
    DirectoryMount, MOUNT_PRIORITY_MOD, VirtualMountBackend, VirtualMountStack,
    normalize_virtual_path,
};

pub const MOD_STACK_FINGERPRINT_SCHEMA_VERSION: u32 = 1;
pub const MOD_STACK_FINGERPRINT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-stack-fingerprint:v1\0";

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveModRecord {
    pub id: ModId,
    pub version: ModSemVer,
    pub manifest_sha256: String,
    pub mount_id: String,
    pub priority: i32,
    pub capabilities: BTreeSet<ModCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackSnapshot {
    pub active_mods: Vec<ActiveModRecord>,
    pub vfs_snapshot_blake3: [u8; 32],
}

impl ModStackSnapshot {
    #[must_use]
    pub fn matches_snapshot(&self, other: &Self) -> bool {
        self.active_mods == other.active_mods
            && self.vfs_snapshot_blake3 == other.vfs_snapshot_blake3
    }

    pub fn to_fingerprint(&self) -> Result<ModStackFingerprint, ModStackFingerprintError> {
        ModStackFingerprint::from_active_mods(&self.active_mods, self.vfs_snapshot_blake3)
    }

    pub fn to_fingerprint_with_content_digests(
        &self,
        content_digests: &BTreeMap<ModId, String>,
    ) -> Result<ModStackFingerprint, ModStackFingerprintError> {
        let entries: Vec<ModFingerprintEntry> = self
            .active_mods
            .iter()
            .map(|record| ModFingerprintEntry {
                id: record.id.clone(),
                version: record.version.clone(),
                manifest_sha256: record.manifest_sha256.clone(),
                content_blake3: content_digests.get(&record.id).cloned(),
                priority: record.priority,
            })
            .collect();
        ModStackFingerprint::from_entries(entries, self.vfs_snapshot_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModFingerprintEntry {
    pub id: ModId,
    pub version: ModSemVer,
    pub manifest_sha256: String,
    pub content_blake3: Option<String>,
    pub priority: i32,
}

impl ModFingerprintEntry {
    #[must_use]
    pub fn from_active_record(record: &ActiveModRecord, content_blake3: Option<String>) -> Self {
        Self {
            id: record.id.clone(),
            version: record.version.clone(),
            manifest_sha256: record.manifest_sha256.clone(),
            content_blake3,
            priority: record.priority,
        }
    }

    pub fn validate(&self) -> Result<(), ModStackFingerprintError> {
        if !self.id.is_valid() {
            return Err(ModStackFingerprintError::InvalidModId {
                mod_id: self.id.as_str().to_owned(),
            });
        }
        if !is_valid_hex_digest(&self.manifest_sha256) {
            return Err(ModStackFingerprintError::InvalidDigestHex {
                mod_id: self.id.as_str().to_owned(),
                field: "manifest_sha256",
                value: self.manifest_sha256.clone(),
            });
        }
        if let Some(content_hash) = &self.content_blake3
            && !is_valid_hex_digest(content_hash)
        {
            return Err(ModStackFingerprintError::InvalidDigestHex {
                mod_id: self.id.as_str().to_owned(),
                field: "content_blake3",
                value: content_hash.clone(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModStackFingerprintError {
    UnsupportedSchemaVersion {
        expected: u32,
        found: u32,
    },
    TooManyActiveMods {
        count: usize,
        max: usize,
    },
    InvalidModId {
        mod_id: String,
    },
    InvalidDigestHex {
        mod_id: String,
        field: &'static str,
        value: String,
    },
    DuplicateModId {
        mod_id: String,
    },
    NonCanonicalOrder {
        previous: String,
        current: String,
    },
    DigestMismatch {
        expected: String,
        actual: String,
    },
    Serialize {
        message: String,
    },
    Deserialize {
        message: String,
    },
}

impl fmt::Display for ModStackFingerprintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "unsupported mod stack fingerprint schema_version {found} (expected {expected})"
            ),
            Self::TooManyActiveMods { count, max } => {
                write!(f, "active mods count {count} exceeds maximum {max}")
            }
            Self::InvalidModId { mod_id } => {
                write!(f, "invalid mod id `{mod_id}` in mod stack fingerprint")
            }
            Self::InvalidDigestHex {
                mod_id,
                field,
                value,
            } => write!(
                f,
                "invalid lowercase 64-char hex digest for `{field}` on mod `{mod_id}`: `{value}`"
            ),
            Self::DuplicateModId { mod_id } => {
                write!(f, "duplicate mod id `{mod_id}` in mod stack fingerprint")
            }
            Self::NonCanonicalOrder { previous, current } => write!(
                f,
                "mod stack fingerprint entries are not in canonical order: `{previous}` before `{current}`"
            ),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "mod stack fingerprint digest mismatch: expected `{expected}`, computed `{actual}`"
            ),
            Self::Serialize { message } => {
                write!(f, "failed to serialize mod stack fingerprint: {message}")
            }
            Self::Deserialize { message } => {
                write!(f, "failed to deserialize mod stack fingerprint: {message}")
            }
        }
    }
}

impl std::error::Error for ModStackFingerprintError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModStackFingerprint {
    pub schema_version: u32,
    pub active_mods: Vec<ModFingerprintEntry>,
    #[serde(with = "hex32_serde")]
    pub vfs_snapshot_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub stack_digest_blake3: [u8; 32],
}

impl ModStackFingerprint {
    pub fn from_entries(
        mut entries: Vec<ModFingerprintEntry>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> Result<Self, ModStackFingerprintError> {
        entries.sort_by(compare_fingerprint_entries);
        let mut scratch = Vec::with_capacity(256);
        let digest = compute_fingerprint_digest_into(
            MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
            &entries,
            &vfs_snapshot_blake3,
            &mut scratch,
        );
        let fingerprint = Self {
            schema_version: MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
            active_mods: entries,
            vfs_snapshot_blake3,
            stack_digest_blake3: digest,
        };
        fingerprint.validate()?;
        Ok(fingerprint)
    }

    pub fn from_active_mods(
        active_mods: &[ActiveModRecord],
        vfs_snapshot_blake3: [u8; 32],
    ) -> Result<Self, ModStackFingerprintError> {
        let entries = active_mods
            .iter()
            .map(|record| ModFingerprintEntry::from_active_record(record, None))
            .collect();
        Self::from_entries(entries, vfs_snapshot_blake3)
    }

    pub fn from_snapshot(snapshot: &ModStackSnapshot) -> Result<Self, ModStackFingerprintError> {
        Self::from_active_mods(&snapshot.active_mods, snapshot.vfs_snapshot_blake3)
    }

    #[must_use]
    pub fn vanilla(vfs_snapshot_blake3: [u8; 32]) -> Self {
        let mut scratch = Vec::with_capacity(96);
        let stack_digest_blake3 = compute_fingerprint_digest_into(
            MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
            &[],
            &vfs_snapshot_blake3,
            &mut scratch,
        );
        Self {
            schema_version: MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
            active_mods: Vec::new(),
            vfs_snapshot_blake3,
            stack_digest_blake3,
        }
    }

    #[must_use]
    pub fn is_vanilla(&self) -> bool {
        self.active_mods.is_empty()
    }

    #[must_use]
    pub fn matches_fingerprint(&self, other: &Self) -> bool {
        self.stack_digest_blake3 == other.stack_digest_blake3 && self == other
    }

    pub fn validate(&self) -> Result<(), ModStackFingerprintError> {
        if self.schema_version != MOD_STACK_FINGERPRINT_SCHEMA_VERSION {
            return Err(ModStackFingerprintError::UnsupportedSchemaVersion {
                expected: MOD_STACK_FINGERPRINT_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        if self.active_mods.len() > MAX_ACTIVE_MODS {
            return Err(ModStackFingerprintError::TooManyActiveMods {
                count: self.active_mods.len(),
                max: MAX_ACTIVE_MODS,
            });
        }
        let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
        let mut prev: Option<&ModFingerprintEntry> = None;
        for entry in &self.active_mods {
            entry.validate()?;
            if !seen_ids.insert(entry.id.as_str()) {
                return Err(ModStackFingerprintError::DuplicateModId {
                    mod_id: entry.id.as_str().to_owned(),
                });
            }
            if let Some(previous) = prev
                && compare_fingerprint_entries(previous, entry) == Ordering::Greater
            {
                return Err(ModStackFingerprintError::NonCanonicalOrder {
                    previous: format!("{}@{}", previous.id, previous.priority),
                    current: format!("{}@{}", entry.id, entry.priority),
                });
            }
            prev = Some(entry);
        }
        let mut scratch = Vec::with_capacity(256);
        let recomputed = self.compute_digest_blake3_into(&mut scratch);
        if recomputed != self.stack_digest_blake3 {
            let mut expected = String::with_capacity(64);
            let mut actual = String::with_capacity(64);
            encode_lower_hex_into(&self.stack_digest_blake3, &mut expected);
            encode_lower_hex_into(&recomputed, &mut actual);
            return Err(ModStackFingerprintError::DigestMismatch { expected, actual });
        }
        Ok(())
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        encode_fingerprint_canonical_bytes_into(
            self.schema_version,
            &self.active_mods,
            &self.vfs_snapshot_blake3,
            out,
        );
    }

    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        self.encode_canonical_bytes_into(&mut out);
        out
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        compute_fingerprint_digest_into(
            self.schema_version,
            &self.active_mods,
            &self.vfs_snapshot_blake3,
            scratch,
        )
    }

    pub fn encode_digest_hex_into(&self, out: &mut String) {
        encode_lower_hex_into(&self.stack_digest_blake3, out);
    }

    #[must_use]
    pub fn stack_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        self.encode_digest_hex_into(&mut out);
        out
    }

    #[must_use]
    pub fn vfs_snapshot_blake3_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.vfs_snapshot_blake3, &mut out);
        out
    }

    pub fn encode_canonical_text_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(out, "schema_version={}", self.schema_version);
        out.push_str("vfs_snapshot_blake3=");
        push_lower_hex_to_string(&self.vfs_snapshot_blake3, out);
        out.push('\n');
        out.push_str("stack_digest_blake3=");
        push_lower_hex_to_string(&self.stack_digest_blake3, out);
        out.push('\n');
        let _ = writeln!(out, "active_mods={}", self.active_mods.len());
        for entry in &self.active_mods {
            let content_digest = entry.content_blake3.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "mod|{}|{}|{}|{}|{}",
                entry.priority, entry.id, entry.version, entry.manifest_sha256, content_digest
            );
        }
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModStackFingerprintError> {
        self.validate()?;
        out.clear();
        let config = PrettyConfig::new().new_line(String::from("\n"));
        let serialized = ron::ser::to_string_pretty(self, config).map_err(|err| {
            ModStackFingerprintError::Serialize {
                message: err.to_string(),
            }
        })?;
        out.push_str(&serialized);
        Ok(())
    }

    pub fn to_canonical_ron_string(&self) -> Result<String, ModStackFingerprintError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModStackFingerprintError> {
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModStackFingerprintError::Deserialize {
                message: err.to_string(),
            })?;
        parsed.validate()?;
        Ok(parsed)
    }
}

fn compare_fingerprint_entries(lhs: &ModFingerprintEntry, rhs: &ModFingerprintEntry) -> Ordering {
    lhs.priority
        .cmp(&rhs.priority)
        .then_with(|| lhs.id.cmp(&rhs.id))
}

fn compute_fingerprint_digest_into(
    schema_version: u32,
    active_mods: &[ModFingerprintEntry],
    vfs_snapshot_blake3: &[u8; 32],
    scratch: &mut Vec<u8>,
) -> [u8; 32] {
    encode_fingerprint_canonical_bytes_into(
        schema_version,
        active_mods,
        vfs_snapshot_blake3,
        scratch,
    );
    *blake3::hash(scratch).as_bytes()
}

fn encode_fingerprint_canonical_bytes_into(
    schema_version: u32,
    active_mods: &[ModFingerprintEntry],
    vfs_snapshot_blake3: &[u8; 32],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(MOD_STACK_FINGERPRINT_DIGEST_DOMAIN);
    out.extend_from_slice(&schema_version.to_le_bytes());
    out.extend_from_slice(vfs_snapshot_blake3);
    out.extend_from_slice(&(active_mods.len() as u64).to_le_bytes());
    for entry in active_mods {
        out.extend_from_slice(&entry.priority.to_le_bytes());
        write_len_prefixed_bytes(out, entry.id.as_str().as_bytes());
        out.extend_from_slice(&entry.version.major.to_le_bytes());
        out.extend_from_slice(&entry.version.minor.to_le_bytes());
        out.extend_from_slice(&entry.version.patch.to_le_bytes());
        match &entry.version.pre {
            Some(pre) => {
                out.push(1);
                write_len_prefixed_bytes(out, pre.as_bytes());
            }
            None => out.push(0),
        }
        write_len_prefixed_bytes(out, entry.manifest_sha256.as_bytes());
        match &entry.content_blake3 {
            Some(digest) => {
                out.push(1);
                write_len_prefixed_bytes(out, digest.as_bytes());
            }
            None => out.push(0),
        }
    }
}

fn write_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    out.clear();
    out.reserve(bytes.len() * 2);
    push_lower_hex_to_string(bytes, out);
}

fn push_lower_hex_to_string(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn decode_lower_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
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

pub struct ModMountInput {
    pub manifest: ModManifest,
    pub manifest_sha256: String,
    pub backend: Box<dyn VirtualMountBackend>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModStackError {
    pub diagnostics: Vec<ModDiagnostic>,
}

impl ModStackError {
    #[must_use]
    pub fn has_tamper_error(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.code.is_tamper_code())
    }
}

impl fmt::Display for ModStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.diagnostics.is_empty() {
            return write!(f, "mod stack operation failed");
        }
        for (idx, diag) in self.diagnostics.iter().enumerate() {
            if idx > 0 {
                writeln!(f)?;
            }
            write!(f, "{diag}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ModStackError {}

#[derive(Debug, Default, Clone)]
pub struct ModStackController {
    active_mods: Vec<ActiveModRecord>,
}

impl ModStackController {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn active_mods(&self) -> &[ActiveModRecord] {
        &self.active_mods
    }

    pub fn unmount_all_mods(&mut self, stack: &mut VirtualMountStack) -> Vec<ActiveModRecord> {
        let removed = std::mem::take(&mut self.active_mods);
        for record in &removed {
            let _ = stack.unmount(&record.mount_id);
        }
        removed
    }

    pub fn mount_mods(
        &mut self,
        stack: &mut VirtualMountStack,
        inputs: Vec<ModMountInput>,
        options: &ModValidationOptions,
    ) -> Result<ModStackSnapshot, ModStackError> {
        let manifests: Vec<ModManifest> = inputs.iter().map(|item| item.manifest.clone()).collect();
        let resolution = resolve_mod_load_order(&manifests, options);
        let mut diagnostics = resolution.diagnostics;

        for item in &inputs {
            let mod_id = item.manifest.id.as_str().to_owned();
            let has_script_cap = item
                .manifest
                .capabilities
                .iter()
                .any(|cap| cap.is_script_capability());
            for raw_path in item.backend.list_files() {
                match normalize_virtual_path(&raw_path) {
                    Ok(clean) => {
                        if clean == MOD_MANIFEST_FILE_NAME {
                            continue;
                        }
                        if is_reserved_mod_path(&clean) {
                            diagnostics.push(ModDiagnostic::new(
                                ModDiagnosticCode::ReservedNamespaceViolation,
                                Some(mod_id.clone()),
                                Some(clean.clone()),
                                format!(
                                    "mod `{mod_id}` attempts to overwrite reserved path `{clean}`"
                                ),
                            ));
                        }
                        if !has_script_cap && is_script_extension(&clean) {
                            diagnostics.push(ModDiagnostic::new(
                                ModDiagnosticCode::ScriptFileWithoutCapability,
                                Some(mod_id.clone()),
                                Some(clean.clone()),
                                format!(
                                    "mod `{mod_id}` contains script file `{clean}` without script capability"
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        diagnostics.push(ModDiagnostic::new(
                            ModDiagnosticCode::InvalidFilePath,
                            Some(mod_id.clone()),
                            Some(raw_path.clone()),
                            format!("mod `{mod_id}` contains invalid path `{raw_path}`: {err}"),
                        ));
                    }
                }
            }
        }

        if !diagnostics.is_empty() {
            diagnostics.sort();
            diagnostics.dedup();
            return Err(ModStackError { diagnostics });
        }

        let mut inputs_by_id: BTreeMap<ModId, ModMountInput> = BTreeMap::new();
        for item in inputs {
            inputs_by_id.insert(item.manifest.id.clone(), item);
        }

        let _ = self.unmount_all_mods(stack);

        let mut mounted_records: Vec<ActiveModRecord> =
            Vec::with_capacity(resolution.load_order.len());
        for (rank, mod_id) in resolution.load_order.into_iter().enumerate() {
            let Some(item) = inputs_by_id.remove(&mod_id) else {
                continue;
            };
            let priority = MOUNT_PRIORITY_MOD + (rank as i32);
            let mount_id = item.manifest.id.mount_id();
            if let Err(err) = stack.mount(&mount_id, priority, item.backend) {
                for rec in &mounted_records {
                    let _ = stack.unmount(&rec.mount_id);
                }
                return Err(ModStackError {
                    diagnostics: vec![ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(item.manifest.id.as_str().to_owned()),
                        None,
                        format!("failed to mount `{mount_id}`: {err}"),
                    )],
                });
            }
            mounted_records.push(ActiveModRecord {
                id: item.manifest.id,
                version: item.manifest.version,
                manifest_sha256: item.manifest_sha256,
                mount_id,
                priority,
                capabilities: item.manifest.capabilities,
            });
        }

        let vfs_snapshot_blake3 = match stack.snapshot_blake3() {
            Ok(hash) => hash,
            Err(err) => {
                for rec in &mounted_records {
                    let _ = stack.unmount(&rec.mount_id);
                }
                return Err(ModStackError {
                    diagnostics: vec![ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        None,
                        None,
                        format!("failed to compute virtual mount stack snapshot: {err}"),
                    )],
                });
            }
        };

        self.active_mods = mounted_records.clone();
        Ok(ModStackSnapshot {
            active_mods: mounted_records,
            vfs_snapshot_blake3,
        })
    }

    pub fn mount_mod_directories(
        &mut self,
        stack: &mut VirtualMountStack,
        mod_dirs: &[PathBuf],
        options: &ModValidationOptions,
    ) -> Result<ModStackSnapshot, ModStackError> {
        let mut diagnostics = Vec::new();
        let mut inputs = Vec::with_capacity(mod_dirs.len());

        for dir in mod_dirs {
            let (manifest, manifest_sha256) = match ModManifest::load_from_dir(dir) {
                Ok(loaded) => loaded,
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        None,
                        Some(dir.display().to_string()),
                        format!("failed to load mod manifest: {err}"),
                    ));
                    continue;
                }
            };

            match verify_mod_directory(dir, &manifest, manifest_sha256.clone()) {
                Ok(report) => {
                    if !report.is_ok() {
                        diagnostics.extend(report.diagnostics);
                        continue;
                    }
                }
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(manifest.id.as_str().to_owned()),
                        Some(dir.display().to_string()),
                        format!("failed to verify mod directory: {err}"),
                    ));
                    continue;
                }
            }

            let backend = match DirectoryMount::open(dir) {
                Ok(mount) => Box::new(mount),
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(manifest.id.as_str().to_owned()),
                        Some(dir.display().to_string()),
                        format!("failed to open mod directory mount: {err}"),
                    ));
                    continue;
                }
            };

            inputs.push(ModMountInput {
                manifest,
                manifest_sha256,
                backend,
            });
        }

        if !diagnostics.is_empty() {
            diagnostics.sort();
            diagnostics.dedup();
            return Err(ModStackError { diagnostics });
        }

        self.mount_mods(stack, inputs, options)
    }
}

fn is_script_extension(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    [".cha", ".wasm", ".dll", ".so", ".dylib"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::{
        MOD_MANIFEST_SCHEMA_VERSION, ModDependency, ModFileDigest, ModIntegrityAlgorithm,
        ModIntegrityManifest, ModLoadOrder, blake3_hex, sha256_hex,
    };
    use crate::virtual_mounts::{MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_PATCH, MemoryMount};

    fn make_memory_mod(
        id: &str,
        files: &[(&str, &[u8])],
        deps: &[(&str, ModLoadOrder)],
    ) -> ModMountInput {
        let mut mount = MemoryMount::new();
        let mut integrity_files = BTreeMap::new();
        for (path, bytes) in files {
            mount.insert(path, bytes.to_vec()).expect("insert");
            integrity_files.insert(
                (*path).to_owned(),
                ModFileDigest {
                    bytes: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    blake3: None,
                },
            );
        }
        let mut dependencies = BTreeMap::new();
        for (dep_id, order) in deps {
            dependencies.insert(
                ModId::parse(*dep_id).expect("dep id"),
                ModDependency {
                    version_req: String::from(">=1.0.0, <2.0.0"),
                    optional: false,
                    order: *order,
                },
            );
        }
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        let manifest = ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(1, 0, 0),
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            game_compat: None,
            dependencies,
            conflicts: BTreeSet::new(),
            capabilities,
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: integrity_files,
                bundle_sha256: None,
            },
        };
        let manifest_sha256 = sha256_hex(manifest.to_ron_pretty().expect("ron").as_bytes());
        ModMountInput {
            manifest,
            manifest_sha256,
            backend: Box::new(mount),
        }
    }

    #[test]
    fn mount_order_priority_and_patch_dominance() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("data/item.ron", b"base".to_vec())
            .expect("base");
        base.insert("data/hotfix.ron", b"base-hotfix".to_vec())
            .expect("hotfix");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");

        let mut patch = MemoryMount::new();
        patch
            .insert("data/hotfix.ron", b"official-patch".to_vec())
            .expect("patch");
        stack
            .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
            .expect("mount patch");

        let mod_a = make_memory_mod(
            "community.base_pack",
            &[("data/item.ron", b"mod-a"), ("data/hotfix.ron", b"mod-a")],
            &[],
        );
        let mod_b = make_memory_mod(
            "community.overhaul",
            &[("data/item.ron", b"mod-b")],
            &[("community.base_pack", ModLoadOrder::LoadAfter)],
        );

        let mut controller = ModStackController::new();
        let snapshot = controller
            .mount_mods(
                &mut stack,
                vec![mod_b, mod_a],
                &ModValidationOptions::default(),
            )
            .expect("mount mods");

        assert_eq!(snapshot.active_mods.len(), 2);
        assert_eq!(snapshot.active_mods[0].id.as_str(), "community.base_pack");
        assert_eq!(snapshot.active_mods[0].priority, MOUNT_PRIORITY_MOD);
        assert_eq!(snapshot.active_mods[1].id.as_str(), "community.overhaul");
        assert_eq!(snapshot.active_mods[1].priority, MOUNT_PRIORITY_MOD + 1);
        assert_eq!(
            stack.read_bytes("data/item.ron").expect("read item"),
            b"mod-b"
        );
        assert_eq!(
            stack.read_bytes("data/hotfix.ron").expect("read hotfix"),
            b"official-patch"
        );

        let removed = controller.unmount_all_mods(&mut stack);
        assert_eq!(removed.len(), 2);
        assert_eq!(
            stack.read_bytes("data/item.ron").expect("fallback to base"),
            b"base"
        );
    }

    #[test]
    fn reserved_namespace_rejected_atomically() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("data/safe.ron", b"safe".to_vec())
            .expect("base");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        let before_hash = stack.snapshot_blake3().expect("before");

        let bad_mod = make_memory_mod("evil.mod", &[("engine/internal/boot.ron", b"pwned")], &[]);
        let mut controller = ModStackController::new();
        let err = controller
            .mount_mods(&mut stack, vec![bad_mod], &ModValidationOptions::default())
            .expect_err("reserved path must fail");

        assert!(
            err.diagnostics
                .iter()
                .any(|diag| diag.code == ModDiagnosticCode::ReservedNamespaceViolation)
        );
        assert!(controller.active_mods().is_empty());
        assert_eq!(stack.snapshot_blake3().expect("after"), before_hash);
    }

    #[test]
    fn fingerprint_canonical_digest_is_order_independent_and_reuses_buffers() {
        let vfs_hash = *blake3::hash(b"vfs-state-v1").as_bytes();
        let entry_a = ModFingerprintEntry {
            id: ModId::parse("community.alpha").expect("id"),
            version: ModSemVer::new(1, 2, 0),
            manifest_sha256: sha256_hex(b"manifest-a"),
            content_blake3: Some(blake3_hex(b"content-a")),
            priority: MOUNT_PRIORITY_MOD,
        };
        let entry_b = ModFingerprintEntry {
            id: ModId::parse("community.beta").expect("id"),
            version: ModSemVer::new(2, 0, 1),
            manifest_sha256: sha256_hex(b"manifest-b"),
            content_blake3: Some(blake3_hex(b"content-b")),
            priority: MOUNT_PRIORITY_MOD + 1,
        };

        let fp_ab =
            ModStackFingerprint::from_entries(vec![entry_a.clone(), entry_b.clone()], vfs_hash)
                .expect("fp ab");
        let fp_ba =
            ModStackFingerprint::from_entries(vec![entry_b, entry_a], vfs_hash).expect("fp ba");
        assert!(fp_ab.matches_fingerprint(&fp_ba));

        let mut bytes_buf = Vec::from(b"stale-prefix".as_slice());
        fp_ab.encode_canonical_bytes_into(&mut bytes_buf);
        let first_bytes = bytes_buf.clone();
        fp_ba.encode_canonical_bytes_into(&mut bytes_buf);
        assert_eq!(bytes_buf, first_bytes);

        let mut digest_buf = String::from("stale");
        fp_ab.encode_digest_hex_into(&mut digest_buf);
        assert_eq!(digest_buf, fp_ab.stack_digest_hex());

        let mut text_buf = String::from("stale");
        fp_ab.encode_canonical_text_into(&mut text_buf);
        assert!(text_buf.contains("community.alpha"));
        assert!(!text_buf.contains('\r'));

        let ron = fp_ab.to_canonical_ron_string().expect("ron");
        let roundtrip = ModStackFingerprint::from_ron_str(&ron).expect("roundtrip");
        assert!(fp_ab.matches_fingerprint(&roundtrip));
    }
}

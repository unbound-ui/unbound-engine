use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{
    MOD_MANIFEST_FILE_NAME, ModDiagnostic, ModId, ModManifest, ModSemVer, ModValidationOptions,
    blake3_hex, is_reserved_mod_path, is_valid_hex_digest, sha256_hex, validate_mod_manifest,
};
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_BUNDLE_MAGIC: &[u8; 4] = b"UBMB";
pub const MOD_BUNDLE_VERSION: u32 = 1;
pub const MOD_BUNDLE_HEADER_LEN: usize = 32;
pub const MOD_BUNDLE_TRAILER_LEN: usize = 32;
pub const MOD_BUNDLE_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-bundle:v1\0";
pub const MOD_BUNDLE_CONTENT_DOMAIN: &[u8] = b"unbound-engine-assets:mod-bundle-content:v1\0";
pub const MAX_MOD_BUNDLE_INDEX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MOD_BUNDLE_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModBundleError {
    Io {
        path: String,
        message: String,
    },
    InvalidMagic {
        found: [u8; 4],
    },
    TruncatedBundle {
        expected_min: usize,
        actual: usize,
    },
    LengthMismatch {
        expected: u64,
        actual: usize,
    },
    UnsupportedVersion {
        expected: u32,
        found: u32,
    },
    UnsupportedFlags {
        found: u32,
    },
    IndexTooLarge {
        max_bytes: usize,
        found: u64,
    },
    TooManyEntries {
        max_entries: usize,
        found: usize,
    },
    IndexCrcMismatch {
        expected: u32,
        actual: u32,
    },
    IndexSerialize {
        message: String,
    },
    IndexDeserialize {
        message: String,
    },
    BundleChecksumMismatch {
        expected: String,
        actual: String,
    },
    InvalidManifest {
        mod_id: String,
        diagnostics: Vec<ModDiagnostic>,
    },
    ManifestDigestMismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },
    InvalidPath {
        path: String,
        message: String,
    },
    DuplicatePath {
        path: String,
    },
    SelfReferencingManifest {
        path: String,
    },
    ReservedNamespaceViolation {
        path: String,
    },
    NonCanonicalEntryOrder {
        previous: String,
        current: String,
    },
    EntryOutOfBounds {
        path: String,
        offset: u64,
        length: u64,
        payload_len: usize,
    },
    NonContiguousPayload {
        path: String,
        expected_offset: u64,
        actual_offset: u64,
    },
    MissingDeclaredFile {
        path: String,
    },
    UndeclaredFile {
        path: String,
    },
    FileSizeMismatch {
        path: String,
        expected: u64,
        actual: u64,
    },
    FileCrcMismatch {
        path: String,
        expected: u32,
        actual: u32,
    },
    FileSha256Mismatch {
        path: String,
        expected: String,
        actual: String,
    },
    FileBlake3Mismatch {
        path: String,
        expected: String,
        actual: String,
    },
    ContentDigestMismatch {
        algorithm: &'static str,
        expected: String,
        actual: String,
    },
    BundleSha256Mismatch {
        expected: String,
        actual: String,
    },
    TargetDirectoryNotEmpty {
        path: String,
    },
    SymlinkRejected {
        path: String,
    },
    Asset(AssetError),
}

impl fmt::Display for ModBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "I/O error at `{path}`: {message}"),
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "invalid UBMB magic bytes: expected `UBMB`, found {found:?}"
                )
            }
            Self::TruncatedBundle {
                expected_min,
                actual,
            } => write!(
                f,
                "truncated UBMB bundle: expected at least {expected_min} bytes, found {actual}"
            ),
            Self::LengthMismatch { expected, actual } => write!(
                f,
                "UBMB bundle length mismatch: header declares {expected} bytes, actual stream is {actual} bytes"
            ),
            Self::UnsupportedVersion { expected, found } => write!(
                f,
                "unsupported UBMB version: expected {expected}, found {found}"
            ),
            Self::UnsupportedFlags { found } => {
                write!(f, "unsupported UBMB flags: {found:#010x}")
            }
            Self::IndexTooLarge { max_bytes, found } => write!(
                f,
                "UBMB index length {found} exceeds maximum allowed {max_bytes} bytes"
            ),
            Self::TooManyEntries { max_entries, found } => write!(
                f,
                "UBMB entry count {found} exceeds maximum allowed {max_entries}"
            ),
            Self::IndexCrcMismatch { expected, actual } => write!(
                f,
                "UBMB index CRC32 mismatch: expected {expected:#010x}, actual {actual:#010x}"
            ),
            Self::IndexSerialize { message } => {
                write!(f, "failed to serialize UBMB index: {message}")
            }
            Self::IndexDeserialize { message } => {
                write!(f, "failed to deserialize UBMB index: {message}")
            }
            Self::BundleChecksumMismatch { expected, actual } => write!(
                f,
                "UBMB whole-bundle BLAKE3 checksum mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::InvalidManifest {
                mod_id,
                diagnostics,
            } => write!(
                f,
                "mod `{mod_id}` manifest validation failed with {} diagnostic(s)",
                diagnostics.len()
            ),
            Self::ManifestDigestMismatch {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "UBMB embedded manifest {algorithm} mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::InvalidPath { path, message } => {
                write!(f, "invalid mod bundle path `{path}`: {message}")
            }
            Self::DuplicatePath { path } => {
                write!(f, "duplicate normalized mod bundle path `{path}`")
            }
            Self::SelfReferencingManifest { path } => {
                write!(f, "mod bundle payload must not include `{path}`")
            }
            Self::ReservedNamespaceViolation { path } => {
                write!(
                    f,
                    "mod bundle path `{path}` targets reserved engine namespace"
                )
            }
            Self::NonCanonicalEntryOrder { previous, current } => write!(
                f,
                "UBMB index entries are not in canonical sorted order: `{previous}` before `{current}`"
            ),
            Self::EntryOutOfBounds {
                path,
                offset,
                length,
                payload_len,
            } => write!(
                f,
                "UBMB entry `{path}` slice out of bounds: offset={offset}, length={length}, payload_len={payload_len}"
            ),
            Self::NonContiguousPayload {
                path,
                expected_offset,
                actual_offset,
            } => write!(
                f,
                "UBMB payload layout is non-contiguous at `{path}`: expected offset {expected_offset}, found {actual_offset}"
            ),
            Self::MissingDeclaredFile { path } => {
                write!(f, "declared file `{path}` is missing from mod bundle")
            }
            Self::UndeclaredFile { path } => {
                write!(
                    f,
                    "undeclared file `{path}` is not registered in mod manifest"
                )
            }
            Self::FileSizeMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "file `{path}` size mismatch: expected {expected} bytes, actual {actual} bytes"
            ),
            Self::FileCrcMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "file `{path}` CRC32 mismatch: expected {expected:#010x}, actual {actual:#010x}"
            ),
            Self::FileSha256Mismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "file `{path}` SHA-256 mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::FileBlake3Mismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "file `{path}` BLAKE3 mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::ContentDigestMismatch {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "UBMB content {algorithm} mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BundleSha256Mismatch { expected, actual } => write!(
                f,
                "manifest integrity.bundle_sha256 mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::TargetDirectoryNotEmpty { path } => {
                write!(
                    f,
                    "unpack target directory `{path}` already exists and is not empty"
                )
            }
            Self::SymlinkRejected { path } => {
                write!(
                    f,
                    "symbolic link rejected during mod bundle operation: `{path}`"
                )
            }
            Self::Asset(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ModBundleError {}

impl From<AssetError> for ModBundleError {
    fn from(value: AssetError) -> Self {
        Self::Asset(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBundleEntry {
    pub path: String,
    pub offset: u64,
    pub length: u64,
    pub crc32: u32,
    pub sha256: String,
    pub blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBundleIndex {
    pub bundle_version: u32,
    pub manifest_ron: String,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub entries: Vec<ModBundleEntry>,
    pub content_sha256: String,
    pub content_blake3: String,
}

impl ModBundleIndex {
    pub fn to_canonical_ron(&self) -> Result<String, ModBundleError> {
        let config = PrettyConfig::new()
            .depth_limit(16)
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false)
            .new_line("\n");
        ron::ser::to_string_pretty(self, config).map_err(|err| ModBundleError::IndexSerialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModBundleError> {
        ron::from_str::<Self>(raw).map_err(|err| ModBundleError::IndexDeserialize {
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModBundlePackOptions {
    pub validation: ModValidationOptions,
    pub require_manifest_blake3: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModBundleUnpackOptions {
    pub validation: ModValidationOptions,
    pub allow_overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModBundle {
    pub index: ModBundleIndex,
    pub payload_section: Vec<u8>,
    pub bundle_blake3: String,
    pub bundle_sha256: String,
    bytes: Vec<u8>,
}

impl ModBundle {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn write_to_file(&self, path: &Path) -> Result<(), ModBundleError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| ModBundleError::Io {
                path: parent.display().to_string(),
                message: err.to_string(),
            })?;
        }
        fs::write(path, &self.bytes).map_err(|err| ModBundleError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModBundleInspection {
    pub bundle_version: u32,
    pub mod_id: ModId,
    pub mod_name: String,
    pub mod_version: ModSemVer,
    pub manifest: ModManifest,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub content_sha256: String,
    pub content_blake3: String,
    pub bundle_blake3: String,
    pub bundle_sha256: String,
    pub file_count: usize,
    pub total_payload_bytes: u64,
    pub total_bundle_bytes: u64,
    pub entries: Vec<ModBundleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModBundleVerificationReport {
    pub mod_id: ModId,
    pub mod_version: ModSemVer,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub content_sha256: String,
    pub content_blake3: String,
    pub bundle_blake3: String,
    pub bundle_sha256: String,
    pub verified_files: usize,
    pub total_payload_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackedModBundle {
    pub manifest: ModManifest,
    pub manifest_ron: String,
    pub files: BTreeMap<String, Vec<u8>>,
    pub report: ModBundleVerificationReport,
}

fn encode_lower_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn compute_bundle_trailer_blake3(body: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_BUNDLE_DIGEST_DOMAIN);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

#[must_use]
pub fn compute_mod_bundle_content_digests(entries: &[ModBundleEntry]) -> (String, String) {
    let mut buf = Vec::new();
    buf.extend_from_slice(MOD_BUNDLE_CONTENT_DOMAIN);
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        buf.extend_from_slice(&(entry.path.len() as u64).to_le_bytes());
        buf.extend_from_slice(entry.path.as_bytes());
        buf.extend_from_slice(&entry.length.to_le_bytes());
        buf.extend_from_slice(&entry.crc32.to_le_bytes());
        buf.extend_from_slice(entry.sha256.as_bytes());
        buf.extend_from_slice(entry.blake3.as_bytes());
    }
    (sha256_hex(&buf), blake3_hex(&buf))
}

fn validate_entry_path(raw_path: &str) -> Result<String, ModBundleError> {
    let clean = normalize_virtual_path(raw_path).map_err(|err| ModBundleError::InvalidPath {
        path: raw_path.to_owned(),
        message: err.to_string(),
    })?;
    if clean == MOD_MANIFEST_FILE_NAME {
        return Err(ModBundleError::SelfReferencingManifest { path: clean });
    }
    if is_reserved_mod_path(&clean) {
        return Err(ModBundleError::ReservedNamespaceViolation { path: clean });
    }
    Ok(clean)
}

pub fn pack_mod_bundle<I, P, B>(
    manifest: &ModManifest,
    files: I,
    options: &ModBundlePackOptions,
) -> Result<ModBundle, ModBundleError>
where
    I: IntoIterator<Item = (P, B)>,
    P: AsRef<str>,
    B: AsRef<[u8]>,
{
    let validation = validate_mod_manifest(manifest, &options.validation);
    if !validation.is_ok() {
        return Err(ModBundleError::InvalidManifest {
            mod_id: manifest.id.as_str().to_owned(),
            diagnostics: validation.diagnostics,
        });
    }

    let mut normalized_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (raw_path, raw_bytes) in files {
        let clean = validate_entry_path(raw_path.as_ref())?;
        if normalized_files.contains_key(&clean) {
            return Err(ModBundleError::DuplicatePath { path: clean });
        }
        normalized_files.insert(clean, raw_bytes.as_ref().to_vec());
    }

    if normalized_files.len() > MAX_MOD_BUNDLE_ENTRIES {
        return Err(ModBundleError::TooManyEntries {
            max_entries: MAX_MOD_BUNDLE_ENTRIES,
            found: normalized_files.len(),
        });
    }

    let mut remaining = normalized_files;
    let mut entries = Vec::with_capacity(manifest.integrity.files.len());
    let mut payload_section = Vec::new();

    for (declared_path, declared_digest) in &manifest.integrity.files {
        let Some(bytes) = remaining.remove(declared_path) else {
            return Err(ModBundleError::MissingDeclaredFile {
                path: declared_path.clone(),
            });
        };

        let actual_len = bytes.len() as u64;
        if actual_len != declared_digest.bytes {
            return Err(ModBundleError::FileSizeMismatch {
                path: declared_path.clone(),
                expected: declared_digest.bytes,
                actual: actual_len,
            });
        }

        let actual_sha256 = sha256_hex(&bytes);
        if actual_sha256 != declared_digest.sha256 {
            return Err(ModBundleError::FileSha256Mismatch {
                path: declared_path.clone(),
                expected: declared_digest.sha256.clone(),
                actual: actual_sha256,
            });
        }

        let actual_blake3 = blake3_hex(&bytes);
        match &declared_digest.blake3 {
            Some(expected_blake3) => {
                if actual_blake3 != *expected_blake3 {
                    return Err(ModBundleError::FileBlake3Mismatch {
                        path: declared_path.clone(),
                        expected: expected_blake3.clone(),
                        actual: actual_blake3,
                    });
                }
            }
            None if options.require_manifest_blake3 => {
                return Err(ModBundleError::FileBlake3Mismatch {
                    path: declared_path.clone(),
                    expected: String::from("<required>"),
                    actual: actual_blake3,
                });
            }
            None => {}
        }

        let offset = payload_section.len() as u64;
        let crc32 = crc32fast::hash(&bytes);
        payload_section.extend_from_slice(&bytes);
        entries.push(ModBundleEntry {
            path: declared_path.clone(),
            offset,
            length: actual_len,
            crc32,
            sha256: actual_sha256,
            blake3: actual_blake3,
        });
    }

    if let Some((undeclared_path, _)) = remaining.into_iter().next() {
        return Err(ModBundleError::UndeclaredFile {
            path: undeclared_path,
        });
    }

    let (content_sha256, content_blake3) = compute_mod_bundle_content_digests(&entries);
    if let Some(expected_bundle_sha256) = &manifest.integrity.bundle_sha256
        && expected_bundle_sha256 != &content_sha256
    {
        return Err(ModBundleError::BundleSha256Mismatch {
            expected: expected_bundle_sha256.clone(),
            actual: content_sha256,
        });
    }

    let manifest_ron = manifest.to_ron_pretty()?;
    let manifest_sha256 = sha256_hex(manifest_ron.as_bytes());
    let manifest_blake3 = blake3_hex(manifest_ron.as_bytes());

    let index = ModBundleIndex {
        bundle_version: MOD_BUNDLE_VERSION,
        manifest_ron,
        manifest_sha256,
        manifest_blake3,
        entries,
        content_sha256,
        content_blake3,
    };

    let index_ron = index.to_canonical_ron()?;
    let index_bytes = index_ron.as_bytes();
    if index_bytes.len() > MAX_MOD_BUNDLE_INDEX_BYTES {
        return Err(ModBundleError::IndexTooLarge {
            max_bytes: MAX_MOD_BUNDLE_INDEX_BYTES,
            found: index_bytes.len() as u64,
        });
    }
    let index_crc32 = crc32fast::hash(index_bytes);
    let index_len = index_bytes.len() as u64;
    let payload_len = payload_section.len() as u64;

    let body_len = MOD_BUNDLE_HEADER_LEN + index_bytes.len() + payload_section.len();
    let mut bytes = Vec::with_capacity(body_len + MOD_BUNDLE_TRAILER_LEN);
    bytes.extend_from_slice(MOD_BUNDLE_MAGIC);
    bytes.extend_from_slice(&MOD_BUNDLE_VERSION.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&index_crc32.to_le_bytes());
    bytes.extend_from_slice(&index_len.to_le_bytes());
    bytes.extend_from_slice(&payload_len.to_le_bytes());
    bytes.extend_from_slice(index_bytes);
    bytes.extend_from_slice(&payload_section);

    let trailer = compute_bundle_trailer_blake3(&bytes);
    bytes.extend_from_slice(&trailer);

    let bundle_blake3 = encode_lower_hex_32(&trailer);
    let bundle_sha256 = sha256_hex(&bytes);

    Ok(ModBundle {
        index,
        payload_section,
        bundle_blake3,
        bundle_sha256,
        bytes,
    })
}

pub fn pack_mod_bundle_from_dir(
    mod_dir: &Path,
    options: &ModBundlePackOptions,
) -> Result<ModBundle, ModBundleError> {
    let manifest_path = mod_dir.join(MOD_MANIFEST_FILE_NAME);
    if let Ok(meta) = fs::symlink_metadata(&manifest_path)
        && meta.file_type().is_symlink()
    {
        return Err(ModBundleError::SymlinkRejected {
            path: manifest_path.display().to_string(),
        });
    }
    let (manifest, _manifest_sha256) = ModManifest::load_from_dir(mod_dir)?;
    let mut files = BTreeMap::new();
    scan_bundle_dir_recursive(mod_dir, mod_dir, &mut files)?;
    pack_mod_bundle(&manifest, files, options)
}

fn scan_bundle_dir_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), ModBundleError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(current).map_err(|err| ModBundleError::Io {
        path: current.display().to_string(),
        message: err.to_string(),
    })? {
        let entry = entry.map_err(|err| ModBundleError::Io {
            path: current.display().to_string(),
            message: err.to_string(),
        })?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path).map_err(|err| ModBundleError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            return Err(ModBundleError::SymlinkRejected {
                path: path.display().to_string(),
            });
        }
        if meta.is_dir() {
            scan_bundle_dir_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| ModBundleError::InvalidPath {
                    path: path.display().to_string(),
                    message: err.to_string(),
                })?;
            let rel_str = rel.to_str().ok_or_else(|| ModBundleError::InvalidPath {
                path: path.display().to_string(),
                message: String::from("mod directory contains non-UTF-8 relative path"),
            })?;
            let clean =
                normalize_virtual_path(rel_str).map_err(|err| ModBundleError::InvalidPath {
                    path: rel_str.to_owned(),
                    message: err.to_string(),
                })?;
            if clean == MOD_MANIFEST_FILE_NAME {
                continue;
            }
            if is_reserved_mod_path(&clean) {
                return Err(ModBundleError::ReservedNamespaceViolation { path: clean });
            }
            if out.contains_key(&clean) {
                return Err(ModBundleError::DuplicatePath { path: clean });
            }
            let bytes = fs::read(&path).map_err(|err| ModBundleError::Io {
                path: path.display().to_string(),
                message: err.to_string(),
            })?;
            out.insert(clean, bytes);
        }
    }
    Ok(())
}

struct ParsedEnvelope<'a> {
    index: ModBundleIndex,
    manifest: ModManifest,
    payload: &'a [u8],
    bundle_blake3: String,
    bundle_sha256: String,
}

fn parse_and_check_envelope(bytes: &[u8]) -> Result<ParsedEnvelope<'_>, ModBundleError> {
    let min_len = MOD_BUNDLE_HEADER_LEN + MOD_BUNDLE_TRAILER_LEN;
    if bytes.len() < min_len {
        return Err(ModBundleError::TruncatedBundle {
            expected_min: min_len,
            actual: bytes.len(),
        });
    }

    let magic: [u8; 4] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if &magic != MOD_BUNDLE_MAGIC {
        return Err(ModBundleError::InvalidMagic { found: magic });
    }

    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != MOD_BUNDLE_VERSION {
        return Err(ModBundleError::UnsupportedVersion {
            expected: MOD_BUNDLE_VERSION,
            found: version,
        });
    }

    let flags = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if flags != 0 {
        return Err(ModBundleError::UnsupportedFlags { found: flags });
    }

    let expected_index_crc32 = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let index_len_u64 = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let payload_len_u64 = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);

    if index_len_u64 > MAX_MOD_BUNDLE_INDEX_BYTES as u64 {
        return Err(ModBundleError::IndexTooLarge {
            max_bytes: MAX_MOD_BUNDLE_INDEX_BYTES,
            found: index_len_u64,
        });
    }

    let expected_total_u64 = (MOD_BUNDLE_HEADER_LEN as u64)
        .checked_add(index_len_u64)
        .and_then(|v| v.checked_add(payload_len_u64))
        .and_then(|v| v.checked_add(MOD_BUNDLE_TRAILER_LEN as u64))
        .ok_or(ModBundleError::LengthMismatch {
            expected: u64::MAX,
            actual: bytes.len(),
        })?;

    if expected_total_u64 != bytes.len() as u64 {
        return Err(ModBundleError::LengthMismatch {
            expected: expected_total_u64,
            actual: bytes.len(),
        });
    }

    let body_end = bytes.len() - MOD_BUNDLE_TRAILER_LEN;
    let body = &bytes[..body_end];
    let stored_trailer: [u8; 32] =
        bytes[body_end..]
            .try_into()
            .map_err(|_| ModBundleError::TruncatedBundle {
                expected_min: min_len,
                actual: bytes.len(),
            })?;
    let computed_trailer = compute_bundle_trailer_blake3(body);
    let expected_blake3 = encode_lower_hex_32(&stored_trailer);
    let actual_blake3 = encode_lower_hex_32(&computed_trailer);
    if stored_trailer != computed_trailer {
        return Err(ModBundleError::BundleChecksumMismatch {
            expected: expected_blake3,
            actual: actual_blake3,
        });
    }

    let index_len = usize::try_from(index_len_u64).map_err(|_| ModBundleError::IndexTooLarge {
        max_bytes: MAX_MOD_BUNDLE_INDEX_BYTES,
        found: index_len_u64,
    })?;
    let index_start = MOD_BUNDLE_HEADER_LEN;
    let index_end = index_start + index_len;
    let index_bytes = &bytes[index_start..index_end];
    let actual_index_crc32 = crc32fast::hash(index_bytes);
    if actual_index_crc32 != expected_index_crc32 {
        return Err(ModBundleError::IndexCrcMismatch {
            expected: expected_index_crc32,
            actual: actual_index_crc32,
        });
    }

    let index_str =
        std::str::from_utf8(index_bytes).map_err(|err| ModBundleError::IndexDeserialize {
            message: format!("index section is not valid UTF-8: {err}"),
        })?;
    let index = ModBundleIndex::from_ron_str(index_str)?;
    if index.bundle_version != MOD_BUNDLE_VERSION {
        return Err(ModBundleError::UnsupportedVersion {
            expected: MOD_BUNDLE_VERSION,
            found: index.bundle_version,
        });
    }
    if index.entries.len() > MAX_MOD_BUNDLE_ENTRIES {
        return Err(ModBundleError::TooManyEntries {
            max_entries: MAX_MOD_BUNDLE_ENTRIES,
            found: index.entries.len(),
        });
    }

    let actual_manifest_sha256 = sha256_hex(index.manifest_ron.as_bytes());
    if !is_valid_hex_digest(&index.manifest_sha256)
        || actual_manifest_sha256 != index.manifest_sha256
    {
        return Err(ModBundleError::ManifestDigestMismatch {
            algorithm: "SHA-256",
            expected: index.manifest_sha256.clone(),
            actual: actual_manifest_sha256,
        });
    }

    let actual_manifest_blake3 = blake3_hex(index.manifest_ron.as_bytes());
    if !is_valid_hex_digest(&index.manifest_blake3)
        || actual_manifest_blake3 != index.manifest_blake3
    {
        return Err(ModBundleError::ManifestDigestMismatch {
            algorithm: "BLAKE3",
            expected: index.manifest_blake3.clone(),
            actual: actual_manifest_blake3,
        });
    }

    let manifest = ModManifest::from_ron_str(&index.manifest_ron)?;
    let payload = &bytes[index_end..body_end];
    let bundle_sha256 = sha256_hex(bytes);

    Ok(ParsedEnvelope {
        index,
        manifest,
        payload,
        bundle_blake3: actual_blake3,
        bundle_sha256,
    })
}

pub fn inspect_mod_bundle(bytes: &[u8]) -> Result<ModBundleInspection, ModBundleError> {
    let envelope = parse_and_check_envelope(bytes)?;
    Ok(ModBundleInspection {
        bundle_version: envelope.index.bundle_version,
        mod_id: envelope.manifest.id.clone(),
        mod_name: envelope.manifest.name.clone(),
        mod_version: envelope.manifest.version.clone(),
        manifest: envelope.manifest,
        manifest_sha256: envelope.index.manifest_sha256,
        manifest_blake3: envelope.index.manifest_blake3,
        content_sha256: envelope.index.content_sha256,
        content_blake3: envelope.index.content_blake3,
        bundle_blake3: envelope.bundle_blake3,
        bundle_sha256: envelope.bundle_sha256,
        file_count: envelope.index.entries.len(),
        total_payload_bytes: envelope.payload.len() as u64,
        total_bundle_bytes: bytes.len() as u64,
        entries: envelope.index.entries,
    })
}

fn verify_and_extract_inner(
    bytes: &[u8],
    options: &ModValidationOptions,
    collect_files: bool,
) -> Result<UnpackedModBundle, ModBundleError> {
    let envelope = parse_and_check_envelope(bytes)?;
    let validation = validate_mod_manifest(&envelope.manifest, options);
    if !validation.is_ok() {
        return Err(ModBundleError::InvalidManifest {
            mod_id: envelope.manifest.id.as_str().to_owned(),
            diagnostics: validation.diagnostics,
        });
    }

    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut prev_path: Option<String> = None;
    let mut expected_offset = 0_u64;
    let mut files = BTreeMap::new();

    for entry in &envelope.index.entries {
        let clean = validate_entry_path(&entry.path)?;
        if clean != entry.path {
            return Err(ModBundleError::InvalidPath {
                path: entry.path.clone(),
                message: format!("entry path is not canonical (expected `{clean}`)"),
            });
        }
        if !seen_paths.insert(clean.clone()) {
            return Err(ModBundleError::DuplicatePath { path: clean });
        }
        if let Some(prev) = &prev_path
            && prev >= &clean
        {
            return Err(ModBundleError::NonCanonicalEntryOrder {
                previous: prev.clone(),
                current: clean,
            });
        }
        prev_path = Some(clean.clone());

        if entry.offset != expected_offset {
            return Err(ModBundleError::NonContiguousPayload {
                path: clean,
                expected_offset,
                actual_offset: entry.offset,
            });
        }

        let start =
            usize::try_from(entry.offset).map_err(|_| ModBundleError::EntryOutOfBounds {
                path: clean.clone(),
                offset: entry.offset,
                length: entry.length,
                payload_len: envelope.payload.len(),
            })?;
        let len = usize::try_from(entry.length).map_err(|_| ModBundleError::EntryOutOfBounds {
            path: clean.clone(),
            offset: entry.offset,
            length: entry.length,
            payload_len: envelope.payload.len(),
        })?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ModBundleError::EntryOutOfBounds {
                path: clean.clone(),
                offset: entry.offset,
                length: entry.length,
                payload_len: envelope.payload.len(),
            })?;
        if end > envelope.payload.len() {
            return Err(ModBundleError::EntryOutOfBounds {
                path: clean,
                offset: entry.offset,
                length: entry.length,
                payload_len: envelope.payload.len(),
            });
        }
        expected_offset = expected_offset.checked_add(entry.length).ok_or_else(|| {
            ModBundleError::EntryOutOfBounds {
                path: clean.clone(),
                offset: entry.offset,
                length: entry.length,
                payload_len: envelope.payload.len(),
            }
        })?;

        let Some(declared_digest) = envelope.manifest.integrity.files.get(&clean) else {
            return Err(ModBundleError::UndeclaredFile { path: clean });
        };

        let slice = &envelope.payload[start..end];
        let actual_len = slice.len() as u64;
        if actual_len != declared_digest.bytes {
            return Err(ModBundleError::FileSizeMismatch {
                path: clean,
                expected: declared_digest.bytes,
                actual: actual_len,
            });
        }

        let actual_crc32 = crc32fast::hash(slice);
        if actual_crc32 != entry.crc32 {
            return Err(ModBundleError::FileCrcMismatch {
                path: clean,
                expected: entry.crc32,
                actual: actual_crc32,
            });
        }

        let actual_sha256 = sha256_hex(slice);
        if !is_valid_hex_digest(&entry.sha256) || actual_sha256 != entry.sha256 {
            return Err(ModBundleError::FileSha256Mismatch {
                path: clean,
                expected: entry.sha256.clone(),
                actual: actual_sha256,
            });
        }
        if actual_sha256 != declared_digest.sha256 {
            return Err(ModBundleError::FileSha256Mismatch {
                path: clean,
                expected: declared_digest.sha256.clone(),
                actual: actual_sha256,
            });
        }

        let actual_blake3 = blake3_hex(slice);
        if !is_valid_hex_digest(&entry.blake3) || actual_blake3 != entry.blake3 {
            return Err(ModBundleError::FileBlake3Mismatch {
                path: clean,
                expected: entry.blake3.clone(),
                actual: actual_blake3,
            });
        }
        if let Some(expected_manifest_blake3) = &declared_digest.blake3
            && actual_blake3 != *expected_manifest_blake3
        {
            return Err(ModBundleError::FileBlake3Mismatch {
                path: clean,
                expected: expected_manifest_blake3.clone(),
                actual: actual_blake3,
            });
        }

        if collect_files {
            files.insert(clean, slice.to_vec());
        }
    }

    if expected_offset != envelope.payload.len() as u64 {
        return Err(ModBundleError::NonContiguousPayload {
            path: String::from("<payload_end>"),
            expected_offset,
            actual_offset: envelope.payload.len() as u64,
        });
    }

    for declared_path in envelope.manifest.integrity.files.keys() {
        if !seen_paths.contains(declared_path) {
            return Err(ModBundleError::MissingDeclaredFile {
                path: declared_path.clone(),
            });
        }
    }

    let (actual_content_sha256, actual_content_blake3) =
        compute_mod_bundle_content_digests(&envelope.index.entries);
    if !is_valid_hex_digest(&envelope.index.content_sha256)
        || actual_content_sha256 != envelope.index.content_sha256
    {
        return Err(ModBundleError::ContentDigestMismatch {
            algorithm: "SHA-256",
            expected: envelope.index.content_sha256.clone(),
            actual: actual_content_sha256,
        });
    }
    if !is_valid_hex_digest(&envelope.index.content_blake3)
        || actual_content_blake3 != envelope.index.content_blake3
    {
        return Err(ModBundleError::ContentDigestMismatch {
            algorithm: "BLAKE3",
            expected: envelope.index.content_blake3.clone(),
            actual: actual_content_blake3,
        });
    }

    if let Some(expected_bundle_sha256) = &envelope.manifest.integrity.bundle_sha256
        && expected_bundle_sha256 != &actual_content_sha256
    {
        return Err(ModBundleError::BundleSha256Mismatch {
            expected: expected_bundle_sha256.clone(),
            actual: actual_content_sha256,
        });
    }

    let report = ModBundleVerificationReport {
        mod_id: envelope.manifest.id.clone(),
        mod_version: envelope.manifest.version.clone(),
        manifest_sha256: envelope.index.manifest_sha256,
        manifest_blake3: envelope.index.manifest_blake3,
        content_sha256: actual_content_sha256,
        content_blake3: actual_content_blake3,
        bundle_blake3: envelope.bundle_blake3,
        bundle_sha256: envelope.bundle_sha256,
        verified_files: envelope.index.entries.len(),
        total_payload_bytes: envelope.payload.len() as u64,
    };

    Ok(UnpackedModBundle {
        manifest: envelope.manifest,
        manifest_ron: envelope.index.manifest_ron,
        files,
        report,
    })
}

pub fn verify_mod_bundle(
    bytes: &[u8],
    options: &ModValidationOptions,
) -> Result<ModBundleVerificationReport, ModBundleError> {
    Ok(verify_and_extract_inner(bytes, options, false)?.report)
}

pub fn unpack_mod_bundle_to_memory(
    bytes: &[u8],
    options: &ModValidationOptions,
) -> Result<UnpackedModBundle, ModBundleError> {
    verify_and_extract_inner(bytes, options, true)
}

fn ensure_no_symlink_in_path(
    root: &Path,
    relative_virtual_path: &str,
) -> Result<(), ModBundleError> {
    let mut cursor = root.to_path_buf();
    for segment in relative_virtual_path.split('/') {
        cursor.push(segment);
        if let Ok(meta) = fs::symlink_metadata(&cursor)
            && meta.file_type().is_symlink()
        {
            return Err(ModBundleError::SymlinkRejected {
                path: cursor.display().to_string(),
            });
        }
    }
    Ok(())
}

pub fn unpack_mod_bundle_to_dir(
    bytes: &[u8],
    target_dir: &Path,
    options: &ModBundleUnpackOptions,
) -> Result<ModBundleVerificationReport, ModBundleError> {
    let unpacked = unpack_mod_bundle_to_memory(bytes, &options.validation)?;

    if let Ok(meta) = fs::symlink_metadata(target_dir) {
        if meta.file_type().is_symlink() {
            return Err(ModBundleError::SymlinkRejected {
                path: target_dir.display().to_string(),
            });
        }
        if meta.is_dir() && !options.allow_overwrite {
            let mut entries = fs::read_dir(target_dir).map_err(|err| ModBundleError::Io {
                path: target_dir.display().to_string(),
                message: err.to_string(),
            })?;
            if entries.next().is_some() {
                return Err(ModBundleError::TargetDirectoryNotEmpty {
                    path: target_dir.display().to_string(),
                });
            }
        }
    }

    fs::create_dir_all(target_dir).map_err(|err| ModBundleError::Io {
        path: target_dir.display().to_string(),
        message: err.to_string(),
    })?;

    ensure_no_symlink_in_path(target_dir, MOD_MANIFEST_FILE_NAME)?;
    for rel_path in unpacked.files.keys() {
        ensure_no_symlink_in_path(target_dir, rel_path)?;
    }

    for (rel_path, content) in &unpacked.files {
        let mut dest = target_dir.to_path_buf();
        for segment in rel_path.split('/') {
            dest.push(segment);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|err| ModBundleError::Io {
                path: parent.display().to_string(),
                message: err.to_string(),
            })?;
        }
        fs::write(&dest, content).map_err(|err| ModBundleError::Io {
            path: dest.display().to_string(),
            message: err.to_string(),
        })?;
    }

    let manifest_dest = target_dir.join(MOD_MANIFEST_FILE_NAME);
    fs::write(&manifest_dest, unpacked.manifest_ron.as_bytes()).map_err(|err| {
        ModBundleError::Io {
            path: manifest_dest.display().to_string(),
            message: err.to_string(),
        }
    })?;

    Ok(unpacked.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::{
        MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModFileDigest, ModIntegrityAlgorithm,
        ModIntegrityManifest,
    };

    fn sample_manifest_for_files(id: &str, files: &[(&str, &[u8])]) -> ModManifest {
        let mut integrity_files = BTreeMap::new();
        for (path, bytes) in files {
            integrity_files.insert(
                (*path).to_owned(),
                ModFileDigest {
                    bytes: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    blake3: Some(blake3_hex(bytes)),
                },
            );
        }
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("valid mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(1, 2, 3),
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            game_compat: None,
            dependencies: BTreeMap::new(),
            conflicts: BTreeSet::new(),
            capabilities,
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: integrity_files,
                bundle_sha256: None,
            },
        }
    }

    #[test]
    fn pack_inspect_verify_and_unpack_memory_roundtrip() {
        let files: Vec<(&str, &[u8])> = vec![
            ("data/balance.ron", b"(hp: 250)"),
            ("textures/icon.bin", b"\x89PNG\x0d\x0a\x1a\x0a"),
        ];
        let manifest = sample_manifest_for_files("community.bundle_unit", &files);
        let bundle = pack_mod_bundle(
            &manifest,
            files.iter().copied(),
            &ModBundlePackOptions::default(),
        )
        .expect("pack bundle");

        assert!(!bundle.is_empty());
        assert_eq!(&bundle.as_bytes()[0..4], MOD_BUNDLE_MAGIC);

        let inspected = inspect_mod_bundle(bundle.as_bytes()).expect("inspect bundle");
        assert_eq!(inspected.mod_id, manifest.id);
        assert_eq!(inspected.file_count, 2);
        assert_eq!(inspected.bundle_blake3, bundle.bundle_blake3);
        assert_eq!(inspected.bundle_sha256, bundle.bundle_sha256);

        let report = verify_mod_bundle(bundle.as_bytes(), &ModValidationOptions::default())
            .expect("verify bundle");
        assert_eq!(report.verified_files, 2);
        assert_eq!(report.bundle_blake3, bundle.bundle_blake3);

        let unpacked =
            unpack_mod_bundle_to_memory(bundle.as_bytes(), &ModValidationOptions::default())
                .expect("unpack memory");
        assert_eq!(unpacked.manifest, manifest);
        assert_eq!(unpacked.files["data/balance.ron"], b"(hp: 250)");
        assert_eq!(
            unpacked.files["textures/icon.bin"],
            b"\x89PNG\x0d\x0a\x1a\x0a"
        );
    }

    #[test]
    fn pack_is_bit_identical_across_insertion_order_and_path_separators() {
        let canonical_files: Vec<(&str, &[u8])> = vec![
            ("assets/a.bin", b"alpha-bytes"),
            ("data/sub/b.ron", b"(val: 42)"),
            ("zeta/c.txt", b"gamma-bytes"),
        ];
        let manifest = sample_manifest_for_files("community.det_pack", &canonical_files);

        let reversed_windows: Vec<(&str, &[u8])> = vec![
            ("zeta\\c.txt", b"gamma-bytes"),
            ("data\\sub\\b.ron", b"(val: 42)"),
            ("./assets\\a.bin", b"alpha-bytes"),
        ];

        let bundle_a = pack_mod_bundle(
            &manifest,
            canonical_files.iter().copied(),
            &ModBundlePackOptions::default(),
        )
        .expect("pack canonical");
        let bundle_b = pack_mod_bundle(
            &manifest,
            reversed_windows.iter().copied(),
            &ModBundlePackOptions::default(),
        )
        .expect("pack windows reversed");

        assert_eq!(bundle_a.as_bytes(), bundle_b.as_bytes());
        assert_eq!(bundle_a.bundle_blake3, bundle_b.bundle_blake3);
        assert_eq!(bundle_a.bundle_sha256, bundle_b.bundle_sha256);
    }

    #[test]
    fn pack_rejects_traversal_reserved_and_unregistered_paths() {
        let base_files: Vec<(&str, &[u8])> = vec![("data/a.ron", b"(a: 1)")];
        let manifest = sample_manifest_for_files("community.path_guard", &base_files);

        let err_traversal = pack_mod_bundle(
            &manifest,
            [("data/../escape.ron", b"bad".as_slice())],
            &ModBundlePackOptions::default(),
        )
        .expect_err("reject traversal");
        assert!(matches!(err_traversal, ModBundleError::InvalidPath { .. }));

        let err_drive = pack_mod_bundle(
            &manifest,
            [("C:\\evil.ron", b"bad".as_slice())],
            &ModBundlePackOptions::default(),
        )
        .expect_err("reject drive prefix");
        assert!(matches!(err_drive, ModBundleError::InvalidPath { .. }));

        let err_reserved = pack_mod_bundle(
            &manifest,
            [
                ("data/a.ron", b"(a: 1)".as_slice()),
                ("engine/internal/secret.bin", b"x".as_slice()),
            ],
            &ModBundlePackOptions::default(),
        )
        .expect_err("reject reserved namespace");
        assert!(matches!(
            err_reserved,
            ModBundleError::ReservedNamespaceViolation { .. }
        ));

        let err_undeclared = pack_mod_bundle(
            &manifest,
            [
                ("data/a.ron", b"(a: 1)".as_slice()),
                ("data/extra.ron", b"(b: 2)".as_slice()),
            ],
            &ModBundlePackOptions::default(),
        )
        .expect_err("reject undeclared");
        assert!(matches!(
            err_undeclared,
            ModBundleError::UndeclaredFile { .. }
        ));
    }

    #[test]
    fn verify_rejects_tampered_bytes_truncated_stream_and_bad_version() {
        let files: Vec<(&str, &[u8])> = vec![("data/config.ron", b"(speed: 10)")];
        let manifest = sample_manifest_for_files("community.tamper_unit", &files);
        let bundle = pack_mod_bundle(&manifest, files, &ModBundlePackOptions::default())
            .expect("pack bundle");

        let mut flipped = bundle.as_bytes().to_vec();
        let payload_byte_idx = flipped.len() - MOD_BUNDLE_TRAILER_LEN - 2;
        flipped[payload_byte_idx] ^= 0xFF;
        let err_tamper = verify_mod_bundle(&flipped, &ModValidationOptions::default())
            .expect_err("detect payload bitflip");
        assert!(matches!(
            err_tamper,
            ModBundleError::BundleChecksumMismatch { .. }
        ));

        let truncated = &bundle.as_bytes()[..bundle.len() - 5];
        let err_trunc = verify_mod_bundle(truncated, &ModValidationOptions::default())
            .expect_err("detect truncation");
        assert!(matches!(err_trunc, ModBundleError::LengthMismatch { .. }));

        let mut bad_ver = bundle.as_bytes().to_vec();
        bad_ver[4..8].copy_from_slice(&99_u32.to_le_bytes());
        let err_ver = verify_mod_bundle(&bad_ver, &ModValidationOptions::default())
            .expect_err("detect unsupported version");
        assert!(matches!(
            err_ver,
            ModBundleError::UnsupportedVersion {
                expected: 1,
                found: 99
            }
        ));
    }
}

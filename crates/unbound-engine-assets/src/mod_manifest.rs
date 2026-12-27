use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_MANIFEST_FILE_NAME: &str = "mod.ron";
pub const MOD_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ACTIVE_MODS: usize = 99;
pub const MIN_MOD_ID_LEN: usize = 2;
pub const MAX_MOD_ID_LEN: usize = 64;

pub const RESERVED_MOD_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/"];
pub const RESERVED_MOD_EXACT_PATHS: &[&str] = &[
    "meta/package-manifest.json",
    "engine/internal",
    "crash-bundle",
];

const SCRIPT_EXTENSIONS: &[&str] = &[".cha", ".wasm", ".dll", ".so", ".dylib"];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let full_blocks = data.len() / 64;
    for block_idx in 0..full_blocks {
        let start = block_idx * 64;
        compress_sha256_block(&mut state, &data[start..start + 64]);
    }

    let rem = &data[full_blocks * 64..];
    let mut tail = [0_u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    let padded_len = if rem.len() < 56 { 64 } else { 128 };
    tail[padded_len - 8..padded_len].copy_from_slice(&bit_len.to_be_bytes());

    compress_sha256_block(&mut state, &tail[..64]);
    if padded_len == 128 {
        compress_sha256_block(&mut state, &tail[64..128]);
    }

    let mut out = [0_u8; 32];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0_u32; 64];
    for (idx, chunk) in block.as_chunks::<4>().0.iter().take(16).enumerate() {
        w[idx] = u32::from_be_bytes(*chunk);
    }
    for idx in 16..64 {
        let s0 = w[idx - 15].rotate_right(7) ^ w[idx - 15].rotate_right(18) ^ (w[idx - 15] >> 3);
        let s1 = w[idx - 2].rotate_right(17) ^ w[idx - 2].rotate_right(19) ^ (w[idx - 2] >> 10);
        w[idx] = w[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(w[idx - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for idx in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[idx])
            .wrapping_add(w[idx]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    encode_lower_hex(&sha256_bytes(data))
}

#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    encode_lower_hex(blake3::hash(data).as_bytes())
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[must_use]
pub fn is_valid_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[must_use]
pub fn is_valid_mod_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < MIN_MOD_ID_LEN || bytes.len() > MAX_MOD_ID_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
    })
}

#[must_use]
pub fn is_reserved_mod_path(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    RESERVED_MOD_EXACT_PATHS.iter().any(|exact| lower == *exact)
        || RESERVED_MOD_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModId(String);

impl ModId {
    pub fn parse(raw: impl Into<String>) -> Result<Self, String> {
        let value = raw.into();
        if !is_valid_mod_id(&value) {
            return Err(format!(
                "invalid mod id `{value}`: expected `[a-z0-9][a-z0-9._-]{{1,63}}`"
            ));
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn mount_id(&self) -> String {
        format!("mod:{}", self.0)
    }

    #[must_use]
    pub fn is_valid(&self) -> bool {
        is_valid_mod_id(&self.0)
    }
}

impl fmt::Display for ModId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ModId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSemVer {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: Option<String>,
}

impl ModSemVer {
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: None,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(String::from("semver string must not be empty"));
        }
        let (core, pre) = match trimmed.split_once('-') {
            Some((left, right)) => {
                if right.is_empty()
                    || !right
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                {
                    return Err(format!("invalid semver prerelease in `{raw}`"));
                }
                (left, Some(right.to_owned()))
            }
            None => (trimmed, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(format!(
                "invalid semver `{raw}`: expected `major.minor.patch`"
            ));
        }
        let major = parse_semver_part(parts[0], raw)?;
        let minor = parse_semver_part(parts[1], raw)?;
        let patch = parse_semver_part(parts[2], raw)?;
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

fn parse_semver_part(part: &str, raw: &str) -> Result<u32, String> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("invalid numeric component `{part}` in `{raw}`"));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(format!("leading zero not allowed in semver `{raw}`"));
    }
    part.parse::<u32>()
        .map_err(|_| format!("semver component overflow in `{raw}`"))
}

impl PartialOrd for ModSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ModSemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let core_cmp =
            (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch));
        if core_cmp != std::cmp::Ordering::Equal {
            return core_cmp;
        }
        match (&self.pre, &other.pre) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(left), Some(right)) => left.cmp(right),
        }
    }
}

impl fmt::Display for ModSemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionOp {
    Exact,
    Greater,
    GreaterEq,
    Less,
    LessEq,
    Caret,
    Tilde,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionComparator {
    op: VersionOp,
    version: ModSemVer,
}

impl VersionComparator {
    fn matches(&self, candidate: &ModSemVer) -> bool {
        match self.op {
            VersionOp::Exact => candidate == &self.version,
            VersionOp::Greater => candidate > &self.version,
            VersionOp::GreaterEq => candidate >= &self.version,
            VersionOp::Less => candidate < &self.version,
            VersionOp::LessEq => candidate <= &self.version,
            VersionOp::Caret => {
                if candidate < &self.version {
                    return false;
                }
                let upper = if self.version.major > 0 {
                    ModSemVer::new(self.version.major.saturating_add(1), 0, 0)
                } else if self.version.minor > 0 {
                    ModSemVer::new(0, self.version.minor.saturating_add(1), 0)
                } else {
                    ModSemVer::new(0, 0, self.version.patch.saturating_add(1))
                };
                candidate < &upper
            }
            VersionOp::Tilde => {
                if candidate < &self.version {
                    return false;
                }
                let upper =
                    ModSemVer::new(self.version.major, self.version.minor.saturating_add(1), 0);
                candidate < &upper
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModVersionReq {
    comparators: Vec<VersionComparator>,
}

impl ModVersionReq {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(String::from("version requirement must not be empty"));
        }
        let mut comparators = Vec::new();
        for clause in trimmed.split(',') {
            let item = clause.trim();
            if item.is_empty() {
                return Err(format!("empty comparator in version requirement `{raw}`"));
            }
            let (op, rest) = if let Some(rest) = item.strip_prefix(">=") {
                (VersionOp::GreaterEq, rest)
            } else if let Some(rest) = item.strip_prefix("<=") {
                (VersionOp::LessEq, rest)
            } else if let Some(rest) = item.strip_prefix('>') {
                (VersionOp::Greater, rest)
            } else if let Some(rest) = item.strip_prefix('<') {
                (VersionOp::Less, rest)
            } else if let Some(rest) = item.strip_prefix('=') {
                (VersionOp::Exact, rest)
            } else if let Some(rest) = item.strip_prefix('^') {
                (VersionOp::Caret, rest)
            } else if let Some(rest) = item.strip_prefix('~') {
                (VersionOp::Tilde, rest)
            } else {
                (VersionOp::Exact, item)
            };
            let version = ModSemVer::parse(rest.trim())?;
            comparators.push(VersionComparator { op, version });
        }
        Ok(Self { comparators })
    }

    #[must_use]
    pub fn matches(&self, candidate: &ModSemVer) -> bool {
        self.comparators.iter().all(|comp| comp.matches(candidate))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModGameCompat {
    pub game_id: String,
    pub version_req: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModLoadOrder {
    LoadAfter,
    LoadBefore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependency {
    pub version_req: String,
    pub optional: bool,
    pub order: ModLoadOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapability {
    AssetsOverlay,
    ConfigPatch,
    ScriptCha,
    ScriptWasm,
    NativePlugin,
}

impl ModCapability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssetsOverlay => "AssetsOverlay",
            Self::ConfigPatch => "ConfigPatch",
            Self::ScriptCha => "ScriptCha",
            Self::ScriptWasm => "ScriptWasm",
            Self::NativePlugin => "NativePlugin",
        }
    }

    #[must_use]
    pub const fn is_script_capability(self) -> bool {
        matches!(
            self,
            Self::ScriptCha | Self::ScriptWasm | Self::NativePlugin
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ScriptBackendKind {
    ChaScript,
    Wasm,
    Native,
}

impl ScriptBackendKind {
    #[must_use]
    pub const fn required_capability(self) -> ModCapability {
        match self {
            Self::ChaScript => ModCapability::ScriptCha,
            Self::Wasm => ModCapability::ScriptWasm,
            Self::Native => ModCapability::NativePlugin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ScriptStage {
    Init,
    FixedUpdate,
    Update,
    RenderExtract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptEntrySpec {
    pub path: String,
    pub backend: ScriptBackendKind,
    pub stages: Vec<ScriptStage>,
    pub max_ops_per_tick: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModIntegrityAlgorithm {
    Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModFileDigest {
    pub bytes: u64,
    pub sha256: String,
    pub blake3: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModIntegrityManifest {
    pub algorithm: ModIntegrityAlgorithm,
    pub files: BTreeMap<String, ModFileDigest>,
    pub bundle_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifest {
    pub schema_version: u32,
    pub id: ModId,
    pub name: String,
    pub version: ModSemVer,
    pub engine_compat: String,
    pub game_compat: Option<ModGameCompat>,
    pub dependencies: BTreeMap<ModId, ModDependency>,
    pub conflicts: BTreeSet<ModId>,
    pub capabilities: BTreeSet<ModCapability>,
    pub entry_scripts: Vec<ScriptEntrySpec>,
    pub integrity: ModIntegrityManifest,
}

impl ModManifest {
    pub fn from_ron_str(raw: &str) -> Result<Self, AssetError> {
        if raw.len() > MAX_MOD_MANIFEST_BYTES {
            return Err(AssetError::Deserialize {
                path: String::from(MOD_MANIFEST_FILE_NAME),
                message: format!(
                    "mod manifest exceeds maximum size of {MAX_MOD_MANIFEST_BYTES} bytes"
                ),
            });
        }
        ron::from_str::<Self>(raw).map_err(|err| AssetError::Deserialize {
            path: String::from(MOD_MANIFEST_FILE_NAME),
            message: err.to_string(),
        })
    }

    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .depth_limit(16)
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false)
            .new_line("\n");
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn load_from_dir(mod_dir: &Path) -> Result<(Self, String), AssetError> {
        let manifest_path = mod_dir.join(MOD_MANIFEST_FILE_NAME);
        let raw_bytes = fs::read(&manifest_path)
            .map_err(|err| AssetError::io(manifest_path.display().to_string(), &err))?;
        if raw_bytes.len() > MAX_MOD_MANIFEST_BYTES {
            return Err(AssetError::Deserialize {
                path: manifest_path.display().to_string(),
                message: format!(
                    "mod manifest exceeds maximum size of {MAX_MOD_MANIFEST_BYTES} bytes"
                ),
            });
        }
        let manifest_sha256 = sha256_hex(&raw_bytes);
        let raw_text = String::from_utf8(raw_bytes).map_err(|err| AssetError::Deserialize {
            path: manifest_path.display().to_string(),
            message: format!("mod manifest is not valid UTF-8: {err}"),
        })?;
        let manifest = Self::from_ron_str(&raw_text)?;
        Ok((manifest, manifest_sha256))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidModId,
    EmptyModName,
    InvalidEngineCompat,
    EngineVersionIncompatible,
    InvalidGameCompat,
    GameIncompatible,
    SelfDependency,
    SelfConflict,
    DependencyConflictOverlap,
    InvalidDependencyVersionReq,
    MissingScriptCapability,
    InvalidScriptEntry,
    ScriptFileWithoutCapability,
    InvalidFilePath,
    SelfReferencingManifest,
    ReservedNamespaceViolation,
    InvalidSha256Hex,
    InvalidBlake3Hex,
    MissingDeclaredFile,
    UndeclaredFile,
    FileSizeMismatch,
    FileSha256Mismatch,
    FileBlake3Mismatch,
    DuplicateModId,
    MissingRequiredDependency,
    DependencyVersionMismatch,
    ModConflict,
    DependencyCycle,
    MaxActiveModsExceeded,
}

impl ModDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "MOD_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidModId => "MOD_INVALID_ID",
            Self::EmptyModName => "MOD_EMPTY_NAME",
            Self::InvalidEngineCompat => "MOD_INVALID_ENGINE_COMPAT",
            Self::EngineVersionIncompatible => "MOD_ENGINE_VERSION_INCOMPATIBLE",
            Self::InvalidGameCompat => "MOD_INVALID_GAME_COMPAT",
            Self::GameIncompatible => "MOD_GAME_INCOMPATIBLE",
            Self::SelfDependency => "MOD_SELF_DEPENDENCY",
            Self::SelfConflict => "MOD_SELF_CONFLICT",
            Self::DependencyConflictOverlap => "MOD_DEPENDENCY_CONFLICT_OVERLAP",
            Self::InvalidDependencyVersionReq => "MOD_INVALID_DEPENDENCY_VERSION_REQ",
            Self::MissingScriptCapability => "MOD_MISSING_SCRIPT_CAPABILITY",
            Self::InvalidScriptEntry => "MOD_INVALID_SCRIPT_ENTRY",
            Self::ScriptFileWithoutCapability => "MOD_SCRIPT_FILE_WITHOUT_CAPABILITY",
            Self::InvalidFilePath => "MOD_INVALID_FILE_PATH",
            Self::SelfReferencingManifest => "MOD_SELF_REFERENCING_MANIFEST",
            Self::ReservedNamespaceViolation => "MOD_RESERVED_NAMESPACE_VIOLATION",
            Self::InvalidSha256Hex => "MOD_INVALID_SHA256_HEX",
            Self::InvalidBlake3Hex => "MOD_INVALID_BLAKE3_HEX",
            Self::MissingDeclaredFile => "MOD_MISSING_DECLARED_FILE",
            Self::UndeclaredFile => "MOD_UNDECLARED_FILE",
            Self::FileSizeMismatch => "MOD_FILE_SIZE_MISMATCH",
            Self::FileSha256Mismatch => "MOD_FILE_SHA256_MISMATCH",
            Self::FileBlake3Mismatch => "MOD_FILE_BLAKE3_MISMATCH",
            Self::DuplicateModId => "MOD_DUPLICATE_ID",
            Self::MissingRequiredDependency => "MOD_MISSING_REQUIRED_DEPENDENCY",
            Self::DependencyVersionMismatch => "MOD_DEPENDENCY_VERSION_MISMATCH",
            Self::ModConflict => "MOD_CONFLICT",
            Self::DependencyCycle => "MOD_DEPENDENCY_CYCLE",
            Self::MaxActiveModsExceeded => "MOD_MAX_ACTIVE_MODS_EXCEEDED",
        }
    }

    #[must_use]
    pub const fn is_tamper_code(self) -> bool {
        matches!(
            self,
            Self::MissingDeclaredFile
                | Self::UndeclaredFile
                | Self::FileSizeMismatch
                | Self::FileSha256Mismatch
                | Self::FileBlake3Mismatch
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModDiagnostic {
    pub code: ModDiagnosticCode,
    pub mod_id: Option<String>,
    pub path: Option<String>,
    pub message: String,
}

impl ModDiagnostic {
    #[must_use]
    pub fn new(
        code: ModDiagnosticCode,
        mod_id: Option<String>,
        path: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            mod_id,
            path,
            message: message.into(),
        }
    }
}

impl fmt::Display for ModDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.code.as_str())?;
        if let Some(mod_id) = &self.mod_id {
            write!(f, " mod={mod_id}")?;
        }
        if let Some(path) = &self.path {
            write!(f, " path={path}")?;
        }
        write!(f, ": {}", self.message)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModValidationOptions {
    pub engine_version: Option<ModSemVer>,
    pub game_id: Option<String>,
    pub game_version: Option<ModSemVer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModValidationReport {
    pub mod_id: String,
    pub version: ModSemVer,
    pub diagnostics: Vec<ModDiagnostic>,
}

impl ModValidationReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModIntegrityReport {
    pub mod_id: String,
    pub manifest_sha256: String,
    pub verified_files: usize,
    pub total_bytes: u64,
    pub diagnostics: Vec<ModDiagnostic>,
}

impl ModIntegrityReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModResolutionResult {
    pub load_order: Vec<ModId>,
    pub diagnostics: Vec<ModDiagnostic>,
}

impl ModResolutionResult {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

#[must_use]
pub fn validate_mod_manifest(
    manifest: &ModManifest,
    options: &ModValidationOptions,
) -> ModValidationReport {
    let mut diagnostics = Vec::new();
    let mod_id = manifest.id.as_str().to_owned();
    let mod_id_opt = Some(mod_id.clone());

    if manifest.schema_version != MOD_MANIFEST_SCHEMA_VERSION {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::UnsupportedSchemaVersion,
            mod_id_opt.clone(),
            Some(String::from(MOD_MANIFEST_FILE_NAME)),
            format!(
                "expected schema_version {MOD_MANIFEST_SCHEMA_VERSION}, found {}",
                manifest.schema_version
            ),
        ));
    }

    if !manifest.id.is_valid() {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::InvalidModId,
            mod_id_opt.clone(),
            Some(String::from(MOD_MANIFEST_FILE_NAME)),
            format!(
                "mod id `{}` violates `[a-z0-9][a-z0-9._-]{{1,63}}`",
                manifest.id
            ),
        ));
    }

    if manifest.name.trim().is_empty() {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::EmptyModName,
            mod_id_opt.clone(),
            Some(String::from(MOD_MANIFEST_FILE_NAME)),
            "mod name must not be empty",
        ));
    }

    match ModVersionReq::parse(&manifest.engine_compat) {
        Ok(req) => {
            if let Some(engine_version) = &options.engine_version
                && !req.matches(engine_version)
            {
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::EngineVersionIncompatible,
                    mod_id_opt.clone(),
                    Some(String::from(MOD_MANIFEST_FILE_NAME)),
                    format!(
                        "engine version `{engine_version}` does not satisfy `{}`",
                        manifest.engine_compat
                    ),
                ));
            }
        }
        Err(err) => {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidEngineCompat,
                mod_id_opt.clone(),
                Some(String::from(MOD_MANIFEST_FILE_NAME)),
                format!("invalid engine_compat `{}`: {err}", manifest.engine_compat),
            ));
        }
    }

    if let Some(game_compat) = &manifest.game_compat {
        if game_compat.game_id.trim().is_empty() {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidGameCompat,
                mod_id_opt.clone(),
                Some(String::from(MOD_MANIFEST_FILE_NAME)),
                "game_compat.game_id must not be empty",
            ));
        } else if let Some(expected_game_id) = &options.game_id
            && expected_game_id != &game_compat.game_id
        {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::GameIncompatible,
                mod_id_opt.clone(),
                Some(String::from(MOD_MANIFEST_FILE_NAME)),
                format!(
                    "game id `{expected_game_id}` does not match required `{}`",
                    game_compat.game_id
                ),
            ));
        }

        match ModVersionReq::parse(&game_compat.version_req) {
            Ok(req) => {
                if let Some(game_version) = &options.game_version
                    && !req.matches(game_version)
                {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::GameIncompatible,
                        mod_id_opt.clone(),
                        Some(String::from(MOD_MANIFEST_FILE_NAME)),
                        format!(
                            "game version `{game_version}` does not satisfy `{}`",
                            game_compat.version_req
                        ),
                    ));
                }
            }
            Err(err) => {
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::InvalidGameCompat,
                    mod_id_opt.clone(),
                    Some(String::from(MOD_MANIFEST_FILE_NAME)),
                    format!(
                        "invalid game_compat.version_req `{}`: {err}",
                        game_compat.version_req
                    ),
                ));
            }
        }
    }

    for (dep_id, dep) in &manifest.dependencies {
        if !dep_id.is_valid() {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidModId,
                mod_id_opt.clone(),
                None,
                format!("dependency id `{dep_id}` is invalid"),
            ));
        }
        if dep_id == &manifest.id {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::SelfDependency,
                mod_id_opt.clone(),
                None,
                format!("mod `{}` must not depend on itself", manifest.id),
            ));
        }
        if manifest.conflicts.contains(dep_id) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::DependencyConflictOverlap,
                mod_id_opt.clone(),
                None,
                format!(
                    "mod `{}` both depends on and conflicts with `{dep_id}`",
                    manifest.id
                ),
            ));
        }
        if let Err(err) = ModVersionReq::parse(&dep.version_req) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidDependencyVersionReq,
                mod_id_opt.clone(),
                None,
                format!(
                    "dependency `{dep_id}` has invalid version_req `{}`: {err}",
                    dep.version_req
                ),
            ));
        }
    }

    for conflict_id in &manifest.conflicts {
        if !conflict_id.is_valid() {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidModId,
                mod_id_opt.clone(),
                None,
                format!("conflict id `{conflict_id}` is invalid"),
            ));
        }
        if conflict_id == &manifest.id {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::SelfConflict,
                mod_id_opt.clone(),
                None,
                format!("mod `{}` must not conflict with itself", manifest.id),
            ));
        }
    }

    let mut normalized_integrity_files = BTreeSet::new();
    let has_any_script_cap = manifest
        .capabilities
        .iter()
        .any(|cap| cap.is_script_capability());

    for (raw_path, digest) in &manifest.integrity.files {
        match normalize_virtual_path(raw_path) {
            Ok(clean) => {
                if clean != *raw_path {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        mod_id_opt.clone(),
                        Some(raw_path.clone()),
                        format!("file path `{raw_path}` is not canonical (expected `{clean}`)"),
                    ));
                }
                if clean == MOD_MANIFEST_FILE_NAME {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::SelfReferencingManifest,
                        mod_id_opt.clone(),
                        Some(clean.clone()),
                        "integrity.files must not include `mod.ron`",
                    ));
                }
                if is_reserved_mod_path(&clean) {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::ReservedNamespaceViolation,
                        mod_id_opt.clone(),
                        Some(clean.clone()),
                        format!("mod file `{clean}` targets reserved engine namespace"),
                    ));
                }
                if !has_any_script_cap && is_script_path(&clean) {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::ScriptFileWithoutCapability,
                        mod_id_opt.clone(),
                        Some(clean.clone()),
                        format!(
                            "script file `{clean}` present without declaring a script capability"
                        ),
                    ));
                }
                normalized_integrity_files.insert(clean);
            }
            Err(err) => {
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::InvalidFilePath,
                    mod_id_opt.clone(),
                    Some(raw_path.clone()),
                    format!("invalid integrity file path `{raw_path}`: {err}"),
                ));
            }
        }

        if !is_valid_hex_digest(&digest.sha256) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidSha256Hex,
                mod_id_opt.clone(),
                Some(raw_path.clone()),
                format!(
                    "sha256 digest for `{raw_path}` must be 64 lowercase hexadecimal characters"
                ),
            ));
        }

        if let Some(blake3_digest) = &digest.blake3
            && !is_valid_hex_digest(blake3_digest)
        {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidBlake3Hex,
                mod_id_opt.clone(),
                Some(raw_path.clone()),
                format!(
                    "blake3 digest for `{raw_path}` must be 64 lowercase hexadecimal characters"
                ),
            ));
        }
    }

    if let Some(bundle_sha) = &manifest.integrity.bundle_sha256
        && !is_valid_hex_digest(bundle_sha)
    {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::InvalidSha256Hex,
            mod_id_opt.clone(),
            Some(String::from(MOD_MANIFEST_FILE_NAME)),
            "integrity.bundle_sha256 must be 64 lowercase hexadecimal characters",
        ));
    }

    for entry in &manifest.entry_scripts {
        let required_cap = entry.backend.required_capability();
        if !manifest.capabilities.contains(&required_cap) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::MissingScriptCapability,
                mod_id_opt.clone(),
                Some(entry.path.clone()),
                format!(
                    "entry script `{}` requires capability `{}`",
                    entry.path,
                    required_cap.as_str()
                ),
            ));
        }
        if entry.stages.is_empty() {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidScriptEntry,
                mod_id_opt.clone(),
                Some(entry.path.clone()),
                format!(
                    "entry script `{}` must declare at least one stage",
                    entry.path
                ),
            ));
        }
        if entry.max_ops_per_tick == Some(0) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::InvalidScriptEntry,
                mod_id_opt.clone(),
                Some(entry.path.clone()),
                format!("entry script `{}` max_ops_per_tick must be > 0", entry.path),
            ));
        }
        match normalize_virtual_path(&entry.path) {
            Ok(clean) => {
                if is_reserved_mod_path(&clean) {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::ReservedNamespaceViolation,
                        mod_id_opt.clone(),
                        Some(clean.clone()),
                        format!("entry script `{clean}` targets reserved engine namespace"),
                    ));
                }
                if !normalized_integrity_files.contains(&clean) {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidScriptEntry,
                        mod_id_opt.clone(),
                        Some(clean.clone()),
                        format!("entry script `{clean}` is not registered in integrity.files"),
                    ));
                }
            }
            Err(err) => {
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::InvalidFilePath,
                    mod_id_opt.clone(),
                    Some(entry.path.clone()),
                    format!("invalid entry script path `{}`: {err}", entry.path),
                ));
            }
        }
    }

    diagnostics.sort();
    ModValidationReport {
        mod_id,
        version: manifest.version.clone(),
        diagnostics,
    }
}

fn is_script_path(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    SCRIPT_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

pub fn verify_mod_directory(
    mod_dir: &Path,
    manifest: &ModManifest,
    manifest_sha256: String,
) -> Result<ModIntegrityReport, AssetError> {
    let mut disk_files = BTreeMap::new();
    scan_mod_files_recursive(mod_dir, mod_dir, &mut disk_files)?;

    let mut diagnostics = Vec::new();
    let mod_id = manifest.id.as_str().to_owned();
    let mod_id_opt = Some(mod_id.clone());
    let mut verified_files = 0usize;
    let mut total_bytes = 0u64;

    for (declared_path, digest) in &manifest.integrity.files {
        let Some(actual_bytes) = disk_files.remove(declared_path) else {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::MissingDeclaredFile,
                mod_id_opt.clone(),
                Some(declared_path.clone()),
                format!("declared file `{declared_path}` is missing from mod directory"),
            ));
            continue;
        };

        let actual_len = actual_bytes.len() as u64;
        let mut file_ok = true;
        if actual_len != digest.bytes {
            file_ok = false;
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::FileSizeMismatch,
                mod_id_opt.clone(),
                Some(declared_path.clone()),
                format!(
                    "file `{declared_path}` size mismatch: expected {} bytes, found {actual_len}",
                    digest.bytes
                ),
            ));
        }

        let actual_sha256 = sha256_hex(&actual_bytes);
        if actual_sha256 != digest.sha256 {
            file_ok = false;
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::FileSha256Mismatch,
                mod_id_opt.clone(),
                Some(declared_path.clone()),
                format!(
                    "file `{declared_path}` sha256 mismatch: expected `{}`, found `{actual_sha256}`",
                    digest.sha256
                ),
            ));
        }

        if let Some(expected_blake3) = &digest.blake3 {
            let actual_blake3 = blake3_hex(&actual_bytes);
            if actual_blake3 != *expected_blake3 {
                file_ok = false;
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::FileBlake3Mismatch,
                    mod_id_opt.clone(),
                    Some(declared_path.clone()),
                    format!(
                        "file `{declared_path}` blake3 mismatch: expected `{expected_blake3}`, found `{actual_blake3}`"
                    ),
                ));
            }
        }

        if file_ok {
            verified_files += 1;
            total_bytes = total_bytes.saturating_add(actual_len);
        }
    }

    for undeclared_path in disk_files.keys() {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::UndeclaredFile,
            mod_id_opt.clone(),
            Some(undeclared_path.clone()),
            format!("undeclared file `{undeclared_path}` is not listed in integrity.files"),
        ));
    }

    diagnostics.sort();
    Ok(ModIntegrityReport {
        mod_id,
        manifest_sha256,
        verified_files,
        total_bytes,
        diagnostics,
    })
}

pub fn build_mod_integrity_manifest(mod_dir: &Path) -> Result<ModIntegrityManifest, AssetError> {
    let mut disk_files = BTreeMap::new();
    scan_mod_files_recursive(mod_dir, mod_dir, &mut disk_files)?;
    let mut files = BTreeMap::new();
    for (rel_path, bytes) in disk_files {
        files.insert(
            rel_path,
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(&bytes),
                blake3: Some(blake3_hex(&bytes)),
            },
        );
    }
    Ok(ModIntegrityManifest {
        algorithm: ModIntegrityAlgorithm::Sha256,
        files,
        bundle_sha256: None,
    })
}

fn scan_mod_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), AssetError> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(current).map_err(|err| AssetError::io(current.display().to_string(), &err))?
    {
        let entry = entry.map_err(|err| AssetError::io(current.display().to_string(), &err))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        if path.is_dir() {
            scan_mod_files_recursive(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| AssetError::InvalidPath {
                    path: path.display().to_string(),
                    message: err.to_string(),
                })?;
            let rel_str = rel.to_str().ok_or_else(|| AssetError::InvalidPath {
                path: path.display().to_string(),
                message: String::from("mod directory contains non-UTF-8 relative path"),
            })?;
            let clean = normalize_virtual_path(rel_str)?;
            if clean == MOD_MANIFEST_FILE_NAME {
                continue;
            }
            let bytes =
                fs::read(&path).map_err(|err| AssetError::io(path.display().to_string(), &err))?;
            out.insert(clean, bytes);
        }
    }
    Ok(())
}

#[must_use]
pub fn resolve_mod_load_order(
    manifests: &[ModManifest],
    options: &ModValidationOptions,
) -> ModResolutionResult {
    let mut diagnostics = Vec::new();
    let mut by_id: BTreeMap<ModId, &ModManifest> = BTreeMap::new();

    if manifests.len() > MAX_ACTIVE_MODS {
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::MaxActiveModsExceeded,
            None,
            None,
            format!(
                "requested {} active mods exceeds hard limit of {MAX_ACTIVE_MODS}",
                manifests.len()
            ),
        ));
    }

    for manifest in manifests {
        let report = validate_mod_manifest(manifest, options);
        diagnostics.extend(report.diagnostics);

        if by_id.contains_key(&manifest.id) {
            diagnostics.push(ModDiagnostic::new(
                ModDiagnosticCode::DuplicateModId,
                Some(manifest.id.as_str().to_owned()),
                None,
                format!("duplicate mod id `{}` in mod set", manifest.id),
            ));
        } else {
            by_id.insert(manifest.id.clone(), manifest);
        }
    }

    let mut adjacency: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    let mut in_degree: BTreeMap<ModId, usize> = BTreeMap::new();
    for id in by_id.keys() {
        adjacency.insert(id.clone(), BTreeSet::new());
        in_degree.insert(id.clone(), 0);
    }

    let mut reported_conflicts: BTreeSet<(ModId, ModId)> = BTreeSet::new();

    for (id, manifest) in &by_id {
        for conflict_id in &manifest.conflicts {
            if by_id.contains_key(conflict_id) {
                let pair = if id <= conflict_id {
                    (id.clone(), conflict_id.clone())
                } else {
                    (conflict_id.clone(), id.clone())
                };
                if reported_conflicts.insert(pair.clone()) {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::ModConflict,
                        Some(pair.0.as_str().to_owned()),
                        None,
                        format!("mods `{}` and `{}` declare mutual conflict", pair.0, pair.1),
                    ));
                }
            }
        }

        for (dep_id, dep) in &manifest.dependencies {
            if dep_id == id {
                continue;
            }
            let Some(target) = by_id.get(dep_id) else {
                if !dep.optional {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::MissingRequiredDependency,
                        Some(id.as_str().to_owned()),
                        None,
                        format!("mod `{id}` requires missing dependency `{dep_id}`"),
                    ));
                }
                continue;
            };

            if let Ok(req) = ModVersionReq::parse(&dep.version_req)
                && !req.matches(&target.version)
            {
                diagnostics.push(ModDiagnostic::new(
                    ModDiagnosticCode::DependencyVersionMismatch,
                    Some(id.as_str().to_owned()),
                    None,
                    format!(
                        "mod `{id}` requires `{dep_id}` matching `{}`, found `{}`",
                        dep.version_req, target.version
                    ),
                ));
            }

            let (from, to) = match dep.order {
                ModLoadOrder::LoadAfter => (dep_id.clone(), id.clone()),
                ModLoadOrder::LoadBefore => (id.clone(), dep_id.clone()),
            };
            if let Some(edges) = adjacency.get_mut(&from)
                && edges.insert(to.clone())
                && let Some(deg) = in_degree.get_mut(&to)
            {
                *deg += 1;
            }
        }
    }

    let mut ready: BTreeSet<ModId> = in_degree
        .iter()
        .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
        .collect();
    let mut load_order = Vec::with_capacity(by_id.len());

    while let Some(next_id) = ready.pop_first() {
        load_order.push(next_id.clone());
        if let Some(neighbors) = adjacency.get(&next_id) {
            for neighbor in neighbors {
                if let Some(deg) = in_degree.get_mut(neighbor) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(neighbor.clone());
                    }
                }
            }
        }
    }

    if load_order.len() != by_id.len() {
        let cycle_nodes: Vec<String> = in_degree
            .iter()
            .filter_map(|(id, &deg)| {
                if deg > 0 {
                    Some(id.as_str().to_owned())
                } else {
                    None
                }
            })
            .collect();
        diagnostics.push(ModDiagnostic::new(
            ModDiagnosticCode::DependencyCycle,
            cycle_nodes.first().cloned(),
            None,
            format!(
                "dependency cycle detected involving mods: {}",
                cycle_nodes.join(", ")
            ),
        ));
    }

    diagnostics.sort();
    if !diagnostics.is_empty() {
        load_order.clear();
    }

    ModResolutionResult {
        load_order,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(id: &str) -> ModManifest {
        let mut files = BTreeMap::new();
        files.insert(
            String::from("data/balance.ron"),
            ModFileDigest {
                bytes: 5,
                sha256: sha256_hex(b"hello"),
                blake3: Some(blake3_hex(b"hello")),
            },
        );
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("valid mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(1, 0, 0),
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            game_compat: None,
            dependencies: BTreeMap::new(),
            conflicts: BTreeSet::new(),
            capabilities,
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files,
                bundle_sha256: None,
            },
        }
    }

    #[test]
    fn sha256_matches_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(b"test"),
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        );
    }

    #[test]
    fn mod_id_validation_enforces_ascii_grammar() {
        assert!(ModId::parse("community.core_lib-1").is_ok());
        assert!(ModId::parse("a0").is_ok());
        assert!(ModId::parse("a").is_err());
        assert!(ModId::parse("Upper.Case").is_err());
        assert!(ModId::parse(".leading.dot").is_err());
        assert!(ModId::parse("bad/slash").is_err());
        assert!(ModId::parse("a".repeat(65)).is_err());
    }

    #[test]
    fn semver_and_version_req_matching() {
        let req = ModVersionReq::parse(">=0.1.0, <0.2.0").expect("parse req");
        assert!(req.matches(&ModSemVer::new(0, 1, 0)));
        assert!(req.matches(&ModSemVer::new(0, 1, 9)));
        assert!(!req.matches(&ModSemVer::new(0, 2, 0)));

        let caret = ModVersionReq::parse("^1.2.3").expect("caret");
        assert!(caret.matches(&ModSemVer::new(1, 9, 0)));
        assert!(!caret.matches(&ModSemVer::new(2, 0, 0)));

        let tilde = ModVersionReq::parse("~1.2.3").expect("tilde");
        assert!(tilde.matches(&ModSemVer::new(1, 2, 9)));
        assert!(!tilde.matches(&ModSemVer::new(1, 3, 0)));
    }

    #[test]
    fn ron_roundtrip_and_unknown_field_rejection() {
        let manifest = sample_manifest("community.base_mod");
        let ron_text = manifest.to_ron_pretty().expect("serialize");
        let decoded = ModManifest::from_ron_str(&ron_text).expect("deserialize");
        assert_eq!(decoded, manifest);

        let with_unknown = ron_text.replace("schema_version: 1,", "schema_version: 1, extra: 42,");
        assert!(ModManifest::from_ron_str(&with_unknown).is_err());
    }

    #[test]
    fn deterministic_kahn_order_independent_of_input_permutation() {
        let a = sample_manifest("mod.alpha");
        let mut b = sample_manifest("mod.beta");
        b.dependencies.insert(
            ModId::parse("mod.alpha").expect("id"),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );
        let c = sample_manifest("mod.gamma");

        let opts = ModValidationOptions {
            engine_version: Some(ModSemVer::new(0, 1, 0)),
            game_id: None,
            game_version: None,
        };
        let r1 = resolve_mod_load_order(&[c.clone(), b.clone(), a.clone()], &opts);
        let r2 = resolve_mod_load_order(&[b, a, c], &opts);
        assert!(r1.is_ok());
        assert_eq!(r1.load_order, r2.load_order);
        let ids: Vec<&str> = r1.load_order.iter().map(ModId::as_str).collect();
        assert_eq!(ids, vec!["mod.alpha", "mod.beta", "mod.gamma"]);
    }
}

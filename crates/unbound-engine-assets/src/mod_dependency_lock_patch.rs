use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{
    MAX_ACTIVE_MODS, ModDependency, ModId, ModLoadOrder, ModManifest, ModSemVer, ModVersionReq,
};
use crate::mod_manifest_lockfile::{
    ModLockedAssetEntry, ModLockedModEntry, ModLockfileModInput, ModManifestLockfile,
    build_mod_lockfile,
};
use crate::uid::normalize_asset_path;

pub const MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_DEPENDENCY_LOCK_PATCH_BYTES: usize = 16 * 1024 * 1024;
pub const MOD_DEPENDENCY_LOCK_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-dependency-lock-snapshot:v1\0";
pub const MOD_DEPENDENCY_LOCK_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-dependency-lock-patch:v1\0";
pub const MOD_DEPENDENCY_LOCK_PREFLIGHT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-dependency-lock-preflight:v1\0";
pub const MOD_DEPENDENCY_LOCK_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-dependency-lock-rollback:v1\0";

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

mod opt_hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(digest) => {
                let mut out = String::with_capacity(64);
                encode_lower_hex_into(digest, &mut out);
                serializer.serialize_some(&out)
            }
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(value) => decode_lower_hex_32(&value)
                .map(Some)
                .map_err(de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockPatchError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
    InvalidPatchVersion {
        version: u64,
    },
    InvalidSnapshot {
        reason: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    BaseDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    TargetDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    DuplicateKey {
        key: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    InvalidDeltaEntry {
        subject: String,
        reason: String,
    },
    StatsMismatch {
        reason: String,
    },
    PreflightRejected {
        error_count: usize,
        first_code: ModLockPatchDiagnosticCode,
        first_detail: String,
    },
}

impl fmt::Display for ModDependencyLockPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod dependency lock patch schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod dependency lock patch payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod dependency lock patch {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidSnapshot { reason } => {
                write!(f, "invalid mod dependency lock snapshot: {reason}")
            }
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::BaseDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base {subject} digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target {subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::DuplicateKey { key } => {
                write!(f, "duplicate mod dependency lock delta key `{key}`")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical mod dependency lock ordering: {message}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "mod dependency lock patch stats mismatch: {reason}")
            }
            Self::PreflightRejected {
                error_count,
                first_code,
                first_detail,
            } => write!(
                f,
                "mod dependency lock patch preflight rejected with {error_count} error(s) [{}]: {first_detail}",
                first_code.as_str()
            ),
        }
    }
}

impl std::error::Error for ModDependencyLockPatchError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockPatchOpKind {
    Add,
    Upgrade,
    Downgrade,
    Modify,
    Remove,
}

impl ModLockPatchOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Upgrade => "upgrade",
            Self::Downgrade => "downgrade",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "upgrade" => Ok(Self::Upgrade),
            "downgrade" => Ok(Self::Downgrade),
            "modify" => Ok(Self::Modify),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModLockPatchOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Upgrade => 2,
            Self::Downgrade => 3,
            Self::Modify => 4,
            Self::Remove => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModDependencyConstraintOpKind {
    Add,
    Modify,
    Remove,
}

impl ModDependencyConstraintOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "modify" => Ok(Self::Modify),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModDependencyConstraintOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockPatchDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModLockPatchDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!("unknown ModLockPatchDiagnosticSeverity `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockPatchDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseSnapshotInvalid,
    BaseLockfileDigestMismatch,
    BaseSnapshotDigestMismatch,
    TargetLockfileDigestMismatch,
    TargetSnapshotDigestMismatch,
    SelfDigestMismatch,
    PreconditionDrift,
    NonCanonicalOrder,
    DuplicateDeltaKey,
    InvalidDeltaEntry,
    StatsMismatch,
    MaxActiveModsExceeded,
    SelfDependency,
    SelfConflict,
    MissingDependency,
    InvalidVersionRequirement,
    VersionConstraintConflict,
    MutualConflict,
    DependencyCycle,
    DowngradeRisk,
}

impl ModLockPatchDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "MOD_LOCK_PATCH_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidPatchVersion => "MOD_LOCK_PATCH_INVALID_VERSION",
            Self::BaseSnapshotInvalid => "MOD_LOCK_PATCH_BASE_SNAPSHOT_INVALID",
            Self::BaseLockfileDigestMismatch => "MOD_LOCK_PATCH_BASE_LOCKFILE_DIGEST_MISMATCH",
            Self::BaseSnapshotDigestMismatch => "MOD_LOCK_PATCH_BASE_SNAPSHOT_DIGEST_MISMATCH",
            Self::TargetLockfileDigestMismatch => "MOD_LOCK_PATCH_TARGET_LOCKFILE_DIGEST_MISMATCH",
            Self::TargetSnapshotDigestMismatch => "MOD_LOCK_PATCH_TARGET_SNAPSHOT_DIGEST_MISMATCH",
            Self::SelfDigestMismatch => "MOD_LOCK_PATCH_SELF_DIGEST_MISMATCH",
            Self::PreconditionDrift => "MOD_LOCK_PATCH_PRECONDITION_DRIFT",
            Self::NonCanonicalOrder => "MOD_LOCK_PATCH_NON_CANONICAL_ORDER",
            Self::DuplicateDeltaKey => "MOD_LOCK_PATCH_DUPLICATE_DELTA_KEY",
            Self::InvalidDeltaEntry => "MOD_LOCK_PATCH_INVALID_DELTA_ENTRY",
            Self::StatsMismatch => "MOD_LOCK_PATCH_STATS_MISMATCH",
            Self::MaxActiveModsExceeded => "MOD_LOCK_PATCH_MAX_ACTIVE_MODS_EXCEEDED",
            Self::SelfDependency => "MOD_LOCK_PATCH_SELF_DEPENDENCY",
            Self::SelfConflict => "MOD_LOCK_PATCH_SELF_CONFLICT",
            Self::MissingDependency => "MOD_LOCK_PATCH_MISSING_DEPENDENCY",
            Self::InvalidVersionRequirement => "MOD_LOCK_PATCH_INVALID_VERSION_REQ",
            Self::VersionConstraintConflict => "MOD_LOCK_PATCH_VERSION_CONFLICT",
            Self::MutualConflict => "MOD_LOCK_PATCH_MUTUAL_CONFLICT",
            Self::DependencyCycle => "MOD_LOCK_PATCH_DEPENDENCY_CYCLE",
            Self::DowngradeRisk => "MOD_LOCK_PATCH_DOWNGRADE_RISK",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "MOD_LOCK_PATCH_UNSUPPORTED_SCHEMA_VERSION" => Ok(Self::UnsupportedSchemaVersion),
            "MOD_LOCK_PATCH_INVALID_VERSION" => Ok(Self::InvalidPatchVersion),
            "MOD_LOCK_PATCH_BASE_SNAPSHOT_INVALID" => Ok(Self::BaseSnapshotInvalid),
            "MOD_LOCK_PATCH_BASE_LOCKFILE_DIGEST_MISMATCH" => Ok(Self::BaseLockfileDigestMismatch),
            "MOD_LOCK_PATCH_BASE_SNAPSHOT_DIGEST_MISMATCH" => Ok(Self::BaseSnapshotDigestMismatch),
            "MOD_LOCK_PATCH_TARGET_LOCKFILE_DIGEST_MISMATCH" => {
                Ok(Self::TargetLockfileDigestMismatch)
            }
            "MOD_LOCK_PATCH_TARGET_SNAPSHOT_DIGEST_MISMATCH" => {
                Ok(Self::TargetSnapshotDigestMismatch)
            }
            "MOD_LOCK_PATCH_SELF_DIGEST_MISMATCH" => Ok(Self::SelfDigestMismatch),
            "MOD_LOCK_PATCH_PRECONDITION_DRIFT" => Ok(Self::PreconditionDrift),
            "MOD_LOCK_PATCH_NON_CANONICAL_ORDER" => Ok(Self::NonCanonicalOrder),
            "MOD_LOCK_PATCH_DUPLICATE_DELTA_KEY" => Ok(Self::DuplicateDeltaKey),
            "MOD_LOCK_PATCH_INVALID_DELTA_ENTRY" => Ok(Self::InvalidDeltaEntry),
            "MOD_LOCK_PATCH_STATS_MISMATCH" => Ok(Self::StatsMismatch),
            "MOD_LOCK_PATCH_MAX_ACTIVE_MODS_EXCEEDED" => Ok(Self::MaxActiveModsExceeded),
            "MOD_LOCK_PATCH_SELF_DEPENDENCY" => Ok(Self::SelfDependency),
            "MOD_LOCK_PATCH_SELF_CONFLICT" => Ok(Self::SelfConflict),
            "MOD_LOCK_PATCH_MISSING_DEPENDENCY" => Ok(Self::MissingDependency),
            "MOD_LOCK_PATCH_INVALID_VERSION_REQ" => Ok(Self::InvalidVersionRequirement),
            "MOD_LOCK_PATCH_VERSION_CONFLICT" => Ok(Self::VersionConstraintConflict),
            "MOD_LOCK_PATCH_MUTUAL_CONFLICT" => Ok(Self::MutualConflict),
            "MOD_LOCK_PATCH_DEPENDENCY_CYCLE" => Ok(Self::DependencyCycle),
            "MOD_LOCK_PATCH_DOWNGRADE_RISK" => Ok(Self::DowngradeRisk),
            other => Err(format!("unknown ModLockPatchDiagnosticCode `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::BaseSnapshotInvalid => 3,
            Self::BaseLockfileDigestMismatch => 4,
            Self::BaseSnapshotDigestMismatch => 5,
            Self::TargetLockfileDigestMismatch => 6,
            Self::TargetSnapshotDigestMismatch => 7,
            Self::SelfDigestMismatch => 8,
            Self::PreconditionDrift => 9,
            Self::NonCanonicalOrder => 10,
            Self::DuplicateDeltaKey => 11,
            Self::InvalidDeltaEntry => 12,
            Self::StatsMismatch => 13,
            Self::MaxActiveModsExceeded => 14,
            Self::SelfDependency => 15,
            Self::SelfConflict => 16,
            Self::MissingDependency => 17,
            Self::InvalidVersionRequirement => 18,
            Self::VersionConstraintConflict => 19,
            Self::MutualConflict => 20,
            Self::DependencyCycle => 21,
            Self::DowngradeRisk => 22,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchOptions {
    pub allow_downgrade: bool,
    pub max_active_mods: usize,
}

impl Default for ModDependencyLockPatchOptions {
    fn default() -> Self {
        Self {
            allow_downgrade: false,
            max_active_mods: MAX_ACTIVE_MODS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockSnapshot {
    pub schema_version: u32,
    pub lockfile: ModManifestLockfile,
    pub dependencies: BTreeMap<ModId, BTreeMap<ModId, ModDependency>>,
    pub conflicts: BTreeMap<ModId, BTreeSet<ModId>>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, Default)]
pub struct ModDependencyLockSnapshotBuilder {
    lockfile: Option<ModManifestLockfile>,
    mod_inputs: Vec<ModLockfileModInput>,
    dependencies: Vec<(ModId, ModId, ModDependency)>,
    conflicts: Vec<(ModId, ModId)>,
}

impl ModDependencyLockSnapshotBuilder {
    #[must_use]
    pub fn with_lockfile(mut self, lockfile: ModManifestLockfile) -> Self {
        self.lockfile = Some(lockfile);
        self
    }

    #[must_use]
    pub fn add_mod(mut self, input: ModLockfileModInput) -> Self {
        self.mod_inputs.push(input);
        self
    }

    #[must_use]
    pub fn add_mods<I>(mut self, inputs: I) -> Self
    where
        I: IntoIterator<Item = ModLockfileModInput>,
    {
        self.mod_inputs.extend(inputs);
        self
    }

    #[must_use]
    pub fn add_dependency(
        mut self,
        owner_id: ModId,
        target_id: ModId,
        dependency: ModDependency,
    ) -> Self {
        self.dependencies.push((owner_id, target_id, dependency));
        self
    }

    #[must_use]
    pub fn add_conflict(mut self, owner_id: ModId, target_id: ModId) -> Self {
        self.conflicts.push((owner_id, target_id));
        self
    }

    #[must_use]
    pub fn with_manifest_constraints(mut self, manifest: &ModManifest) -> Self {
        for (dep_id, dep) in &manifest.dependencies {
            self.dependencies
                .push((manifest.id.clone(), dep_id.clone(), dep.clone()));
        }
        for conflict_id in &manifest.conflicts {
            self.conflicts
                .push((manifest.id.clone(), conflict_id.clone()));
        }
        self
    }

    pub fn build(self) -> Result<ModDependencyLockSnapshot, ModDependencyLockPatchError> {
        let lockfile = match (self.lockfile, self.mod_inputs.is_empty()) {
            (Some(lock), true) => lock,
            (Some(_), false) => {
                return Err(ModDependencyLockPatchError::InvalidSnapshot {
                    reason: String::from(
                        "cannot combine with_lockfile and add_mod inputs in the same builder",
                    ),
                });
            }
            (None, _) => build_mod_lockfile(self.mod_inputs).map_err(|err| {
                ModDependencyLockPatchError::InvalidSnapshot {
                    reason: err.to_string(),
                }
            })?,
        };

        let mut dependencies: BTreeMap<ModId, BTreeMap<ModId, ModDependency>> = BTreeMap::new();
        for (owner_id, target_id, dep) in self.dependencies {
            let entry = dependencies.entry(owner_id.clone()).or_default();
            if entry.insert(target_id.clone(), dep).is_some() {
                return Err(ModDependencyLockPatchError::DuplicateKey {
                    key: format!("dependency:{owner_id}->{target_id}"),
                });
            }
        }

        let mut conflicts: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
        for (owner_id, target_id) in self.conflicts {
            conflicts.entry(owner_id).or_default().insert(target_id);
        }

        ModDependencyLockSnapshot::from_parts(lockfile, dependencies, conflicts)
    }
}

impl ModDependencyLockSnapshot {
    #[must_use]
    pub fn builder() -> ModDependencyLockSnapshotBuilder {
        ModDependencyLockSnapshotBuilder::default()
    }

    pub fn empty() -> Self {
        let lockfile = ModManifestLockfile::empty();
        let mut snapshot = Self {
            schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
            lockfile,
            dependencies: BTreeMap::new(),
            conflicts: BTreeMap::new(),
            snapshot_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(128);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        snapshot
    }

    pub fn from_lockfile(
        lockfile: ModManifestLockfile,
    ) -> Result<Self, ModDependencyLockPatchError> {
        Self::from_parts(lockfile, BTreeMap::new(), BTreeMap::new())
    }

    pub fn from_lockfile_and_manifests(
        lockfile: ModManifestLockfile,
        manifests: &[ModManifest],
    ) -> Result<Self, ModDependencyLockPatchError> {
        let mut dependencies: BTreeMap<ModId, BTreeMap<ModId, ModDependency>> = BTreeMap::new();
        let mut conflicts: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
        for manifest in manifests {
            if !manifest.dependencies.is_empty() {
                dependencies.insert(manifest.id.clone(), manifest.dependencies.clone());
            }
            if !manifest.conflicts.is_empty() {
                conflicts.insert(manifest.id.clone(), manifest.conflicts.clone());
            }
        }
        Self::from_parts(lockfile, dependencies, conflicts)
    }

    pub fn from_parts(
        lockfile: ModManifestLockfile,
        mut dependencies: BTreeMap<ModId, BTreeMap<ModId, ModDependency>>,
        mut conflicts: BTreeMap<ModId, BTreeSet<ModId>>,
    ) -> Result<Self, ModDependencyLockPatchError> {
        dependencies.retain(|_, deps| !deps.is_empty());
        conflicts.retain(|_, set| !set.is_empty());

        let mut snapshot = Self {
            schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
            lockfile,
            dependencies,
            conflicts,
            snapshot_digest_blake3: [0_u8; 32],
        };
        validate_snapshot_structure(&snapshot)?;
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DEPENDENCY_LOCK_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.extend_from_slice(&self.lockfile.lockfile_digest_blake3);

        encode_len(out, self.dependencies.len());
        for (owner, deps) in &self.dependencies {
            encode_str(out, owner.as_str());
            encode_len(out, deps.len());
            for (target, dep) in deps {
                encode_str(out, target.as_str());
                encode_mod_dependency(out, dep);
            }
        }

        encode_len(out, self.conflicts.len());
        for (owner, targets) in &self.conflicts {
            encode_str(out, owner.as_str());
            encode_len(out, targets.len());
            for target in targets {
                encode_str(out, target.as_str());
            }
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        if !self.lockfile.verify_self_digest() {
            return false;
        }
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        format_hex32(&self.snapshot_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModDependencyLockPatchError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(ModDependencyLockPatchError::UnsupportedSchemaVersion {
                expected: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_snapshot_structure(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.snapshot_digest_blake3 {
            return Err(ModDependencyLockPatchError::SelfDigestMismatch {
                subject: "mod dependency lock snapshot",
                expected_hex: self.snapshot_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModDependencyLockPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_snapshot_json(&value).map_err(|message| {
            ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModAssetFingerprintDelta {
    pub virtual_path: String,
    pub op: ModDependencyConstraintOpKind,
    pub base_asset: Option<ModLockedAssetEntry>,
    pub target_asset: Option<ModLockedAssetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModEntryLockDelta {
    pub id: ModId,
    pub op: ModLockPatchOpKind,
    pub base_entry: Option<ModLockedModEntry>,
    pub target_entry: Option<ModLockedModEntry>,
    pub asset_deltas: Vec<ModAssetFingerprintDelta>,
}

impl ModEntryLockDelta {
    #[must_use]
    pub fn patch_payload_bytes(&self) -> u64 {
        match self.op {
            ModLockPatchOpKind::Add => self
                .target_entry
                .as_ref()
                .map_or(0, ModLockedModEntry::total_bytes),
            ModLockPatchOpKind::Upgrade
            | ModLockPatchOpKind::Downgrade
            | ModLockPatchOpKind::Modify => self
                .asset_deltas
                .iter()
                .filter_map(|delta| match delta.op {
                    ModDependencyConstraintOpKind::Add | ModDependencyConstraintOpKind::Modify => {
                        delta.target_asset.as_ref().map(|asset| asset.byte_len)
                    }
                    ModDependencyConstraintOpKind::Remove => None,
                })
                .fold(0_u64, u64::saturating_add),
            ModLockPatchOpKind::Remove => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyEdgeDelta {
    pub owner_id: ModId,
    pub target_id: ModId,
    pub op: ModDependencyConstraintOpKind,
    pub base_dependency: Option<ModDependency>,
    pub target_dependency: Option<ModDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModConflictDelta {
    pub owner_id: ModId,
    pub target_id: ModId,
    pub op: ModDependencyConstraintOpKind,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchStats {
    pub mods_added: usize,
    pub mods_upgraded: usize,
    pub mods_downgraded: usize,
    pub mods_modified: usize,
    pub mods_removed: usize,
    pub mods_unchanged: usize,
    pub dependencies_added: usize,
    pub dependencies_modified: usize,
    pub dependencies_removed: usize,
    pub dependencies_unchanged: usize,
    pub conflicts_added: usize,
    pub conflicts_removed: usize,
    pub conflicts_unchanged: usize,
    pub assets_added: usize,
    pub assets_modified: usize,
    pub assets_removed: usize,
    pub base_total_bytes: u64,
    pub target_total_bytes: u64,
    pub patch_payload_bytes: u64,
    pub net_byte_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub base_lockfile_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_lockfile_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest_blake3: [u8; 32],
    pub mod_deltas: Vec<ModEntryLockDelta>,
    pub dependency_deltas: Vec<ModDependencyEdgeDelta>,
    pub conflict_deltas: Vec<ModConflictDelta>,
    pub stats: ModDependencyLockPatchStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModDependencyLockPatch {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.mod_deltas.is_empty()
            && self.dependency_deltas.is_empty()
            && self.conflict_deltas.is_empty()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DEPENDENCY_LOCK_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.base_lockfile_digest_blake3);
        out.extend_from_slice(&self.target_lockfile_digest_blake3);
        out.extend_from_slice(&self.base_snapshot_digest_blake3);
        out.extend_from_slice(&self.target_snapshot_digest_blake3);

        encode_len(out, self.mod_deltas.len());
        for delta in &self.mod_deltas {
            encode_str(out, delta.id.as_str());
            out.push(delta.op.discriminant());
            encode_opt_locked_mod(out, delta.base_entry.as_ref());
            encode_opt_locked_mod(out, delta.target_entry.as_ref());
            encode_len(out, delta.asset_deltas.len());
            for asset in &delta.asset_deltas {
                encode_str(out, &asset.virtual_path);
                out.push(asset.op.discriminant());
                encode_opt_asset_entry(out, asset.base_asset.as_ref());
                encode_opt_asset_entry(out, asset.target_asset.as_ref());
            }
        }

        encode_len(out, self.dependency_deltas.len());
        for delta in &self.dependency_deltas {
            encode_str(out, delta.owner_id.as_str());
            encode_str(out, delta.target_id.as_str());
            out.push(delta.op.discriminant());
            encode_opt_mod_dependency(out, delta.base_dependency.as_ref());
            encode_opt_mod_dependency(out, delta.target_dependency.as_ref());
        }

        encode_len(out, self.conflict_deltas.len());
        for delta in &self.conflict_deltas {
            encode_str(out, delta.owner_id.as_str());
            encode_str(out, delta.target_id.as_str());
            out.push(delta.op.discriminant());
        }

        encode_patch_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    #[must_use]
    pub fn base_snapshot_digest_hex(&self) -> String {
        format_hex32(&self.base_snapshot_digest_blake3)
    }

    #[must_use]
    pub fn target_snapshot_digest_hex(&self) -> String {
        format_hex32(&self.target_snapshot_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModDependencyLockPatchError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(ModDependencyLockPatchError::UnsupportedSchemaVersion {
                expected: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModDependencyLockPatchError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }

        let mut prev_mod: Option<&ModId> = None;
        let mut mods_added = 0_usize;
        let mut mods_upgraded = 0_usize;
        let mut mods_downgraded = 0_usize;
        let mut mods_modified = 0_usize;
        let mut mods_removed = 0_usize;
        let mut assets_added = 0_usize;
        let mut assets_modified = 0_usize;
        let mut assets_removed = 0_usize;
        let mut patch_payload_bytes = 0_u64;

        for delta in &self.mod_deltas {
            if !delta.id.is_valid() {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject: delta.id.to_string(),
                    reason: String::from("invalid mod id in mod_deltas"),
                });
            }
            if let Some(prev) = prev_mod {
                if &delta.id == prev {
                    return Err(ModDependencyLockPatchError::DuplicateKey {
                        key: delta.id.to_string(),
                    });
                }
                if &delta.id < prev {
                    return Err(ModDependencyLockPatchError::NonCanonicalOrder {
                        message: format!(
                            "mod_deltas id `{}` must be strictly greater than `{prev}`",
                            delta.id
                        ),
                    });
                }
            }
            prev_mod = Some(&delta.id);
            validate_mod_delta_structure(delta)?;
            match delta.op {
                ModLockPatchOpKind::Add => mods_added += 1,
                ModLockPatchOpKind::Upgrade => mods_upgraded += 1,
                ModLockPatchOpKind::Downgrade => mods_downgraded += 1,
                ModLockPatchOpKind::Modify => mods_modified += 1,
                ModLockPatchOpKind::Remove => mods_removed += 1,
            }
            for asset in &delta.asset_deltas {
                match asset.op {
                    ModDependencyConstraintOpKind::Add => assets_added += 1,
                    ModDependencyConstraintOpKind::Modify => assets_modified += 1,
                    ModDependencyConstraintOpKind::Remove => assets_removed += 1,
                }
            }
            patch_payload_bytes = patch_payload_bytes.saturating_add(delta.patch_payload_bytes());
        }

        let mut prev_dep: Option<(&ModId, &ModId)> = None;
        let mut dependencies_added = 0_usize;
        let mut dependencies_modified = 0_usize;
        let mut dependencies_removed = 0_usize;
        for delta in &self.dependency_deltas {
            let key = (&delta.owner_id, &delta.target_id);
            if let Some(prev) = prev_dep {
                if key == prev {
                    return Err(ModDependencyLockPatchError::DuplicateKey {
                        key: format!("{}->{}", delta.owner_id, delta.target_id),
                    });
                }
                if key < prev {
                    return Err(ModDependencyLockPatchError::NonCanonicalOrder {
                        message: format!(
                            "dependency_deltas `{}->{}` must be strictly greater than `{}->{}`",
                            delta.owner_id, delta.target_id, prev.0, prev.1
                        ),
                    });
                }
            }
            prev_dep = Some(key);
            validate_dependency_delta_structure(delta)?;
            match delta.op {
                ModDependencyConstraintOpKind::Add => dependencies_added += 1,
                ModDependencyConstraintOpKind::Modify => dependencies_modified += 1,
                ModDependencyConstraintOpKind::Remove => dependencies_removed += 1,
            }
        }

        let mut prev_conflict: Option<(&ModId, &ModId)> = None;
        let mut conflicts_added = 0_usize;
        let mut conflicts_removed = 0_usize;
        for delta in &self.conflict_deltas {
            let key = (&delta.owner_id, &delta.target_id);
            if let Some(prev) = prev_conflict {
                if key == prev {
                    return Err(ModDependencyLockPatchError::DuplicateKey {
                        key: format!("conflict:{}->{}", delta.owner_id, delta.target_id),
                    });
                }
                if key < prev {
                    return Err(ModDependencyLockPatchError::NonCanonicalOrder {
                        message: format!(
                            "conflict_deltas `{}->{}` must be strictly greater than `{}->{}`",
                            delta.owner_id, delta.target_id, prev.0, prev.1
                        ),
                    });
                }
            }
            prev_conflict = Some(key);
            validate_conflict_delta_structure(delta)?;
            match delta.op {
                ModDependencyConstraintOpKind::Add => conflicts_added += 1,
                ModDependencyConstraintOpKind::Remove => conflicts_removed += 1,
                ModDependencyConstraintOpKind::Modify => {
                    return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                        subject: format!("conflict:{}->{}", delta.owner_id, delta.target_id),
                        reason: String::from("conflict delta op must be Add or Remove"),
                    });
                }
            }
        }

        let expected_net_bytes = clamp_i128_to_i64(
            i128::from(self.stats.target_total_bytes) - i128::from(self.stats.base_total_bytes),
        );
        if self.stats.mods_added != mods_added
            || self.stats.mods_upgraded != mods_upgraded
            || self.stats.mods_downgraded != mods_downgraded
            || self.stats.mods_modified != mods_modified
            || self.stats.mods_removed != mods_removed
            || self.stats.dependencies_added != dependencies_added
            || self.stats.dependencies_modified != dependencies_modified
            || self.stats.dependencies_removed != dependencies_removed
            || self.stats.conflicts_added != conflicts_added
            || self.stats.conflicts_removed != conflicts_removed
            || self.stats.assets_added != assets_added
            || self.stats.assets_modified != assets_modified
            || self.stats.assets_removed != assets_removed
            || self.stats.patch_payload_bytes != patch_payload_bytes
            || self.stats.net_byte_delta != expected_net_bytes
        {
            return Err(ModDependencyLockPatchError::StatsMismatch {
                reason: format!(
                    "expected mods=+{mods_added}/^{mods_upgraded}/v{mods_downgraded}/~{mods_modified}/-{mods_removed}, deps=+{dependencies_added}/~{dependencies_modified}/-{dependencies_removed}, conflicts=+{conflicts_added}/-{conflicts_removed}, assets=+{assets_added}/~{assets_modified}/-{assets_removed}, payload={patch_payload_bytes}, net={expected_net_bytes}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(ModDependencyLockPatchError::SelfDigestMismatch {
                subject: "mod dependency lock patch",
                expected_hex: self.patch_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }

        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModDependencyLockPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_patch_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_patch_json(&value).map_err(|message| {
            ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockPatchDiagnostic {
    pub severity: ModLockPatchDiagnosticSeverity,
    pub code: ModLockPatchDiagnosticCode,
    pub mod_id: Option<ModId>,
    pub related_mod_id: Option<ModId>,
    pub cycle_path: Vec<ModId>,
    pub subject: String,
    pub detail: String,
}

impl ModLockPatchDiagnostic {
    #[must_use]
    pub fn error(
        code: ModLockPatchDiagnosticCode,
        mod_id: Option<ModId>,
        related_mod_id: Option<ModId>,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity: ModLockPatchDiagnosticSeverity::Error,
            code,
            mod_id,
            related_mod_id,
            cycle_path: Vec::new(),
            subject: subject.into(),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn warning(
        code: ModLockPatchDiagnosticCode,
        mod_id: Option<ModId>,
        related_mod_id: Option<ModId>,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            severity: ModLockPatchDiagnosticSeverity::Warning,
            code,
            mod_id,
            related_mod_id,
            cycle_path: Vec::new(),
            subject: subject.into(),
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn cycle(cycle_path: Vec<ModId>, detail: impl Into<String>) -> Self {
        let mod_id = cycle_path.first().cloned();
        let related_mod_id = cycle_path.get(1).cloned();
        Self {
            severity: ModLockPatchDiagnosticSeverity::Error,
            code: ModLockPatchDiagnosticCode::DependencyCycle,
            mod_id,
            related_mod_id,
            cycle_path,
            subject: String::from("dependency_graph"),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockPatchDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPreflightReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub passed: bool,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "opt_hex32_serde")]
    pub simulated_target_snapshot_digest_blake3: Option<[u8; 32]>,
    pub simulated_load_order: Vec<ModId>,
    pub summary: ModLockPatchDiagnosticSummary,
    pub diagnostics: Vec<ModLockPatchDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModDependencyLockPreflightReport {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        self.passed && self.summary.error_count == 0
    }

    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.summary.error_count > 0
    }

    #[must_use]
    pub fn count_by_code(&self, code: ModLockPatchDiagnosticCode) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.code == code)
            .count()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DEPENDENCY_LOCK_PREFLIGHT_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.push(u8::from(self.passed));
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.observed_base_snapshot_digest_blake3);
        encode_opt_hash32(out, self.simulated_target_snapshot_digest_blake3.as_ref());
        encode_len(out, self.simulated_load_order.len());
        for mod_id in &self.simulated_load_order {
            encode_str(out, mod_id.as_str());
        }
        encode_len(out, self.summary.info_count);
        encode_len(out, self.summary.warning_count);
        encode_len(out, self.summary.error_count);
        encode_len(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            out.push(diag.severity.discriminant());
            out.push(diag.code.discriminant());
            encode_opt_str(out, diag.mod_id.as_ref().map(ModId::as_str));
            encode_opt_str(out, diag.related_mod_id.as_ref().map(ModId::as_str));
            encode_len(out, diag.cycle_path.len());
            for node in &diag.cycle_path {
                encode_str(out, node.as_str());
            }
            encode_str(out, &diag.subject);
            encode_str(out, &diag.detail);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModDependencyLockPatchError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(ModDependencyLockPatchError::UnsupportedSchemaVersion {
                expected: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.report_digest_blake3 {
            return Err(ModDependencyLockPatchError::SelfDigestMismatch {
                subject: "mod dependency lock preflight report",
                expected_hex: self.report_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModDependencyLockPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_preflight_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_preflight_report_json(&value).map_err(|message| {
            ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_snapshot_digest_blake3: [u8; 32],
    pub inverse_patch: ModDependencyLockPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModDependencyLockRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DEPENDENCY_LOCK_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_snapshot_digest_blake3);
        out.extend_from_slice(&self.post_apply_snapshot_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        format_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModDependencyLockPatchError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(ModDependencyLockPatchError::UnsupportedSchemaVersion {
                expected: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModDependencyLockPatchError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_snapshot_digest_blake3 != self.post_apply_snapshot_digest_blake3
        {
            return Err(ModDependencyLockPatchError::BaseDigestMismatch {
                subject: "rollback inverse base snapshot",
                expected_hex: format_hex32(&self.post_apply_snapshot_digest_blake3),
                actual_hex: self.inverse_patch.base_snapshot_digest_hex(),
            });
        }
        if self.inverse_patch.target_snapshot_digest_blake3 != self.pre_apply_snapshot_digest_blake3
        {
            return Err(ModDependencyLockPatchError::TargetDigestMismatch {
                subject: "rollback inverse target snapshot",
                expected_hex: format_hex32(&self.pre_apply_snapshot_digest_blake3),
                actual_hex: self.inverse_patch.target_snapshot_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModDependencyLockPatchError::SelfDigestMismatch {
                subject: "mod dependency lock rollback plan",
                expected_hex: self.rollback_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModDependencyLockPatchError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_rollback_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDependencyLockPatchError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModDependencyLockPatchError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockApplyOutcome {
    pub preflight: ModDependencyLockPreflightReport,
    pub rollback: ModDependencyLockRollbackPlan,
}

pub fn plan_mod_dependency_lock_patch(
    base: &ModDependencyLockSnapshot,
    target: &ModDependencyLockSnapshot,
    logical_patch_version: u64,
) -> Result<ModDependencyLockPatch, ModDependencyLockPatchError> {
    if logical_patch_version == 0 {
        return Err(ModDependencyLockPatchError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    base.validate_integrity()?;
    target.validate_integrity()?;

    let base_mods: BTreeMap<&ModId, &ModLockedModEntry> = base
        .lockfile
        .mods
        .iter()
        .map(|entry| (&entry.id, entry))
        .collect();
    let target_mods: BTreeMap<&ModId, &ModLockedModEntry> = target
        .lockfile
        .mods
        .iter()
        .map(|entry| (&entry.id, entry))
        .collect();

    let mut all_mod_ids = BTreeSet::new();
    for id in base_mods.keys() {
        all_mod_ids.insert((*id).clone());
    }
    for id in target_mods.keys() {
        all_mod_ids.insert((*id).clone());
    }

    let mut mod_deltas = Vec::new();
    let mut mods_added = 0_usize;
    let mut mods_upgraded = 0_usize;
    let mut mods_downgraded = 0_usize;
    let mut mods_modified = 0_usize;
    let mut mods_removed = 0_usize;
    let mut mods_unchanged = 0_usize;
    let mut assets_added = 0_usize;
    let mut assets_modified = 0_usize;
    let mut assets_removed = 0_usize;
    let mut patch_payload_bytes = 0_u64;

    for id in all_mod_ids {
        match (base_mods.get(&id).copied(), target_mods.get(&id).copied()) {
            (None, Some(target_mod)) => {
                mods_added += 1;
                let asset_deltas: Vec<ModAssetFingerprintDelta> = target_mod
                    .assets
                    .values()
                    .map(|asset| {
                        assets_added += 1;
                        ModAssetFingerprintDelta {
                            virtual_path: asset.virtual_path.clone(),
                            op: ModDependencyConstraintOpKind::Add,
                            base_asset: None,
                            target_asset: Some(asset.clone()),
                        }
                    })
                    .collect();
                let delta = ModEntryLockDelta {
                    id,
                    op: ModLockPatchOpKind::Add,
                    base_entry: None,
                    target_entry: Some(target_mod.clone()),
                    asset_deltas,
                };
                patch_payload_bytes =
                    patch_payload_bytes.saturating_add(delta.patch_payload_bytes());
                mod_deltas.push(delta);
            }
            (Some(base_mod), None) => {
                mods_removed += 1;
                let asset_deltas: Vec<ModAssetFingerprintDelta> = base_mod
                    .assets
                    .values()
                    .map(|asset| {
                        assets_removed += 1;
                        ModAssetFingerprintDelta {
                            virtual_path: asset.virtual_path.clone(),
                            op: ModDependencyConstraintOpKind::Remove,
                            base_asset: Some(asset.clone()),
                            target_asset: None,
                        }
                    })
                    .collect();
                mod_deltas.push(ModEntryLockDelta {
                    id,
                    op: ModLockPatchOpKind::Remove,
                    base_entry: Some(base_mod.clone()),
                    target_entry: None,
                    asset_deltas,
                });
            }
            (Some(base_mod), Some(target_mod)) => {
                if base_mod == target_mod {
                    mods_unchanged += 1;
                    continue;
                }
                let asset_deltas = compute_asset_deltas(
                    &base_mod.assets,
                    &target_mod.assets,
                    &mut assets_added,
                    &mut assets_modified,
                    &mut assets_removed,
                );
                let op = match target_mod.version.cmp(&base_mod.version) {
                    std::cmp::Ordering::Greater => {
                        mods_upgraded += 1;
                        ModLockPatchOpKind::Upgrade
                    }
                    std::cmp::Ordering::Less => {
                        mods_downgraded += 1;
                        ModLockPatchOpKind::Downgrade
                    }
                    std::cmp::Ordering::Equal => {
                        mods_modified += 1;
                        ModLockPatchOpKind::Modify
                    }
                };
                let delta = ModEntryLockDelta {
                    id,
                    op,
                    base_entry: Some(base_mod.clone()),
                    target_entry: Some(target_mod.clone()),
                    asset_deltas,
                };
                patch_payload_bytes =
                    patch_payload_bytes.saturating_add(delta.patch_payload_bytes());
                mod_deltas.push(delta);
            }
            (None, None) => {}
        }
    }

    let base_deps = flatten_dependencies(&base.dependencies);
    let target_deps = flatten_dependencies(&target.dependencies);
    let mut all_dep_keys = BTreeSet::new();
    for key in base_deps.keys() {
        all_dep_keys.insert(key.clone());
    }
    for key in target_deps.keys() {
        all_dep_keys.insert(key.clone());
    }

    let mut dependency_deltas = Vec::new();
    let mut dependencies_added = 0_usize;
    let mut dependencies_modified = 0_usize;
    let mut dependencies_removed = 0_usize;
    let mut dependencies_unchanged = 0_usize;
    for (owner_id, target_id) in all_dep_keys {
        let key = (owner_id.clone(), target_id.clone());
        match (base_deps.get(&key), target_deps.get(&key)) {
            (None, Some(target_dep)) => {
                dependencies_added += 1;
                dependency_deltas.push(ModDependencyEdgeDelta {
                    owner_id,
                    target_id,
                    op: ModDependencyConstraintOpKind::Add,
                    base_dependency: None,
                    target_dependency: Some((*target_dep).clone()),
                });
            }
            (Some(base_dep), Some(target_dep)) => {
                if base_dep == target_dep {
                    dependencies_unchanged += 1;
                } else {
                    dependencies_modified += 1;
                    dependency_deltas.push(ModDependencyEdgeDelta {
                        owner_id,
                        target_id,
                        op: ModDependencyConstraintOpKind::Modify,
                        base_dependency: Some((*base_dep).clone()),
                        target_dependency: Some((*target_dep).clone()),
                    });
                }
            }
            (Some(base_dep), None) => {
                dependencies_removed += 1;
                dependency_deltas.push(ModDependencyEdgeDelta {
                    owner_id,
                    target_id,
                    op: ModDependencyConstraintOpKind::Remove,
                    base_dependency: Some((*base_dep).clone()),
                    target_dependency: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_conflicts = flatten_conflicts(&base.conflicts);
    let target_conflicts = flatten_conflicts(&target.conflicts);
    let mut all_conflict_keys = BTreeSet::new();
    for key in &base_conflicts {
        all_conflict_keys.insert(key.clone());
    }
    for key in &target_conflicts {
        all_conflict_keys.insert(key.clone());
    }

    let mut conflict_deltas = Vec::new();
    let mut conflicts_added = 0_usize;
    let mut conflicts_removed = 0_usize;
    let mut conflicts_unchanged = 0_usize;
    for (owner_id, target_id) in all_conflict_keys {
        let key = (owner_id.clone(), target_id.clone());
        match (
            base_conflicts.contains(&key),
            target_conflicts.contains(&key),
        ) {
            (false, true) => {
                conflicts_added += 1;
                conflict_deltas.push(ModConflictDelta {
                    owner_id,
                    target_id,
                    op: ModDependencyConstraintOpKind::Add,
                });
            }
            (true, false) => {
                conflicts_removed += 1;
                conflict_deltas.push(ModConflictDelta {
                    owner_id,
                    target_id,
                    op: ModDependencyConstraintOpKind::Remove,
                });
            }
            (true, true) => {
                conflicts_unchanged += 1;
            }
            (false, false) => {}
        }
    }

    let base_total_bytes = sum_lockfile_bytes(&base.lockfile);
    let target_total_bytes = sum_lockfile_bytes(&target.lockfile);
    let stats = ModDependencyLockPatchStats {
        mods_added,
        mods_upgraded,
        mods_downgraded,
        mods_modified,
        mods_removed,
        mods_unchanged,
        dependencies_added,
        dependencies_modified,
        dependencies_removed,
        dependencies_unchanged,
        conflicts_added,
        conflicts_removed,
        conflicts_unchanged,
        assets_added,
        assets_modified,
        assets_removed,
        base_total_bytes,
        target_total_bytes,
        patch_payload_bytes,
        net_byte_delta: clamp_i128_to_i64(
            i128::from(target_total_bytes) - i128::from(base_total_bytes),
        ),
    };

    let mut patch = ModDependencyLockPatch {
        schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
        logical_patch_version,
        base_lockfile_digest_blake3: base.lockfile.lockfile_digest_blake3,
        target_lockfile_digest_blake3: target.lockfile.lockfile_digest_blake3,
        base_snapshot_digest_blake3: base.snapshot_digest_blake3,
        target_snapshot_digest_blake3: target.snapshot_digest_blake3,
        mod_deltas,
        dependency_deltas,
        conflict_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

#[must_use]
pub fn preflight_mod_dependency_lock_patch(
    current: &ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
) -> ModDependencyLockPreflightReport {
    preflight_mod_dependency_lock_patch_with_options(
        current,
        patch,
        &ModDependencyLockPatchOptions::default(),
    )
}

#[must_use]
pub fn preflight_mod_dependency_lock_patch_with_options(
    current: &ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
    options: &ModDependencyLockPatchOptions,
) -> ModDependencyLockPreflightReport {
    let (_, report) = simulate_preflight(current, patch, options);
    report
}

pub fn apply_mod_dependency_lock_patch(
    current: &mut ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
) -> Result<ModDependencyLockApplyOutcome, ModDependencyLockPatchError> {
    apply_mod_dependency_lock_patch_with_options(
        current,
        patch,
        &ModDependencyLockPatchOptions::default(),
    )
}

pub fn apply_mod_dependency_lock_patch_with_options(
    current: &mut ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
    options: &ModDependencyLockPatchOptions,
) -> Result<ModDependencyLockApplyOutcome, ModDependencyLockPatchError> {
    let (next_snapshot, outcome) = apply_mod_dependency_lock_patch_cloned(current, patch, options)?;
    *current = next_snapshot;
    Ok(outcome)
}

pub fn apply_mod_dependency_lock_patch_cloned(
    current: &ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
    options: &ModDependencyLockPatchOptions,
) -> Result<(ModDependencyLockSnapshot, ModDependencyLockApplyOutcome), ModDependencyLockPatchError>
{
    let (simulated_snapshot, preflight) = simulate_preflight(current, patch, options);
    if !preflight.is_passed() {
        let first = preflight
            .diagnostics
            .iter()
            .find(|diag| diag.severity == ModLockPatchDiagnosticSeverity::Error);
        let (first_code, first_detail) = match first {
            Some(diag) => (diag.code, diag.detail.clone()),
            None => (
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                String::from("preflight failed without error diagnostic"),
            ),
        };
        return Err(ModDependencyLockPatchError::PreflightRejected {
            error_count: preflight.summary.error_count,
            first_code,
            first_detail,
        });
    }

    let next_snapshot =
        simulated_snapshot.ok_or_else(|| ModDependencyLockPatchError::InvalidSnapshot {
            reason: String::from("preflight passed without producing a target snapshot"),
        })?;

    let inverse_patch =
        plan_mod_dependency_lock_patch(&next_snapshot, current, patch.logical_patch_version)?;
    let mut rollback = ModDependencyLockRollbackPlan {
        schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_snapshot_digest_blake3: current.snapshot_digest_blake3,
        post_apply_snapshot_digest_blake3: next_snapshot.snapshot_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_snapshot,
        ModDependencyLockApplyOutcome {
            preflight,
            rollback,
        },
    ))
}

pub fn apply_mod_dependency_lock_rollback(
    current: &mut ModDependencyLockSnapshot,
    rollback: &ModDependencyLockRollbackPlan,
) -> Result<ModDependencyLockPreflightReport, ModDependencyLockPatchError> {
    let (restored, report) = apply_mod_dependency_lock_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

pub fn apply_mod_dependency_lock_rollback_cloned(
    current: &ModDependencyLockSnapshot,
    rollback: &ModDependencyLockRollbackPlan,
) -> Result<
    (ModDependencyLockSnapshot, ModDependencyLockPreflightReport),
    ModDependencyLockPatchError,
> {
    rollback.validate_integrity()?;
    if current.snapshot_digest_blake3 != rollback.post_apply_snapshot_digest_blake3 {
        return Err(ModDependencyLockPatchError::BaseDigestMismatch {
            subject: "rollback current snapshot",
            expected_hex: format_hex32(&rollback.post_apply_snapshot_digest_blake3),
            actual_hex: current.snapshot_digest_hex(),
        });
    }
    let rollback_options = ModDependencyLockPatchOptions {
        allow_downgrade: true,
        max_active_mods: MAX_ACTIVE_MODS,
    };
    let (restored, outcome) = apply_mod_dependency_lock_patch_cloned(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if restored.snapshot_digest_blake3 != rollback.pre_apply_snapshot_digest_blake3 {
        return Err(ModDependencyLockPatchError::TargetDigestMismatch {
            subject: "rollback restored snapshot",
            expected_hex: format_hex32(&rollback.pre_apply_snapshot_digest_blake3),
            actual_hex: restored.snapshot_digest_hex(),
        });
    }
    Ok((restored, outcome.preflight))
}

fn simulate_preflight(
    current: &ModDependencyLockSnapshot,
    patch: &ModDependencyLockPatch,
    options: &ModDependencyLockPatchOptions,
) -> (
    Option<ModDependencyLockSnapshot>,
    ModDependencyLockPreflightReport,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    if let Err(err) = current.validate_integrity() {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::BaseSnapshotInvalid,
            None,
            None,
            "base.snapshot",
            err.to_string(),
        ));
    }

    if patch.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::UnsupportedSchemaVersion,
            None,
            None,
            "patch.schema_version",
            format!(
                "unsupported patch schema version {} (expected {})",
                patch.schema_version, MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION
            ),
        ));
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::InvalidPatchVersion,
            None,
            None,
            "patch.logical_patch_version",
            "logical_patch_version must be >= 1",
        ));
    }

    if current.lockfile.lockfile_digest_blake3 != patch.base_lockfile_digest_blake3 {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::BaseLockfileDigestMismatch,
            None,
            None,
            "base.lockfile_digest_blake3",
            format!(
                "expected base lockfile digest {}, observed {}",
                format_hex32(&patch.base_lockfile_digest_blake3),
                current.lockfile.lockfile_digest_hex()
            ),
        ));
    }
    if current.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::BaseSnapshotDigestMismatch,
            None,
            None,
            "base.snapshot_digest_blake3",
            format!(
                "expected base snapshot digest {}, observed {}",
                patch.base_snapshot_digest_hex(),
                current.snapshot_digest_hex()
            ),
        ));
    }

    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::SelfDigestMismatch,
            None,
            None,
            "patch.patch_digest_blake3",
            format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        ));
    }

    let mut staged_mods: BTreeMap<ModId, ModLockedModEntry> = current
        .lockfile
        .mods
        .iter()
        .map(|entry| (entry.id.clone(), entry.clone()))
        .collect();
    let mut staged_deps: BTreeMap<ModId, BTreeMap<ModId, ModDependency>> =
        current.dependencies.clone();
    let mut staged_conflicts: BTreeMap<ModId, BTreeSet<ModId>> = current.conflicts.clone();

    let mut prev_mod: Option<&ModId> = None;
    let mut mods_added = 0_usize;
    let mut mods_upgraded = 0_usize;
    let mut mods_downgraded = 0_usize;
    let mut mods_modified = 0_usize;
    let mut mods_removed = 0_usize;
    let mut assets_added = 0_usize;
    let mut assets_modified = 0_usize;
    let mut assets_removed = 0_usize;
    let mut patch_payload_bytes = 0_u64;

    for delta in &patch.mod_deltas {
        if let Some(prev) = prev_mod {
            if &delta.id == prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::DuplicateDeltaKey,
                    Some(delta.id.clone()),
                    None,
                    format!("mod:{}", delta.id),
                    format!("duplicate mod delta key `{}`", delta.id),
                ));
            } else if &delta.id < prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::NonCanonicalOrder,
                    Some(delta.id.clone()),
                    None,
                    format!("mod:{}", delta.id),
                    format!(
                        "mod delta `{}` must be strictly greater than `{prev}`",
                        delta.id
                    ),
                ));
            }
        }
        prev_mod = Some(&delta.id);

        if let Err(err) = validate_mod_delta_structure(delta) {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                Some(delta.id.clone()),
                None,
                format!("mod:{}", delta.id),
                err.to_string(),
            ));
        }

        match delta.op {
            ModLockPatchOpKind::Add => mods_added += 1,
            ModLockPatchOpKind::Upgrade => mods_upgraded += 1,
            ModLockPatchOpKind::Downgrade => mods_downgraded += 1,
            ModLockPatchOpKind::Modify => mods_modified += 1,
            ModLockPatchOpKind::Remove => mods_removed += 1,
        }
        for asset in &delta.asset_deltas {
            match asset.op {
                ModDependencyConstraintOpKind::Add => assets_added += 1,
                ModDependencyConstraintOpKind::Modify => assets_modified += 1,
                ModDependencyConstraintOpKind::Remove => assets_removed += 1,
            }
        }
        patch_payload_bytes = patch_payload_bytes.saturating_add(delta.patch_payload_bytes());

        if delta.op == ModLockPatchOpKind::Downgrade {
            let detail = match (&delta.base_entry, &delta.target_entry) {
                (Some(base_e), Some(target_e)) => format!(
                    "mod `{}` downgraded from {} to {}",
                    delta.id, base_e.version, target_e.version
                ),
                _ => format!("mod `{}` performs a version downgrade", delta.id),
            };
            if options.allow_downgrade {
                diagnostics.push(ModLockPatchDiagnostic::warning(
                    ModLockPatchDiagnosticCode::DowngradeRisk,
                    Some(delta.id.clone()),
                    None,
                    format!("mod:{}", delta.id),
                    detail,
                ));
            } else {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::DowngradeRisk,
                    Some(delta.id.clone()),
                    None,
                    format!("mod:{}", delta.id),
                    format!("{detail} (blocked by allow_downgrade=false)"),
                ));
            }
        }

        let current_mod = staged_mods.get(&delta.id).cloned();
        match delta.op {
            ModLockPatchOpKind::Add => {
                if current_mod.is_some() {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.id.clone()),
                        None,
                        format!("mod:{}", delta.id),
                        format!("mod `{}` already exists before Add operation", delta.id),
                    ));
                }
                if let Some(target_entry) = &delta.target_entry {
                    staged_mods.insert(delta.id.clone(), target_entry.clone());
                }
            }
            ModLockPatchOpKind::Upgrade
            | ModLockPatchOpKind::Downgrade
            | ModLockPatchOpKind::Modify => {
                match (&current_mod, &delta.base_entry) {
                    (None, _) => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.id.clone()),
                            None,
                            format!("mod:{}", delta.id),
                            format!(
                                "mod `{}` missing before {} operation",
                                delta.id,
                                delta.op.as_str()
                            ),
                        ));
                    }
                    (Some(actual), Some(expected)) if actual != expected => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.id.clone()),
                            None,
                            format!("mod:{}", delta.id),
                            format!(
                                "mod `{}` drifted from expected base before {} operation",
                                delta.id,
                                delta.op.as_str()
                            ),
                        ));
                    }
                    _ => {}
                }
                if let Some(target_entry) = &delta.target_entry {
                    staged_mods.insert(delta.id.clone(), target_entry.clone());
                }
            }
            ModLockPatchOpKind::Remove => {
                match (&current_mod, &delta.base_entry) {
                    (None, _) => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.id.clone()),
                            None,
                            format!("mod:{}", delta.id),
                            format!("mod `{}` missing before Remove operation", delta.id),
                        ));
                    }
                    (Some(actual), Some(expected)) if actual != expected => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.id.clone()),
                            None,
                            format!("mod:{}", delta.id),
                            format!(
                                "mod `{}` drifted from expected base before Remove operation",
                                delta.id
                            ),
                        ));
                    }
                    _ => {}
                }
                staged_mods.remove(&delta.id);
            }
        }
    }

    let mut prev_dep: Option<(&ModId, &ModId)> = None;
    let mut dependencies_added = 0_usize;
    let mut dependencies_modified = 0_usize;
    let mut dependencies_removed = 0_usize;

    for delta in &patch.dependency_deltas {
        let key = (&delta.owner_id, &delta.target_id);
        let subject = format!("dependency:{}->{}", delta.owner_id, delta.target_id);
        if let Some(prev) = prev_dep {
            if key == prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::DuplicateDeltaKey,
                    Some(delta.owner_id.clone()),
                    Some(delta.target_id.clone()),
                    subject.clone(),
                    format!("duplicate dependency delta `{subject}`"),
                ));
            } else if key < prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::NonCanonicalOrder,
                    Some(delta.owner_id.clone()),
                    Some(delta.target_id.clone()),
                    subject.clone(),
                    format!(
                        "dependency delta `{}->{}` must be strictly greater than `{}->{}`",
                        delta.owner_id, delta.target_id, prev.0, prev.1
                    ),
                ));
            }
        }
        prev_dep = Some(key);

        if let Err(err) = validate_dependency_delta_structure(delta) {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                Some(delta.owner_id.clone()),
                Some(delta.target_id.clone()),
                subject.clone(),
                err.to_string(),
            ));
        }

        match delta.op {
            ModDependencyConstraintOpKind::Add => dependencies_added += 1,
            ModDependencyConstraintOpKind::Modify => dependencies_modified += 1,
            ModDependencyConstraintOpKind::Remove => dependencies_removed += 1,
        }

        let current_dep = staged_deps
            .get(&delta.owner_id)
            .and_then(|deps| deps.get(&delta.target_id))
            .cloned();
        match delta.op {
            ModDependencyConstraintOpKind::Add => {
                if current_dep.is_some() {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.owner_id.clone()),
                        Some(delta.target_id.clone()),
                        subject,
                        "dependency edge already exists before Add operation",
                    ));
                }
                if let Some(target_dep) = &delta.target_dependency {
                    staged_deps
                        .entry(delta.owner_id.clone())
                        .or_default()
                        .insert(delta.target_id.clone(), target_dep.clone());
                }
            }
            ModDependencyConstraintOpKind::Modify => {
                match (&current_dep, &delta.base_dependency) {
                    (None, _) => diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.owner_id.clone()),
                        Some(delta.target_id.clone()),
                        subject,
                        "dependency edge missing before Modify operation",
                    )),
                    (Some(actual), Some(expected)) if actual != expected => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.owner_id.clone()),
                            Some(delta.target_id.clone()),
                            subject,
                            "dependency edge drifted from expected base before Modify operation",
                        ));
                    }
                    _ => {}
                }
                if let Some(target_dep) = &delta.target_dependency {
                    staged_deps
                        .entry(delta.owner_id.clone())
                        .or_default()
                        .insert(delta.target_id.clone(), target_dep.clone());
                }
            }
            ModDependencyConstraintOpKind::Remove => {
                match (&current_dep, &delta.base_dependency) {
                    (None, _) => diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.owner_id.clone()),
                        Some(delta.target_id.clone()),
                        subject,
                        "dependency edge missing before Remove operation",
                    )),
                    (Some(actual), Some(expected)) if actual != expected => {
                        diagnostics.push(ModLockPatchDiagnostic::error(
                            ModLockPatchDiagnosticCode::PreconditionDrift,
                            Some(delta.owner_id.clone()),
                            Some(delta.target_id.clone()),
                            subject,
                            "dependency edge drifted from expected base before Remove operation",
                        ));
                    }
                    _ => {}
                }
                if let Some(deps) = staged_deps.get_mut(&delta.owner_id) {
                    deps.remove(&delta.target_id);
                }
            }
        }
    }
    staged_deps.retain(|_, deps| !deps.is_empty());

    let mut prev_conflict: Option<(&ModId, &ModId)> = None;
    let mut conflicts_added = 0_usize;
    let mut conflicts_removed = 0_usize;
    for delta in &patch.conflict_deltas {
        let key = (&delta.owner_id, &delta.target_id);
        let subject = format!("conflict:{}->{}", delta.owner_id, delta.target_id);
        if let Some(prev) = prev_conflict {
            if key == prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::DuplicateDeltaKey,
                    Some(delta.owner_id.clone()),
                    Some(delta.target_id.clone()),
                    subject.clone(),
                    format!("duplicate conflict delta `{subject}`"),
                ));
            } else if key < prev {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::NonCanonicalOrder,
                    Some(delta.owner_id.clone()),
                    Some(delta.target_id.clone()),
                    subject.clone(),
                    format!(
                        "conflict delta `{}->{}` must be strictly greater than `{}->{}`",
                        delta.owner_id, delta.target_id, prev.0, prev.1
                    ),
                ));
            }
        }
        prev_conflict = Some(key);

        if let Err(err) = validate_conflict_delta_structure(delta) {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                Some(delta.owner_id.clone()),
                Some(delta.target_id.clone()),
                subject.clone(),
                err.to_string(),
            ));
        }

        let exists = staged_conflicts
            .get(&delta.owner_id)
            .is_some_and(|set| set.contains(&delta.target_id));
        match delta.op {
            ModDependencyConstraintOpKind::Add => {
                conflicts_added += 1;
                if exists {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.owner_id.clone()),
                        Some(delta.target_id.clone()),
                        subject,
                        "conflict edge already exists before Add operation",
                    ));
                }
                staged_conflicts
                    .entry(delta.owner_id.clone())
                    .or_default()
                    .insert(delta.target_id.clone());
            }
            ModDependencyConstraintOpKind::Remove => {
                conflicts_removed += 1;
                if !exists {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::PreconditionDrift,
                        Some(delta.owner_id.clone()),
                        Some(delta.target_id.clone()),
                        subject,
                        "conflict edge missing before Remove operation",
                    ));
                }
                if let Some(set) = staged_conflicts.get_mut(&delta.owner_id) {
                    set.remove(&delta.target_id);
                }
            }
            ModDependencyConstraintOpKind::Modify => {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                    Some(delta.owner_id.clone()),
                    Some(delta.target_id.clone()),
                    subject,
                    "conflict delta op must be Add or Remove",
                ));
            }
        }
    }
    staged_conflicts.retain(|_, set| !set.is_empty());

    let expected_net_bytes = clamp_i128_to_i64(
        i128::from(patch.stats.target_total_bytes) - i128::from(patch.stats.base_total_bytes),
    );
    if patch.stats.mods_added != mods_added
        || patch.stats.mods_upgraded != mods_upgraded
        || patch.stats.mods_downgraded != mods_downgraded
        || patch.stats.mods_modified != mods_modified
        || patch.stats.mods_removed != mods_removed
        || patch.stats.dependencies_added != dependencies_added
        || patch.stats.dependencies_modified != dependencies_modified
        || patch.stats.dependencies_removed != dependencies_removed
        || patch.stats.conflicts_added != conflicts_added
        || patch.stats.conflicts_removed != conflicts_removed
        || patch.stats.assets_added != assets_added
        || patch.stats.assets_modified != assets_modified
        || patch.stats.assets_removed != assets_removed
        || patch.stats.patch_payload_bytes != patch_payload_bytes
        || patch.stats.net_byte_delta != expected_net_bytes
    {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::StatsMismatch,
            None,
            None,
            "patch.stats",
            "patch stats counters or byte totals do not match delta entries",
        ));
    }

    let simulated_load_order = validate_staged_dependency_graph(
        &staged_mods,
        &staged_deps,
        &staged_conflicts,
        options.max_active_mods,
        &mut diagnostics,
    );

    let mut simulated_snapshot: Option<ModDependencyLockSnapshot> = None;
    let mod_inputs: Vec<ModLockfileModInput> = staged_mods
        .values()
        .map(|entry| {
            let mut input =
                ModLockfileModInput::new(entry.id.clone(), entry.version.clone(), entry.load_order);
            if let Some(manifest_digest) = entry.manifest_blake3 {
                input = input.with_manifest_blake3(manifest_digest);
            }
            input.with_assets(entry.assets.values().cloned())
        })
        .collect();

    match build_mod_lockfile(mod_inputs) {
        Ok(staged_lockfile) => {
            if staged_lockfile.lockfile_digest_blake3 != patch.target_lockfile_digest_blake3 {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::TargetLockfileDigestMismatch,
                    None,
                    None,
                    "target.lockfile_digest_blake3",
                    format!(
                        "expected target lockfile digest {}, computed {}",
                        format_hex32(&patch.target_lockfile_digest_blake3),
                        staged_lockfile.lockfile_digest_hex()
                    ),
                ));
            }
            let mut candidate = ModDependencyLockSnapshot {
                schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
                lockfile: staged_lockfile,
                dependencies: staged_deps,
                conflicts: staged_conflicts,
                snapshot_digest_blake3: [0_u8; 32],
            };
            candidate.snapshot_digest_blake3 = candidate.compute_digest_blake3_into(&mut scratch);
            if candidate.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::TargetSnapshotDigestMismatch,
                    None,
                    None,
                    "target.snapshot_digest_blake3",
                    format!(
                        "expected target snapshot digest {}, computed {}",
                        patch.target_snapshot_digest_hex(),
                        candidate.snapshot_digest_hex()
                    ),
                ));
            }
            simulated_snapshot = Some(candidate);
        }
        Err(err) => {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                None,
                None,
                "target.lockfile",
                format!("failed to assemble staged target lockfile: {err}"),
            ));
        }
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = ModLockPatchDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            ModLockPatchDiagnosticSeverity::Info => summary.info_count += 1,
            ModLockPatchDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModLockPatchDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let simulated_target_snapshot_digest_blake3 = simulated_snapshot
        .as_ref()
        .map(|snap| snap.snapshot_digest_blake3);

    let mut report = ModDependencyLockPreflightReport {
        schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        passed,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_snapshot_digest_blake3: current.snapshot_digest_blake3,
        simulated_target_snapshot_digest_blake3,
        simulated_load_order,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    let accepted_snapshot = if passed { simulated_snapshot } else { None };
    (accepted_snapshot, report)
}

fn validate_staged_dependency_graph(
    mods: &BTreeMap<ModId, ModLockedModEntry>,
    dependencies: &BTreeMap<ModId, BTreeMap<ModId, ModDependency>>,
    conflicts: &BTreeMap<ModId, BTreeSet<ModId>>,
    max_active_mods: usize,
    diagnostics: &mut Vec<ModLockPatchDiagnostic>,
) -> Vec<ModId> {
    if mods.len() > max_active_mods {
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::MaxActiveModsExceeded,
            None,
            None,
            "mods.len",
            format!(
                "staged mod count {} exceeds hard limit of {max_active_mods}",
                mods.len()
            ),
        ));
    }

    let mut adj: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    for id in mods.keys() {
        adj.insert(id.clone(), BTreeSet::new());
    }

    for (owner_id, deps) in dependencies {
        if !mods.contains_key(owner_id) {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                Some(owner_id.clone()),
                None,
                format!("dependency:{owner_id}"),
                format!("dependency owner `{owner_id}` does not exist in staged target lockfile"),
            ));
            continue;
        }
        for (dep_id, dep) in deps {
            if dep_id == owner_id {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::SelfDependency,
                    Some(owner_id.clone()),
                    Some(dep_id.clone()),
                    format!("dependency:{owner_id}->{dep_id}"),
                    format!("mod `{owner_id}` must not depend on itself"),
                ));
                continue;
            }
            let parsed_req = match ModVersionReq::parse(&dep.version_req) {
                Ok(req) => Some(req),
                Err(err) => {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::InvalidVersionRequirement,
                        Some(owner_id.clone()),
                        Some(dep_id.clone()),
                        format!("dependency:{owner_id}->{dep_id}"),
                        format!(
                            "dependency `{dep_id}` on mod `{owner_id}` has invalid version_req `{}`: {err}",
                            dep.version_req
                        ),
                    ));
                    None
                }
            };
            let Some(target_mod) = mods.get(dep_id) else {
                if !dep.optional {
                    diagnostics.push(ModLockPatchDiagnostic::error(
                        ModLockPatchDiagnosticCode::MissingDependency,
                        Some(owner_id.clone()),
                        Some(dep_id.clone()),
                        format!("dependency:{owner_id}->{dep_id}"),
                        format!("mod `{owner_id}` requires missing dependency `{dep_id}`"),
                    ));
                }
                continue;
            };
            if let Some(req) = parsed_req
                && !req.matches(&target_mod.version)
            {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::VersionConstraintConflict,
                    Some(owner_id.clone()),
                    Some(dep_id.clone()),
                    format!("dependency:{owner_id}->{dep_id}"),
                    format!(
                        "mod `{owner_id}` requires `{dep_id}` matching `{}`, found `{}`",
                        dep.version_req, target_mod.version
                    ),
                ));
            }
            let (from, to) = match dep.order {
                ModLoadOrder::LoadAfter => (dep_id.clone(), owner_id.clone()),
                ModLoadOrder::LoadBefore => (owner_id.clone(), dep_id.clone()),
            };
            if let Some(neighbors) = adj.get_mut(&from) {
                neighbors.insert(to);
            }
        }
    }

    let mut conflict_declarers: BTreeMap<(ModId, ModId), BTreeSet<ModId>> = BTreeMap::new();
    for (owner_id, targets) in conflicts {
        if !mods.contains_key(owner_id) {
            diagnostics.push(ModLockPatchDiagnostic::error(
                ModLockPatchDiagnosticCode::InvalidDeltaEntry,
                Some(owner_id.clone()),
                None,
                format!("conflict:{owner_id}"),
                format!("conflict owner `{owner_id}` does not exist in staged target lockfile"),
            ));
            continue;
        }
        for target_id in targets {
            if target_id == owner_id {
                diagnostics.push(ModLockPatchDiagnostic::error(
                    ModLockPatchDiagnosticCode::SelfConflict,
                    Some(owner_id.clone()),
                    Some(target_id.clone()),
                    format!("conflict:{owner_id}->{target_id}"),
                    format!("mod `{owner_id}` must not declare conflict with itself"),
                ));
                continue;
            }
            if mods.contains_key(target_id) {
                let pair = if owner_id <= target_id {
                    (owner_id.clone(), target_id.clone())
                } else {
                    (target_id.clone(), owner_id.clone())
                };
                conflict_declarers
                    .entry(pair)
                    .or_default()
                    .insert(owner_id.clone());
            }
        }
    }
    for ((left, right), declarers) in conflict_declarers {
        let names: Vec<&str> = declarers.iter().map(ModId::as_str).collect();
        diagnostics.push(ModLockPatchDiagnostic::error(
            ModLockPatchDiagnosticCode::MutualConflict,
            Some(left.clone()),
            Some(right.clone()),
            format!("conflict:{left}<->{right}"),
            format!(
                "mods `{left}` and `{right}` are mutually incompatible (declared by: {})",
                names.join(", ")
            ),
        ));
    }

    let cycles = extract_canonical_cycles(&adj);
    for cycle in &cycles {
        let formatted: Vec<&str> = cycle.iter().map(ModId::as_str).collect();
        diagnostics.push(ModLockPatchDiagnostic::cycle(
            cycle.clone(),
            format!("dependency cycle detected: {}", formatted.join(" -> ")),
        ));
    }

    if cycles.is_empty() {
        kahn_toposort(mods, &adj)
    } else {
        Vec::new()
    }
}

fn kahn_toposort(
    mods: &BTreeMap<ModId, ModLockedModEntry>,
    adj: &BTreeMap<ModId, BTreeSet<ModId>>,
) -> Vec<ModId> {
    let mut in_degree: BTreeMap<ModId, usize> = BTreeMap::new();
    for id in mods.keys() {
        in_degree.insert(id.clone(), 0);
    }
    for neighbors in adj.values() {
        for to in neighbors {
            if let Some(deg) = in_degree.get_mut(to) {
                *deg += 1;
            }
        }
    }

    let mut ready: BTreeSet<(usize, ModId)> = BTreeSet::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            let load_order = mods[id].load_order;
            ready.insert((load_order, id.clone()));
        }
    }

    let mut ordered = Vec::with_capacity(mods.len());
    while let Some((_, next_id)) = ready.pop_first() {
        ordered.push(next_id.clone());
        if let Some(neighbors) = adj.get(&next_id) {
            for neighbor in neighbors {
                if let Some(deg) = in_degree.get_mut(neighbor) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        let load_order = mods[neighbor].load_order;
                        ready.insert((load_order, neighbor.clone()));
                    }
                }
            }
        }
    }
    ordered
}

fn extract_canonical_cycles(adj: &BTreeMap<ModId, BTreeSet<ModId>>) -> Vec<Vec<ModId>> {
    struct TarjanState<'a> {
        adj: &'a BTreeMap<ModId, BTreeSet<ModId>>,
        next_index: usize,
        indices: BTreeMap<ModId, usize>,
        lowlink: BTreeMap<ModId, usize>,
        on_stack: BTreeSet<ModId>,
        stack: Vec<ModId>,
        sccs: Vec<BTreeSet<ModId>>,
    }

    fn strongconnect(node: &ModId, state: &mut TarjanState<'_>) {
        let current_index = state.next_index;
        state.next_index += 1;
        state.indices.insert(node.clone(), current_index);
        state.lowlink.insert(node.clone(), current_index);
        state.stack.push(node.clone());
        state.on_stack.insert(node.clone());

        if let Some(neighbors) = state.adj.get(node) {
            for next in neighbors {
                if !state.indices.contains_key(next) {
                    strongconnect(next, state);
                    let next_low = state.lowlink[next];
                    if let Some(low) = state.lowlink.get_mut(node) {
                        *low = (*low).min(next_low);
                    }
                } else if state.on_stack.contains(next) {
                    let next_idx = state.indices[next];
                    if let Some(low) = state.lowlink.get_mut(node) {
                        *low = (*low).min(next_idx);
                    }
                }
            }
        }

        if state.lowlink[node] == state.indices[node] {
            let mut component = BTreeSet::new();
            while let Some(member) = state.stack.pop() {
                state.on_stack.remove(&member);
                let done = &member == node;
                component.insert(member);
                if done {
                    break;
                }
            }
            state.sccs.push(component);
        }
    }

    let mut state = TarjanState {
        adj,
        next_index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        on_stack: BTreeSet::new(),
        stack: Vec::new(),
        sccs: Vec::new(),
    };

    for node in adj.keys() {
        if !state.indices.contains_key(node) {
            strongconnect(node, &mut state);
        }
    }

    let mut cycles: Vec<Vec<ModId>> = Vec::new();
    for scc in state.sccs {
        if scc.len() == 1 {
            if let Some(only) = scc.first()
                && adj.get(only).is_some_and(|edges| edges.contains(only))
            {
                cycles.push(vec![only.clone(), only.clone()]);
            }
            continue;
        }
        if let Some(cycle) = shortest_canonical_cycle_in_scc(adj, &scc) {
            cycles.push(cycle);
        }
    }

    cycles.sort();
    cycles.dedup();
    cycles
}

fn shortest_canonical_cycle_in_scc(
    adj: &BTreeMap<ModId, BTreeSet<ModId>>,
    scc: &BTreeSet<ModId>,
) -> Option<Vec<ModId>> {
    let start = scc.first()?;
    let mut parent: BTreeMap<&ModId, &ModId> = BTreeMap::new();
    let mut queue: VecDeque<&ModId> = VecDeque::new();

    if let Some(neighbors) = adj.get(start) {
        for next in neighbors {
            if !scc.contains(next) {
                continue;
            }
            if next == start {
                return Some(vec![start.clone(), start.clone()]);
            }
            if !parent.contains_key(next) {
                parent.insert(next, start);
                queue.push_back(next);
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(neighbors) = adj.get(curr) {
            for next in neighbors {
                if !scc.contains(next) {
                    continue;
                }
                if next == start {
                    let mut path = vec![start.clone()];
                    let mut trace = curr;
                    let mut reversed = Vec::new();
                    while trace != start {
                        reversed.push(trace.clone());
                        trace = parent[trace];
                    }
                    reversed.reverse();
                    path.extend(reversed);
                    path.push(start.clone());
                    return Some(canonicalize_cycle_path(path));
                }
                if !parent.contains_key(next) {
                    parent.insert(next, curr);
                    queue.push_back(next);
                }
            }
        }
    }
    None
}

fn canonicalize_cycle_path(mut cycle: Vec<ModId>) -> Vec<ModId> {
    if cycle.len() <= 2 {
        return cycle;
    }
    if cycle.first() == cycle.last() {
        cycle.pop();
    }
    let min_pos = cycle
        .iter()
        .enumerate()
        .min_by(|(_, lhs), (_, rhs)| lhs.cmp(rhs))
        .map_or(0, |(idx, _)| idx);
    cycle.rotate_left(min_pos);
    if let Some(first) = cycle.first().cloned() {
        cycle.push(first);
    }
    cycle
}

fn validate_snapshot_structure(
    snapshot: &ModDependencyLockSnapshot,
) -> Result<(), ModDependencyLockPatchError> {
    if !snapshot.lockfile.verify_self_digest() {
        return Err(ModDependencyLockPatchError::InvalidSnapshot {
            reason: String::from("embedded lockfile self-digest verification failed"),
        });
    }
    let mut mod_ids = BTreeSet::new();
    for entry in &snapshot.lockfile.mods {
        if !entry.id.is_valid() {
            return Err(ModDependencyLockPatchError::InvalidSnapshot {
                reason: format!("invalid mod id `{}` in lockfile", entry.id),
            });
        }
        if !mod_ids.insert(entry.id.clone()) {
            return Err(ModDependencyLockPatchError::DuplicateKey {
                key: entry.id.to_string(),
            });
        }
    }
    for (owner, deps) in &snapshot.dependencies {
        if !mod_ids.contains(owner) {
            return Err(ModDependencyLockPatchError::InvalidSnapshot {
                reason: format!("dependency owner `{owner}` not present in lockfile"),
            });
        }
        if deps.is_empty() {
            return Err(ModDependencyLockPatchError::InvalidSnapshot {
                reason: format!("dependency map for `{owner}` must not be empty"),
            });
        }
        for (target, dep) in deps {
            if !target.is_valid() {
                return Err(ModDependencyLockPatchError::InvalidSnapshot {
                    reason: format!("invalid dependency target id `{target}`"),
                });
            }
            ModVersionReq::parse(&dep.version_req).map_err(|err| {
                ModDependencyLockPatchError::InvalidSnapshot {
                    reason: format!(
                        "invalid version_req `{}` for `{owner}->{target}`: {err}",
                        dep.version_req
                    ),
                }
            })?;
        }
    }
    for (owner, targets) in &snapshot.conflicts {
        if !mod_ids.contains(owner) {
            return Err(ModDependencyLockPatchError::InvalidSnapshot {
                reason: format!("conflict owner `{owner}` not present in lockfile"),
            });
        }
        if targets.is_empty() {
            return Err(ModDependencyLockPatchError::InvalidSnapshot {
                reason: format!("conflict set for `{owner}` must not be empty"),
            });
        }
        for target in targets {
            if !target.is_valid() {
                return Err(ModDependencyLockPatchError::InvalidSnapshot {
                    reason: format!("invalid conflict target id `{target}`"),
                });
            }
        }
    }
    Ok(())
}

fn validate_mod_delta_structure(
    delta: &ModEntryLockDelta,
) -> Result<(), ModDependencyLockPatchError> {
    let subject = format!("mod:{}", delta.id);
    let mut prev_asset: Option<&str> = None;
    for asset in &delta.asset_deltas {
        let normalized = normalize_asset_path(&asset.virtual_path).map_err(|err| {
            ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: format!("{subject}:{}", asset.virtual_path),
                reason: err.to_string(),
            }
        })?;
        if normalized != asset.virtual_path {
            return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: format!("{subject}:{}", asset.virtual_path),
                reason: format!("expected canonical asset path `{normalized}`"),
            });
        }
        if let Some(prev) = prev_asset {
            if asset.virtual_path.as_str() == prev {
                return Err(ModDependencyLockPatchError::DuplicateKey {
                    key: format!("{subject}:{}", asset.virtual_path),
                });
            }
            if asset.virtual_path.as_str() < prev {
                return Err(ModDependencyLockPatchError::NonCanonicalOrder {
                    message: format!(
                        "asset_deltas path `{}` must be strictly greater than `{prev}`",
                        asset.virtual_path
                    ),
                });
            }
        }
        prev_asset = Some(asset.virtual_path.as_str());
        match asset.op {
            ModDependencyConstraintOpKind::Add => {
                if asset.base_asset.is_some() || asset.target_asset.is_none() {
                    return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                        subject: format!("{subject}:{}", asset.virtual_path),
                        reason: String::from(
                            "Add asset delta must have base_asset=None and target_asset=Some",
                        ),
                    });
                }
            }
            ModDependencyConstraintOpKind::Modify => {
                let (Some(base_a), Some(target_a)) = (&asset.base_asset, &asset.target_asset)
                else {
                    return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                        subject: format!("{subject}:{}", asset.virtual_path),
                        reason: String::from(
                            "Modify asset delta must include both base_asset and target_asset",
                        ),
                    });
                };
                if base_a == target_a {
                    return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                        subject: format!("{subject}:{}", asset.virtual_path),
                        reason: String::from(
                            "Modify asset delta base_asset and target_asset must differ",
                        ),
                    });
                }
            }
            ModDependencyConstraintOpKind::Remove => {
                if asset.base_asset.is_none() || asset.target_asset.is_some() {
                    return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                        subject: format!("{subject}:{}", asset.virtual_path),
                        reason: String::from(
                            "Remove asset delta must have base_asset=Some and target_asset=None",
                        ),
                    });
                }
            }
        }
    }

    let mut scratch = Vec::with_capacity(256);
    if let Some(base_e) = &delta.base_entry {
        if base_e.id != delta.id {
            return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: subject.clone(),
                reason: String::from("base_entry.id mismatches delta.id"),
            });
        }
        if base_e.compute_digest_blake3_into(&mut scratch) != base_e.mod_content_blake3 {
            return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: subject.clone(),
                reason: String::from("base_entry mod_content_blake3 digest mismatch"),
            });
        }
    }
    if let Some(target_e) = &delta.target_entry {
        if target_e.id != delta.id {
            return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: subject.clone(),
                reason: String::from("target_entry.id mismatches delta.id"),
            });
        }
        if target_e.compute_digest_blake3_into(&mut scratch) != target_e.mod_content_blake3 {
            return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                subject: subject.clone(),
                reason: String::from("target_entry mod_content_blake3 digest mismatch"),
            });
        }
    }

    match delta.op {
        ModLockPatchOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add mod delta requires base_entry=None and target_entry=Some",
                    ),
                });
            }
        }
        ModLockPatchOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove mod delta requires base_entry=Some and target_entry=None",
                    ),
                });
            }
        }
        ModLockPatchOpKind::Upgrade => {
            let (Some(base_e), Some(target_e)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Upgrade mod delta requires both base_entry and target_entry",
                    ),
                });
            };
            if target_e.version <= base_e.version {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: format!(
                        "Upgrade mod delta requires target version ({}) > base version ({})",
                        target_e.version, base_e.version
                    ),
                });
            }
        }
        ModLockPatchOpKind::Downgrade => {
            let (Some(base_e), Some(target_e)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Downgrade mod delta requires both base_entry and target_entry",
                    ),
                });
            };
            if target_e.version >= base_e.version {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: format!(
                        "Downgrade mod delta requires target version ({}) < base version ({})",
                        target_e.version, base_e.version
                    ),
                });
            }
        }
        ModLockPatchOpKind::Modify => {
            let (Some(base_e), Some(target_e)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify mod delta requires both base_entry and target_entry",
                    ),
                });
            };
            if target_e.version != base_e.version {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: format!(
                        "Modify mod delta requires equal versions (base={}, target={})",
                        base_e.version, target_e.version
                    ),
                });
            }
            if base_e == target_e {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify mod delta base_entry and target_entry must differ",
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_dependency_delta_structure(
    delta: &ModDependencyEdgeDelta,
) -> Result<(), ModDependencyLockPatchError> {
    let subject = format!("dependency:{}->{}", delta.owner_id, delta.target_id);
    if !delta.owner_id.is_valid() || !delta.target_id.is_valid() {
        return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
            subject,
            reason: String::from("invalid owner_id or target_id in dependency delta"),
        });
    }
    match delta.op {
        ModDependencyConstraintOpKind::Add => {
            if delta.base_dependency.is_some() || delta.target_dependency.is_none() {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add dependency delta requires base_dependency=None and target_dependency=Some",
                    ),
                });
            }
        }
        ModDependencyConstraintOpKind::Modify => {
            let (Some(base_d), Some(target_d)) = (&delta.base_dependency, &delta.target_dependency)
            else {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify dependency delta requires both base_dependency and target_dependency",
                    ),
                });
            };
            if base_d == target_d {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify dependency delta base_dependency and target_dependency must differ",
                    ),
                });
            }
        }
        ModDependencyConstraintOpKind::Remove => {
            if delta.base_dependency.is_none() || delta.target_dependency.is_some() {
                return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove dependency delta requires base_dependency=Some and target_dependency=None",
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_conflict_delta_structure(
    delta: &ModConflictDelta,
) -> Result<(), ModDependencyLockPatchError> {
    let subject = format!("conflict:{}->{}", delta.owner_id, delta.target_id);
    if !delta.owner_id.is_valid() || !delta.target_id.is_valid() {
        return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
            subject,
            reason: String::from("invalid owner_id or target_id in conflict delta"),
        });
    }
    if delta.op == ModDependencyConstraintOpKind::Modify {
        return Err(ModDependencyLockPatchError::InvalidDeltaEntry {
            subject,
            reason: String::from("conflict delta op must be Add or Remove"),
        });
    }
    Ok(())
}

fn compute_asset_deltas(
    base_assets: &BTreeMap<String, ModLockedAssetEntry>,
    target_assets: &BTreeMap<String, ModLockedAssetEntry>,
    assets_added: &mut usize,
    assets_modified: &mut usize,
    assets_removed: &mut usize,
) -> Vec<ModAssetFingerprintDelta> {
    let mut paths = BTreeSet::new();
    for path in base_assets.keys() {
        paths.insert(path.as_str());
    }
    for path in target_assets.keys() {
        paths.insert(path.as_str());
    }

    let mut deltas = Vec::new();
    for path in paths {
        match (base_assets.get(path), target_assets.get(path)) {
            (None, Some(target)) => {
                *assets_added += 1;
                deltas.push(ModAssetFingerprintDelta {
                    virtual_path: path.to_owned(),
                    op: ModDependencyConstraintOpKind::Add,
                    base_asset: None,
                    target_asset: Some(target.clone()),
                });
            }
            (Some(base), Some(target)) => {
                if base != target {
                    *assets_modified += 1;
                    deltas.push(ModAssetFingerprintDelta {
                        virtual_path: path.to_owned(),
                        op: ModDependencyConstraintOpKind::Modify,
                        base_asset: Some(base.clone()),
                        target_asset: Some(target.clone()),
                    });
                }
            }
            (Some(base), None) => {
                *assets_removed += 1;
                deltas.push(ModAssetFingerprintDelta {
                    virtual_path: path.to_owned(),
                    op: ModDependencyConstraintOpKind::Remove,
                    base_asset: Some(base.clone()),
                    target_asset: None,
                });
            }
            (None, None) => {}
        }
    }
    deltas
}

fn flatten_dependencies(
    deps: &BTreeMap<ModId, BTreeMap<ModId, ModDependency>>,
) -> BTreeMap<(ModId, ModId), &ModDependency> {
    let mut out = BTreeMap::new();
    for (owner, map) in deps {
        for (target, dep) in map {
            out.insert((owner.clone(), target.clone()), dep);
        }
    }
    out
}

fn flatten_conflicts(conflicts: &BTreeMap<ModId, BTreeSet<ModId>>) -> BTreeSet<(ModId, ModId)> {
    let mut out = BTreeSet::new();
    for (owner, targets) in conflicts {
        for target in targets {
            out.insert((owner.clone(), target.clone()));
        }
    }
    out
}

fn sum_lockfile_bytes(lockfile: &ModManifestLockfile) -> u64 {
    lockfile
        .mods
        .iter()
        .fold(0_u64, |acc, entry| acc.saturating_add(entry.total_bytes()))
}

fn check_payload_size(raw: &str) -> Result<(), ModDependencyLockPatchError> {
    if raw.len() > MAX_MOD_DEPENDENCY_LOCK_PATCH_BYTES {
        return Err(ModDependencyLockPatchError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_DEPENDENCY_LOCK_PATCH_BYTES,
        });
    }
    Ok(())
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push(1);
            encode_str(out, text);
        }
        None => out.push(0),
    }
}

fn encode_opt_hash32(out: &mut Vec<u8>, value: Option<&[u8; 32]>) {
    match value {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

fn encode_semver(out: &mut Vec<u8>, version: &ModSemVer) {
    encode_u32(out, version.major);
    encode_u32(out, version.minor);
    encode_u32(out, version.patch);
    encode_opt_str(out, version.pre.as_deref());
}

fn encode_load_order(out: &mut Vec<u8>, order: ModLoadOrder) {
    match order {
        ModLoadOrder::LoadAfter => out.push(1),
        ModLoadOrder::LoadBefore => out.push(2),
    }
}

fn encode_mod_dependency(out: &mut Vec<u8>, dep: &ModDependency) {
    encode_str(out, &dep.version_req);
    out.push(u8::from(dep.optional));
    encode_load_order(out, dep.order);
}

fn encode_opt_mod_dependency(out: &mut Vec<u8>, dep: Option<&ModDependency>) {
    match dep {
        Some(v) => {
            out.push(1);
            encode_mod_dependency(out, v);
        }
        None => out.push(0),
    }
}

fn encode_asset_entry(out: &mut Vec<u8>, asset: &ModLockedAssetEntry) {
    encode_str(out, &asset.virtual_path);
    encode_u64(out, asset.byte_len);
    out.extend_from_slice(&asset.content_blake3);
}

fn encode_opt_asset_entry(out: &mut Vec<u8>, asset: Option<&ModLockedAssetEntry>) {
    match asset {
        Some(v) => {
            out.push(1);
            encode_asset_entry(out, v);
        }
        None => out.push(0),
    }
}

fn encode_locked_mod(out: &mut Vec<u8>, entry: &ModLockedModEntry) {
    encode_len(out, entry.load_order);
    encode_str(out, entry.id.as_str());
    encode_semver(out, &entry.version);
    encode_opt_hash32(out, entry.manifest_blake3.as_ref());
    encode_len(out, entry.assets.len());
    for (path, asset) in &entry.assets {
        encode_str(out, path);
        encode_asset_entry(out, asset);
    }
    out.extend_from_slice(&entry.mod_content_blake3);
}

fn encode_opt_locked_mod(out: &mut Vec<u8>, entry: Option<&ModLockedModEntry>) {
    match entry {
        Some(v) => {
            out.push(1);
            encode_locked_mod(out, v);
        }
        None => out.push(0),
    }
}

fn encode_patch_stats(out: &mut Vec<u8>, stats: &ModDependencyLockPatchStats) {
    encode_len(out, stats.mods_added);
    encode_len(out, stats.mods_upgraded);
    encode_len(out, stats.mods_downgraded);
    encode_len(out, stats.mods_modified);
    encode_len(out, stats.mods_removed);
    encode_len(out, stats.mods_unchanged);
    encode_len(out, stats.dependencies_added);
    encode_len(out, stats.dependencies_modified);
    encode_len(out, stats.dependencies_removed);
    encode_len(out, stats.dependencies_unchanged);
    encode_len(out, stats.conflicts_added);
    encode_len(out, stats.conflicts_removed);
    encode_len(out, stats.conflicts_unchanged);
    encode_len(out, stats.assets_added);
    encode_len(out, stats.assets_modified);
    encode_len(out, stats.assets_removed);
    encode_u64(out, stats.base_total_bytes);
    encode_u64(out, stats.target_total_bytes);
    encode_u64(out, stats.patch_payload_bytes);
    encode_i64(out, stats.net_byte_delta);
}

fn encode_canonical_ron_into<T: Serialize>(value: &T, out: &mut String) -> Result<(), AssetError> {
    out.clear();
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n");
    let raw = ron::ser::to_string_pretty(value, config).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn format_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got {} bytes",
            value.len()
        ));
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character `{}`",
            byte as char
        )),
    }
}

struct JsonWriter<'a> {
    buf: &'a mut String,
    pretty: bool,
    depth: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(buf: &'a mut String, pretty: bool) -> Self {
        Self {
            buf,
            pretty,
            depth: 0,
        }
    }

    fn finish_lf(self) {
        self.buf.push('\n');
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.depth += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.depth += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn field(&mut self, key: &str, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
        self.write_str(key);
        self.buf.push(':');
        if self.pretty {
            self.buf.push(' ');
        }
    }

    fn array_item(&mut self, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
    }

    fn write_bool(&mut self, value: bool) {
        if value {
            self.buf.push_str("true");
        } else {
            self.buf.push_str("false");
        }
    }

    fn write_str(&mut self, text: &str) {
        self.buf.push('"');
        for ch in text.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.write_str(text),
            None => self.buf.push_str("null"),
        }
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.buf.push('"');
        encode_lower_hex_into(bytes, self.buf);
        self.buf.push('"');
    }

    fn write_opt_hex32(&mut self, bytes: Option<&[u8; 32]>) {
        match bytes {
            Some(digest) => self.write_hex32(digest),
            None => self.buf.push_str("null"),
        }
    }
}

fn load_order_str(order: ModLoadOrder) -> &'static str {
    match order {
        ModLoadOrder::LoadAfter => "LoadAfter",
        ModLoadOrder::LoadBefore => "LoadBefore",
    }
}

fn parse_load_order_str(raw: &str) -> Result<ModLoadOrder, String> {
    match raw {
        "LoadAfter" => Ok(ModLoadOrder::LoadAfter),
        "LoadBefore" => Ok(ModLoadOrder::LoadBefore),
        other => Err(format!("unknown ModLoadOrder `{other}`")),
    }
}

fn write_asset_entry_json(writer: &mut JsonWriter<'_>, asset: &ModLockedAssetEntry) {
    writer.begin_object();
    writer.field("virtual_path", true);
    writer.write_str(&asset.virtual_path);
    writer.field("byte_len", false);
    writer.write_u64(asset.byte_len);
    writer.field("content_blake3", false);
    writer.write_hex32(&asset.content_blake3);
    writer.end_object(false);
}

fn write_locked_mod_json(writer: &mut JsonWriter<'_>, entry: &ModLockedModEntry) {
    writer.begin_object();
    writer.field("load_order", true);
    writer.write_usize(entry.load_order);
    writer.field("id", false);
    writer.write_str(entry.id.as_str());
    writer.field("version", false);
    let ver = entry.version.to_string();
    writer.write_str(&ver);
    writer.field("manifest_blake3", false);
    writer.write_opt_hex32(entry.manifest_blake3.as_ref());
    writer.field("assets", false);
    writer.begin_array();
    for (idx, asset) in entry.assets.values().enumerate() {
        writer.array_item(idx == 0);
        write_asset_entry_json(writer, asset);
    }
    writer.end_array(entry.assets.is_empty());
    writer.field("mod_content_blake3", false);
    writer.write_hex32(&entry.mod_content_blake3);
    writer.end_object(false);
}

fn write_lockfile_json(writer: &mut JsonWriter<'_>, lockfile: &ModManifestLockfile) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(lockfile.schema_version);
    writer.field("mods", false);
    writer.begin_array();
    for (idx, entry) in lockfile.mods.iter().enumerate() {
        writer.array_item(idx == 0);
        write_locked_mod_json(writer, entry);
    }
    writer.end_array(lockfile.mods.is_empty());
    writer.field("lockfile_digest_blake3", false);
    writer.write_hex32(&lockfile.lockfile_digest_blake3);
    writer.end_object(false);
}

fn write_mod_dependency_json(writer: &mut JsonWriter<'_>, dep: &ModDependency) {
    writer.begin_object();
    writer.field("version_req", true);
    writer.write_str(&dep.version_req);
    writer.field("optional", false);
    writer.write_bool(dep.optional);
    writer.field("order", false);
    writer.write_str(load_order_str(dep.order));
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &ModDependencyLockSnapshot) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(snapshot.schema_version);
    writer.field("lockfile", false);
    write_lockfile_json(writer, &snapshot.lockfile);

    writer.field("dependencies", false);
    writer.begin_object();
    for (idx, (owner, deps)) in snapshot.dependencies.iter().enumerate() {
        writer.field(owner.as_str(), idx == 0);
        writer.begin_object();
        for (d_idx, (target, dep)) in deps.iter().enumerate() {
            writer.field(target.as_str(), d_idx == 0);
            write_mod_dependency_json(writer, dep);
        }
        writer.end_object(deps.is_empty());
    }
    writer.end_object(snapshot.dependencies.is_empty());

    writer.field("conflicts", false);
    writer.begin_object();
    for (idx, (owner, targets)) in snapshot.conflicts.iter().enumerate() {
        writer.field(owner.as_str(), idx == 0);
        writer.begin_array();
        for (t_idx, target) in targets.iter().enumerate() {
            writer.array_item(t_idx == 0);
            writer.write_str(target.as_str());
        }
        writer.end_array(targets.is_empty());
    }
    writer.end_object(snapshot.conflicts.is_empty());

    writer.field("snapshot_digest_blake3", false);
    writer.write_hex32(&snapshot.snapshot_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModDependencyLockPatchStats) {
    writer.begin_object();
    writer.field("mods_added", true);
    writer.write_usize(stats.mods_added);
    writer.field("mods_upgraded", false);
    writer.write_usize(stats.mods_upgraded);
    writer.field("mods_downgraded", false);
    writer.write_usize(stats.mods_downgraded);
    writer.field("mods_modified", false);
    writer.write_usize(stats.mods_modified);
    writer.field("mods_removed", false);
    writer.write_usize(stats.mods_removed);
    writer.field("mods_unchanged", false);
    writer.write_usize(stats.mods_unchanged);
    writer.field("dependencies_added", false);
    writer.write_usize(stats.dependencies_added);
    writer.field("dependencies_modified", false);
    writer.write_usize(stats.dependencies_modified);
    writer.field("dependencies_removed", false);
    writer.write_usize(stats.dependencies_removed);
    writer.field("dependencies_unchanged", false);
    writer.write_usize(stats.dependencies_unchanged);
    writer.field("conflicts_added", false);
    writer.write_usize(stats.conflicts_added);
    writer.field("conflicts_removed", false);
    writer.write_usize(stats.conflicts_removed);
    writer.field("conflicts_unchanged", false);
    writer.write_usize(stats.conflicts_unchanged);
    writer.field("assets_added", false);
    writer.write_usize(stats.assets_added);
    writer.field("assets_modified", false);
    writer.write_usize(stats.assets_modified);
    writer.field("assets_removed", false);
    writer.write_usize(stats.assets_removed);
    writer.field("base_total_bytes", false);
    writer.write_u64(stats.base_total_bytes);
    writer.field("target_total_bytes", false);
    writer.write_u64(stats.target_total_bytes);
    writer.field("patch_payload_bytes", false);
    writer.write_u64(stats.patch_payload_bytes);
    writer.field("net_byte_delta", false);
    writer.write_i64(stats.net_byte_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &ModDependencyLockPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_lockfile_digest_blake3", false);
    writer.write_hex32(&patch.base_lockfile_digest_blake3);
    writer.field("target_lockfile_digest_blake3", false);
    writer.write_hex32(&patch.target_lockfile_digest_blake3);
    writer.field("base_snapshot_digest_blake3", false);
    writer.write_hex32(&patch.base_snapshot_digest_blake3);
    writer.field("target_snapshot_digest_blake3", false);
    writer.write_hex32(&patch.target_snapshot_digest_blake3);

    writer.field("mod_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.mod_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("id", true);
        writer.write_str(delta.id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_locked_mod_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_locked_mod_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("asset_deltas", false);
        writer.begin_array();
        for (a_idx, asset) in delta.asset_deltas.iter().enumerate() {
            writer.array_item(a_idx == 0);
            writer.begin_object();
            writer.field("virtual_path", true);
            writer.write_str(&asset.virtual_path);
            writer.field("op", false);
            writer.write_str(asset.op.as_str());
            writer.field("base_asset", false);
            match &asset.base_asset {
                Some(entry) => write_asset_entry_json(writer, entry),
                None => writer.buf.push_str("null"),
            }
            writer.field("target_asset", false);
            match &asset.target_asset {
                Some(entry) => write_asset_entry_json(writer, entry),
                None => writer.buf.push_str("null"),
            }
            writer.end_object(false);
        }
        writer.end_array(delta.asset_deltas.is_empty());
        writer.end_object(false);
    }
    writer.end_array(patch.mod_deltas.is_empty());

    writer.field("dependency_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.dependency_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("owner_id", true);
        writer.write_str(delta.owner_id.as_str());
        writer.field("target_id", false);
        writer.write_str(delta.target_id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_dependency", false);
        match &delta.base_dependency {
            Some(dep) => write_mod_dependency_json(writer, dep),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_dependency", false);
        match &delta.target_dependency {
            Some(dep) => write_mod_dependency_json(writer, dep),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.dependency_deltas.is_empty());

    writer.field("conflict_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.conflict_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("owner_id", true);
        writer.write_str(delta.owner_id.as_str());
        writer.field("target_id", false);
        writer.write_str(delta.target_id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.end_object(false);
    }
    writer.end_array(patch.conflict_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_preflight_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModDependencyLockPreflightReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("passed", false);
    writer.write_bool(report.passed);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("observed_base_snapshot_digest_blake3", false);
    writer.write_hex32(&report.observed_base_snapshot_digest_blake3);
    writer.field("simulated_target_snapshot_digest_blake3", false);
    writer.write_opt_hex32(report.simulated_target_snapshot_digest_blake3.as_ref());

    writer.field("simulated_load_order", false);
    writer.begin_array();
    for (idx, id) in report.simulated_load_order.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(id.as_str());
    }
    writer.end_array(report.simulated_load_order.is_empty());

    writer.field("summary", false);
    writer.begin_object();
    writer.field("info_count", true);
    writer.write_usize(report.summary.info_count);
    writer.field("warning_count", false);
    writer.write_usize(report.summary.warning_count);
    writer.field("error_count", false);
    writer.write_usize(report.summary.error_count);
    writer.end_object(false);

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("severity", true);
        writer.write_str(diag.severity.as_str());
        writer.field("code", false);
        writer.write_str(diag.code.as_str());
        writer.field("mod_id", false);
        writer.write_opt_str(diag.mod_id.as_ref().map(ModId::as_str));
        writer.field("related_mod_id", false);
        writer.write_opt_str(diag.related_mod_id.as_ref().map(ModId::as_str));
        writer.field("cycle_path", false);
        writer.begin_array();
        for (c_idx, node) in diag.cycle_path.iter().enumerate() {
            writer.array_item(c_idx == 0);
            writer.write_str(node.as_str());
        }
        writer.end_array(diag.cycle_path.is_empty());
        writer.field("subject", false);
        writer.write_str(&diag.subject);
        writer.field("detail", false);
        writer.write_str(&diag.detail);
        writer.end_object(false);
    }
    writer.end_array(report.diagnostics.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &ModDependencyLockRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_snapshot_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_snapshot_digest_blake3);
    writer.field("post_apply_snapshot_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_snapshot_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` at byte {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| String::from("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control character at byte {}", self.pos));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| String::from("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex escape `{slice}`"))
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| format!("integer out of range `{slice}`"))?;
        Ok(JsonValue::Int(num))
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
    }
    Ok(value)
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("expected JSON object for {context}")),
    }
}

fn check_allowed_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in {context}"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing field `{key}` in {context}"))
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, String> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!("expected bool for `{field}`")),
    }
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected string for `{field}`")),
    }
}

fn expect_opt_mod_id(value: &JsonValue, field: &str) -> Result<Option<ModId>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => ModId::parse(expect_str(other, field)?).map(Some),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, String> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("invalid u32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, String> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("invalid u64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_i64(value: &JsonValue, field: &str) -> Result<i64, String> {
    match value {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("invalid i64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_usize(value: &JsonValue, field: &str) -> Result<usize, String> {
    match value {
        JsonValue::Int(n) => {
            usize::try_from(*n).map_err(|_| format!("invalid usize for `{field}`"))
        }
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_hash32(value: &JsonValue, field: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_32(expect_str(value, field)?)
}

fn expect_opt_hash32(value: &JsonValue, field: &str) -> Result<Option<[u8; 32]>, String> {
    match value {
        JsonValue::Null => Ok(None),
        other => expect_hash32(other, field).map(Some),
    }
}

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_asset_entry_json(value: &JsonValue) -> Result<ModLockedAssetEntry, String> {
    let obj = expect_object(value, "ModLockedAssetEntry")?;
    check_allowed_fields(
        obj,
        &["virtual_path", "byte_len", "content_blake3"],
        "ModLockedAssetEntry",
    )?;
    Ok(ModLockedAssetEntry {
        virtual_path: expect_str(
            req_field(obj, "virtual_path", "ModLockedAssetEntry")?,
            "virtual_path",
        )?
        .to_owned(),
        byte_len: expect_u64(
            req_field(obj, "byte_len", "ModLockedAssetEntry")?,
            "byte_len",
        )?,
        content_blake3: expect_hash32(
            req_field(obj, "content_blake3", "ModLockedAssetEntry")?,
            "content_blake3",
        )?,
    })
}

fn decode_locked_mod_json(value: &JsonValue) -> Result<ModLockedModEntry, String> {
    let obj = expect_object(value, "ModLockedModEntry")?;
    check_allowed_fields(
        obj,
        &[
            "load_order",
            "id",
            "version",
            "manifest_blake3",
            "assets",
            "mod_content_blake3",
        ],
        "ModLockedModEntry",
    )?;
    let load_order = expect_usize(
        req_field(obj, "load_order", "ModLockedModEntry")?,
        "load_order",
    )?;
    let id = ModId::parse(expect_str(
        req_field(obj, "id", "ModLockedModEntry")?,
        "id",
    )?)?;
    let version = ModSemVer::parse(expect_str(
        req_field(obj, "version", "ModLockedModEntry")?,
        "version",
    )?)?;
    let manifest_blake3 = expect_opt_hash32(
        req_field(obj, "manifest_blake3", "ModLockedModEntry")?,
        "manifest_blake3",
    )?;
    let raw_assets = expect_array(req_field(obj, "assets", "ModLockedModEntry")?, "assets")?;
    let mut assets = BTreeMap::new();
    for item in raw_assets {
        let asset = decode_asset_entry_json(item)?;
        if assets.insert(asset.virtual_path.clone(), asset).is_some() {
            return Err(String::from("duplicate asset virtual_path in locked mod"));
        }
    }
    let mod_content_blake3 = expect_hash32(
        req_field(obj, "mod_content_blake3", "ModLockedModEntry")?,
        "mod_content_blake3",
    )?;
    Ok(ModLockedModEntry {
        load_order,
        id,
        version,
        manifest_blake3,
        assets,
        mod_content_blake3,
    })
}

fn decode_lockfile_json(value: &JsonValue) -> Result<ModManifestLockfile, String> {
    let obj = expect_object(value, "ModManifestLockfile")?;
    check_allowed_fields(
        obj,
        &["schema_version", "mods", "lockfile_digest_blake3"],
        "ModManifestLockfile",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModManifestLockfile")?,
        "schema_version",
    )?;
    let raw_mods = expect_array(req_field(obj, "mods", "ModManifestLockfile")?, "mods")?;
    let mut mods = Vec::with_capacity(raw_mods.len());
    for item in raw_mods {
        mods.push(decode_locked_mod_json(item)?);
    }
    let lockfile_digest_blake3 = expect_hash32(
        req_field(obj, "lockfile_digest_blake3", "ModManifestLockfile")?,
        "lockfile_digest_blake3",
    )?;
    Ok(ModManifestLockfile {
        schema_version,
        mods,
        lockfile_digest_blake3,
    })
}

fn decode_mod_dependency_json(value: &JsonValue) -> Result<ModDependency, String> {
    let obj = expect_object(value, "ModDependency")?;
    check_allowed_fields(obj, &["version_req", "optional", "order"], "ModDependency")?;
    Ok(ModDependency {
        version_req: expect_str(
            req_field(obj, "version_req", "ModDependency")?,
            "version_req",
        )?
        .to_owned(),
        optional: expect_bool(req_field(obj, "optional", "ModDependency")?, "optional")?,
        order: parse_load_order_str(expect_str(
            req_field(obj, "order", "ModDependency")?,
            "order",
        )?)?,
    })
}

fn decode_snapshot_json(value: &JsonValue) -> Result<ModDependencyLockSnapshot, String> {
    let obj = expect_object(value, "ModDependencyLockSnapshot")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "lockfile",
            "dependencies",
            "conflicts",
            "snapshot_digest_blake3",
        ],
        "ModDependencyLockSnapshot",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModDependencyLockSnapshot")?,
        "schema_version",
    )?;
    let lockfile = decode_lockfile_json(req_field(obj, "lockfile", "ModDependencyLockSnapshot")?)?;

    let raw_deps = expect_object(
        req_field(obj, "dependencies", "ModDependencyLockSnapshot")?,
        "dependencies",
    )?;
    let mut dependencies = BTreeMap::new();
    for (owner_str, deps_val) in raw_deps {
        let owner_id = ModId::parse(owner_str.clone())?;
        let dep_obj = expect_object(deps_val, "mod_dependencies")?;
        let mut inner = BTreeMap::new();
        for (target_str, dep_val) in dep_obj {
            let target_id = ModId::parse(target_str.clone())?;
            inner.insert(target_id, decode_mod_dependency_json(dep_val)?);
        }
        dependencies.insert(owner_id, inner);
    }

    let raw_conflicts = expect_object(
        req_field(obj, "conflicts", "ModDependencyLockSnapshot")?,
        "conflicts",
    )?;
    let mut conflicts = BTreeMap::new();
    for (owner_str, list_val) in raw_conflicts {
        let owner_id = ModId::parse(owner_str.clone())?;
        let arr = expect_array(list_val, "conflicts_list")?;
        let mut set = BTreeSet::new();
        for item in arr {
            set.insert(ModId::parse(expect_str(item, "conflict_target")?)?);
        }
        conflicts.insert(owner_id, set);
    }

    let snapshot_digest_blake3 = expect_hash32(
        req_field(obj, "snapshot_digest_blake3", "ModDependencyLockSnapshot")?,
        "snapshot_digest_blake3",
    )?;
    Ok(ModDependencyLockSnapshot {
        schema_version,
        lockfile,
        dependencies,
        conflicts,
        snapshot_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModDependencyLockPatchStats, String> {
    let obj = expect_object(value, "ModDependencyLockPatchStats")?;
    check_allowed_fields(
        obj,
        &[
            "mods_added",
            "mods_upgraded",
            "mods_downgraded",
            "mods_modified",
            "mods_removed",
            "mods_unchanged",
            "dependencies_added",
            "dependencies_modified",
            "dependencies_removed",
            "dependencies_unchanged",
            "conflicts_added",
            "conflicts_removed",
            "conflicts_unchanged",
            "assets_added",
            "assets_modified",
            "assets_removed",
            "base_total_bytes",
            "target_total_bytes",
            "patch_payload_bytes",
            "net_byte_delta",
        ],
        "ModDependencyLockPatchStats",
    )?;
    Ok(ModDependencyLockPatchStats {
        mods_added: expect_usize(
            req_field(obj, "mods_added", "ModDependencyLockPatchStats")?,
            "mods_added",
        )?,
        mods_upgraded: expect_usize(
            req_field(obj, "mods_upgraded", "ModDependencyLockPatchStats")?,
            "mods_upgraded",
        )?,
        mods_downgraded: expect_usize(
            req_field(obj, "mods_downgraded", "ModDependencyLockPatchStats")?,
            "mods_downgraded",
        )?,
        mods_modified: expect_usize(
            req_field(obj, "mods_modified", "ModDependencyLockPatchStats")?,
            "mods_modified",
        )?,
        mods_removed: expect_usize(
            req_field(obj, "mods_removed", "ModDependencyLockPatchStats")?,
            "mods_removed",
        )?,
        mods_unchanged: expect_usize(
            req_field(obj, "mods_unchanged", "ModDependencyLockPatchStats")?,
            "mods_unchanged",
        )?,
        dependencies_added: expect_usize(
            req_field(obj, "dependencies_added", "ModDependencyLockPatchStats")?,
            "dependencies_added",
        )?,
        dependencies_modified: expect_usize(
            req_field(obj, "dependencies_modified", "ModDependencyLockPatchStats")?,
            "dependencies_modified",
        )?,
        dependencies_removed: expect_usize(
            req_field(obj, "dependencies_removed", "ModDependencyLockPatchStats")?,
            "dependencies_removed",
        )?,
        dependencies_unchanged: expect_usize(
            req_field(obj, "dependencies_unchanged", "ModDependencyLockPatchStats")?,
            "dependencies_unchanged",
        )?,
        conflicts_added: expect_usize(
            req_field(obj, "conflicts_added", "ModDependencyLockPatchStats")?,
            "conflicts_added",
        )?,
        conflicts_removed: expect_usize(
            req_field(obj, "conflicts_removed", "ModDependencyLockPatchStats")?,
            "conflicts_removed",
        )?,
        conflicts_unchanged: expect_usize(
            req_field(obj, "conflicts_unchanged", "ModDependencyLockPatchStats")?,
            "conflicts_unchanged",
        )?,
        assets_added: expect_usize(
            req_field(obj, "assets_added", "ModDependencyLockPatchStats")?,
            "assets_added",
        )?,
        assets_modified: expect_usize(
            req_field(obj, "assets_modified", "ModDependencyLockPatchStats")?,
            "assets_modified",
        )?,
        assets_removed: expect_usize(
            req_field(obj, "assets_removed", "ModDependencyLockPatchStats")?,
            "assets_removed",
        )?,
        base_total_bytes: expect_u64(
            req_field(obj, "base_total_bytes", "ModDependencyLockPatchStats")?,
            "base_total_bytes",
        )?,
        target_total_bytes: expect_u64(
            req_field(obj, "target_total_bytes", "ModDependencyLockPatchStats")?,
            "target_total_bytes",
        )?,
        patch_payload_bytes: expect_u64(
            req_field(obj, "patch_payload_bytes", "ModDependencyLockPatchStats")?,
            "patch_payload_bytes",
        )?,
        net_byte_delta: expect_i64(
            req_field(obj, "net_byte_delta", "ModDependencyLockPatchStats")?,
            "net_byte_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModDependencyLockPatch, String> {
    let obj = expect_object(value, "ModDependencyLockPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_lockfile_digest_blake3",
            "target_lockfile_digest_blake3",
            "base_snapshot_digest_blake3",
            "target_snapshot_digest_blake3",
            "mod_deltas",
            "dependency_deltas",
            "conflict_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "ModDependencyLockPatch",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModDependencyLockPatch")?,
        "schema_version",
    )?;
    let logical_patch_version = expect_u64(
        req_field(obj, "logical_patch_version", "ModDependencyLockPatch")?,
        "logical_patch_version",
    )?;
    let base_lockfile_digest_blake3 = expect_hash32(
        req_field(obj, "base_lockfile_digest_blake3", "ModDependencyLockPatch")?,
        "base_lockfile_digest_blake3",
    )?;
    let target_lockfile_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "target_lockfile_digest_blake3",
            "ModDependencyLockPatch",
        )?,
        "target_lockfile_digest_blake3",
    )?;
    let base_snapshot_digest_blake3 = expect_hash32(
        req_field(obj, "base_snapshot_digest_blake3", "ModDependencyLockPatch")?,
        "base_snapshot_digest_blake3",
    )?;
    let target_snapshot_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "target_snapshot_digest_blake3",
            "ModDependencyLockPatch",
        )?,
        "target_snapshot_digest_blake3",
    )?;

    let raw_mods = expect_array(
        req_field(obj, "mod_deltas", "ModDependencyLockPatch")?,
        "mod_deltas",
    )?;
    let mut mod_deltas = Vec::with_capacity(raw_mods.len());
    for item in raw_mods {
        let m_obj = expect_object(item, "ModEntryLockDelta")?;
        check_allowed_fields(
            m_obj,
            &["id", "op", "base_entry", "target_entry", "asset_deltas"],
            "ModEntryLockDelta",
        )?;
        let id = ModId::parse(expect_str(
            req_field(m_obj, "id", "ModEntryLockDelta")?,
            "id",
        )?)?;
        let op = ModLockPatchOpKind::parse_str(expect_str(
            req_field(m_obj, "op", "ModEntryLockDelta")?,
            "op",
        )?)?;
        let base_entry = match req_field(m_obj, "base_entry", "ModEntryLockDelta")? {
            JsonValue::Null => None,
            val => Some(decode_locked_mod_json(val)?),
        };
        let target_entry = match req_field(m_obj, "target_entry", "ModEntryLockDelta")? {
            JsonValue::Null => None,
            val => Some(decode_locked_mod_json(val)?),
        };
        let raw_assets = expect_array(
            req_field(m_obj, "asset_deltas", "ModEntryLockDelta")?,
            "asset_deltas",
        )?;
        let mut asset_deltas = Vec::with_capacity(raw_assets.len());
        for a_item in raw_assets {
            let a_obj = expect_object(a_item, "ModAssetFingerprintDelta")?;
            check_allowed_fields(
                a_obj,
                &["virtual_path", "op", "base_asset", "target_asset"],
                "ModAssetFingerprintDelta",
            )?;
            let virtual_path = expect_str(
                req_field(a_obj, "virtual_path", "ModAssetFingerprintDelta")?,
                "virtual_path",
            )?
            .to_owned();
            let a_op = ModDependencyConstraintOpKind::parse_str(expect_str(
                req_field(a_obj, "op", "ModAssetFingerprintDelta")?,
                "op",
            )?)?;
            let base_asset = match req_field(a_obj, "base_asset", "ModAssetFingerprintDelta")? {
                JsonValue::Null => None,
                val => Some(decode_asset_entry_json(val)?),
            };
            let target_asset = match req_field(a_obj, "target_asset", "ModAssetFingerprintDelta")? {
                JsonValue::Null => None,
                val => Some(decode_asset_entry_json(val)?),
            };
            asset_deltas.push(ModAssetFingerprintDelta {
                virtual_path,
                op: a_op,
                base_asset,
                target_asset,
            });
        }
        mod_deltas.push(ModEntryLockDelta {
            id,
            op,
            base_entry,
            target_entry,
            asset_deltas,
        });
    }

    let raw_deps = expect_array(
        req_field(obj, "dependency_deltas", "ModDependencyLockPatch")?,
        "dependency_deltas",
    )?;
    let mut dependency_deltas = Vec::with_capacity(raw_deps.len());
    for item in raw_deps {
        let d_obj = expect_object(item, "ModDependencyEdgeDelta")?;
        check_allowed_fields(
            d_obj,
            &[
                "owner_id",
                "target_id",
                "op",
                "base_dependency",
                "target_dependency",
            ],
            "ModDependencyEdgeDelta",
        )?;
        let owner_id = ModId::parse(expect_str(
            req_field(d_obj, "owner_id", "ModDependencyEdgeDelta")?,
            "owner_id",
        )?)?;
        let target_id = ModId::parse(expect_str(
            req_field(d_obj, "target_id", "ModDependencyEdgeDelta")?,
            "target_id",
        )?)?;
        let op = ModDependencyConstraintOpKind::parse_str(expect_str(
            req_field(d_obj, "op", "ModDependencyEdgeDelta")?,
            "op",
        )?)?;
        let base_dependency = match req_field(d_obj, "base_dependency", "ModDependencyEdgeDelta")? {
            JsonValue::Null => None,
            val => Some(decode_mod_dependency_json(val)?),
        };
        let target_dependency =
            match req_field(d_obj, "target_dependency", "ModDependencyEdgeDelta")? {
                JsonValue::Null => None,
                val => Some(decode_mod_dependency_json(val)?),
            };
        dependency_deltas.push(ModDependencyEdgeDelta {
            owner_id,
            target_id,
            op,
            base_dependency,
            target_dependency,
        });
    }

    let raw_conflicts = expect_array(
        req_field(obj, "conflict_deltas", "ModDependencyLockPatch")?,
        "conflict_deltas",
    )?;
    let mut conflict_deltas = Vec::with_capacity(raw_conflicts.len());
    for item in raw_conflicts {
        let c_obj = expect_object(item, "ModConflictDelta")?;
        check_allowed_fields(c_obj, &["owner_id", "target_id", "op"], "ModConflictDelta")?;
        conflict_deltas.push(ModConflictDelta {
            owner_id: ModId::parse(expect_str(
                req_field(c_obj, "owner_id", "ModConflictDelta")?,
                "owner_id",
            )?)?,
            target_id: ModId::parse(expect_str(
                req_field(c_obj, "target_id", "ModConflictDelta")?,
                "target_id",
            )?)?,
            op: ModDependencyConstraintOpKind::parse_str(expect_str(
                req_field(c_obj, "op", "ModConflictDelta")?,
                "op",
            )?)?,
        });
    }

    let stats = decode_stats_json(req_field(obj, "stats", "ModDependencyLockPatch")?)?;
    let patch_digest_blake3 = expect_hash32(
        req_field(obj, "patch_digest_blake3", "ModDependencyLockPatch")?,
        "patch_digest_blake3",
    )?;
    Ok(ModDependencyLockPatch {
        schema_version,
        logical_patch_version,
        base_lockfile_digest_blake3,
        target_lockfile_digest_blake3,
        base_snapshot_digest_blake3,
        target_snapshot_digest_blake3,
        mod_deltas,
        dependency_deltas,
        conflict_deltas,
        stats,
        patch_digest_blake3,
    })
}

fn decode_preflight_report_json(
    value: &JsonValue,
) -> Result<ModDependencyLockPreflightReport, String> {
    let obj = expect_object(value, "ModDependencyLockPreflightReport")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "passed",
            "patch_digest_blake3",
            "observed_base_snapshot_digest_blake3",
            "simulated_target_snapshot_digest_blake3",
            "simulated_load_order",
            "summary",
            "diagnostics",
            "report_digest_blake3",
        ],
        "ModDependencyLockPreflightReport",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModDependencyLockPreflightReport")?,
        "schema_version",
    )?;
    let logical_patch_version = expect_u64(
        req_field(
            obj,
            "logical_patch_version",
            "ModDependencyLockPreflightReport",
        )?,
        "logical_patch_version",
    )?;
    let passed = expect_bool(
        req_field(obj, "passed", "ModDependencyLockPreflightReport")?,
        "passed",
    )?;
    let patch_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "patch_digest_blake3",
            "ModDependencyLockPreflightReport",
        )?,
        "patch_digest_blake3",
    )?;
    let observed_base_snapshot_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "observed_base_snapshot_digest_blake3",
            "ModDependencyLockPreflightReport",
        )?,
        "observed_base_snapshot_digest_blake3",
    )?;
    let simulated_target_snapshot_digest_blake3 = expect_opt_hash32(
        req_field(
            obj,
            "simulated_target_snapshot_digest_blake3",
            "ModDependencyLockPreflightReport",
        )?,
        "simulated_target_snapshot_digest_blake3",
    )?;

    let raw_order = expect_array(
        req_field(
            obj,
            "simulated_load_order",
            "ModDependencyLockPreflightReport",
        )?,
        "simulated_load_order",
    )?;
    let mut simulated_load_order = Vec::with_capacity(raw_order.len());
    for item in raw_order {
        simulated_load_order.push(ModId::parse(expect_str(item, "mod_id")?)?);
    }

    let sum_obj = expect_object(
        req_field(obj, "summary", "ModDependencyLockPreflightReport")?,
        "ModLockPatchDiagnosticSummary",
    )?;
    check_allowed_fields(
        sum_obj,
        &["info_count", "warning_count", "error_count"],
        "ModLockPatchDiagnosticSummary",
    )?;
    let summary = ModLockPatchDiagnosticSummary {
        info_count: expect_usize(
            req_field(sum_obj, "info_count", "ModLockPatchDiagnosticSummary")?,
            "info_count",
        )?,
        warning_count: expect_usize(
            req_field(sum_obj, "warning_count", "ModLockPatchDiagnosticSummary")?,
            "warning_count",
        )?,
        error_count: expect_usize(
            req_field(sum_obj, "error_count", "ModLockPatchDiagnosticSummary")?,
            "error_count",
        )?,
    };

    let raw_diags = expect_array(
        req_field(obj, "diagnostics", "ModDependencyLockPreflightReport")?,
        "diagnostics",
    )?;
    let mut diagnostics = Vec::with_capacity(raw_diags.len());
    for item in raw_diags {
        let d_obj = expect_object(item, "ModLockPatchDiagnostic")?;
        check_allowed_fields(
            d_obj,
            &[
                "severity",
                "code",
                "mod_id",
                "related_mod_id",
                "cycle_path",
                "subject",
                "detail",
            ],
            "ModLockPatchDiagnostic",
        )?;
        let raw_cycle = expect_array(
            req_field(d_obj, "cycle_path", "ModLockPatchDiagnostic")?,
            "cycle_path",
        )?;
        let mut cycle_path = Vec::with_capacity(raw_cycle.len());
        for node in raw_cycle {
            cycle_path.push(ModId::parse(expect_str(node, "cycle_node")?)?);
        }
        diagnostics.push(ModLockPatchDiagnostic {
            severity: ModLockPatchDiagnosticSeverity::parse_str(expect_str(
                req_field(d_obj, "severity", "ModLockPatchDiagnostic")?,
                "severity",
            )?)?,
            code: ModLockPatchDiagnosticCode::parse_str(expect_str(
                req_field(d_obj, "code", "ModLockPatchDiagnostic")?,
                "code",
            )?)?,
            mod_id: expect_opt_mod_id(
                req_field(d_obj, "mod_id", "ModLockPatchDiagnostic")?,
                "mod_id",
            )?,
            related_mod_id: expect_opt_mod_id(
                req_field(d_obj, "related_mod_id", "ModLockPatchDiagnostic")?,
                "related_mod_id",
            )?,
            cycle_path,
            subject: expect_str(
                req_field(d_obj, "subject", "ModLockPatchDiagnostic")?,
                "subject",
            )?
            .to_owned(),
            detail: expect_str(
                req_field(d_obj, "detail", "ModLockPatchDiagnostic")?,
                "detail",
            )?
            .to_owned(),
        });
    }

    let report_digest_blake3 = expect_hash32(
        req_field(
            obj,
            "report_digest_blake3",
            "ModDependencyLockPreflightReport",
        )?,
        "report_digest_blake3",
    )?;
    Ok(ModDependencyLockPreflightReport {
        schema_version,
        logical_patch_version,
        passed,
        patch_digest_blake3,
        observed_base_snapshot_digest_blake3,
        simulated_target_snapshot_digest_blake3,
        simulated_load_order,
        summary,
        diagnostics,
        report_digest_blake3,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<ModDependencyLockRollbackPlan, String> {
    let obj = expect_object(value, "ModDependencyLockRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_snapshot_digest_blake3",
            "post_apply_snapshot_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "ModDependencyLockRollbackPlan",
    )?;
    Ok(ModDependencyLockRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModDependencyLockRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModDependencyLockRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "ModDependencyLockRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_snapshot_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_snapshot_digest_blake3",
                "ModDependencyLockRollbackPlan",
            )?,
            "pre_apply_snapshot_digest_blake3",
        )?,
        post_apply_snapshot_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_snapshot_digest_blake3",
                "ModDependencyLockRollbackPlan",
            )?,
            "post_apply_snapshot_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "ModDependencyLockRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "ModDependencyLockRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn dep(version_req: &str, optional: bool, order: ModLoadOrder) -> ModDependency {
        ModDependency {
            version_req: String::from(version_req),
            optional,
            order,
        }
    }

    #[test]
    fn plan_apply_and_rollback_upgrade_patch_roundtrips_cleanly() {
        let base = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.lib"), ModSemVer::new(1, 0, 0), 0)
                    .with_manifest_bytes(b"core-v1")
                    .with_asset_bytes("data/core.ron", b"core-bytes-v1"),
            )
            .add_mod(
                ModLockfileModInput::new(mod_id("pack.combat"), ModSemVer::new(1, 0, 0), 1)
                    .with_manifest_bytes(b"combat-v1")
                    .with_asset_bytes("data/combat.ron", b"combat-bytes-v1"),
            )
            .add_dependency(
                mod_id("pack.combat"),
                mod_id("core.lib"),
                dep("^1.0.0", false, ModLoadOrder::LoadAfter),
            )
            .build()
            .expect("base snapshot");

        let target = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.lib"), ModSemVer::new(1, 2, 0), 0)
                    .with_manifest_bytes(b"core-v1.2")
                    .with_asset_bytes("data/core.ron", b"core-bytes-v1.2"),
            )
            .add_mod(
                ModLockfileModInput::new(mod_id("pack.combat"), ModSemVer::new(1, 1, 0), 1)
                    .with_manifest_bytes(b"combat-v1.1")
                    .with_asset_bytes("data/combat.ron", b"combat-bytes-v1.1"),
            )
            .add_mod(
                ModLockfileModInput::new(mod_id("pack.fx"), ModSemVer::new(0, 5, 0), 2)
                    .with_manifest_bytes(b"fx-v0.5")
                    .with_asset_bytes("textures/spark.png", b"spark-bytes"),
            )
            .add_dependency(
                mod_id("pack.combat"),
                mod_id("core.lib"),
                dep(">=1.2.0, <2.0.0", false, ModLoadOrder::LoadAfter),
            )
            .add_dependency(
                mod_id("pack.fx"),
                mod_id("core.lib"),
                dep("^1.2.0", false, ModLoadOrder::LoadAfter),
            )
            .build()
            .expect("target snapshot");

        let patch = plan_mod_dependency_lock_patch(&base, &target, 7).expect("plan patch");
        assert_eq!(patch.logical_patch_version, 7);
        assert!(patch.verify_self_digest());
        assert_eq!(patch.stats.mods_added, 1);
        assert_eq!(patch.stats.mods_upgraded, 2);
        assert_eq!(patch.stats.mods_downgraded, 0);
        assert_eq!(patch.stats.dependencies_added, 1);
        assert_eq!(patch.stats.dependencies_modified, 1);

        let mut current = base.clone();
        let outcome = apply_mod_dependency_lock_patch(&mut current, &patch).expect("apply patch");
        assert!(outcome.preflight.is_passed());
        assert_eq!(current, target);
        assert!(outcome.rollback.verify_self_digest());

        let rollback_report =
            apply_mod_dependency_lock_rollback(&mut current, &outcome.rollback).expect("rollback");
        assert!(rollback_report.is_passed());
        assert_eq!(current, base);
    }

    #[test]
    fn downgrade_is_blocked_by_default_and_warned_when_allowed() {
        let base = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.lib"), ModSemVer::new(2, 0, 0), 0)
                    .with_asset_bytes("data/core.ron", b"v2"),
            )
            .build()
            .expect("base");
        let target = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.lib"), ModSemVer::new(1, 9, 0), 0)
                    .with_asset_bytes("data/core.ron", b"v1.9"),
            )
            .build()
            .expect("target");

        let patch = plan_mod_dependency_lock_patch(&base, &target, 1).expect("plan");
        assert_eq!(patch.stats.mods_downgraded, 1);

        let mut state = base.clone();
        let err = apply_mod_dependency_lock_patch(&mut state, &patch).expect_err("must reject");
        assert!(matches!(
            err,
            ModDependencyLockPatchError::PreflightRejected {
                first_code: ModLockPatchDiagnosticCode::DowngradeRisk,
                ..
            }
        ));
        assert_eq!(state, base);

        let opts = ModDependencyLockPatchOptions {
            allow_downgrade: true,
            ..ModDependencyLockPatchOptions::default()
        };
        let outcome = apply_mod_dependency_lock_patch_with_options(&mut state, &patch, &opts)
            .expect("allowed downgrade");
        assert!(outcome.preflight.is_passed());
        assert_eq!(outcome.preflight.summary.warning_count, 1);
        assert_eq!(state, target);
    }

    #[test]
    fn preflight_detects_cycle_missing_dependency_and_version_conflict() {
        let base = ModDependencyLockSnapshot::builder()
            .add_mod(ModLockfileModInput::new(
                mod_id("mod.alpha"),
                ModSemVer::new(1, 0, 0),
                0,
            ))
            .add_mod(ModLockfileModInput::new(
                mod_id("mod.beta"),
                ModSemVer::new(1, 0, 0),
                1,
            ))
            .build()
            .expect("base");

        let broken_target = ModDependencyLockSnapshot::builder()
            .add_mod(ModLockfileModInput::new(
                mod_id("mod.alpha"),
                ModSemVer::new(1, 1, 0),
                0,
            ))
            .add_mod(ModLockfileModInput::new(
                mod_id("mod.beta"),
                ModSemVer::new(1, 1, 0),
                1,
            ))
            .add_dependency(
                mod_id("mod.alpha"),
                mod_id("mod.beta"),
                dep("^2.0.0", false, ModLoadOrder::LoadAfter),
            )
            .add_dependency(
                mod_id("mod.beta"),
                mod_id("mod.alpha"),
                dep("^1.0.0", false, ModLoadOrder::LoadAfter),
            )
            .add_dependency(
                mod_id("mod.alpha"),
                mod_id("mod.missing"),
                dep("^1.0.0", false, ModLoadOrder::LoadAfter),
            )
            .build()
            .expect("broken target");

        let patch = plan_mod_dependency_lock_patch(&base, &broken_target, 2).expect("plan");
        let report = preflight_mod_dependency_lock_patch(&base, &patch);
        assert!(!report.is_passed());
        assert_eq!(
            report.count_by_code(ModLockPatchDiagnosticCode::DependencyCycle),
            1
        );
        assert_eq!(
            report.count_by_code(ModLockPatchDiagnosticCode::MissingDependency),
            1
        );
        assert_eq!(
            report.count_by_code(ModLockPatchDiagnosticCode::VersionConstraintConflict),
            1
        );

        let mut untouched = base.clone();
        assert!(apply_mod_dependency_lock_patch(&mut untouched, &patch).is_err());
        assert_eq!(untouched, base);
    }

    #[test]
    fn ron_and_json_roundtrip_and_buffer_reuse_are_strict_and_lf_only() {
        let base = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
                    .with_asset_bytes("data/a.ron", b"aaa"),
            )
            .build()
            .expect("base");
        let target = ModDependencyLockSnapshot::builder()
            .add_mod(
                ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 1, 0), 0)
                    .with_asset_bytes("data/a.ron", b"aaaa"),
            )
            .build()
            .expect("target");
        let patch = plan_mod_dependency_lock_patch(&base, &target, 3).expect("patch");

        let ron_text = patch.to_canonical_ron().expect("ron");
        assert!(!ron_text.contains('\r'));
        assert!(ron_text.ends_with('\n'));
        assert_eq!(
            ModDependencyLockPatch::from_ron_str(&ron_text).expect("decode ron"),
            patch
        );

        let mut reused_ron = String::from("dirty-ron-prefix");
        patch
            .to_canonical_ron_into(&mut reused_ron)
            .expect("ron into");
        assert_eq!(reused_ron, ron_text);

        let json_text = patch.to_deterministic_json(true);
        assert!(!json_text.contains('\r'));
        assert!(json_text.ends_with('\n'));
        assert_eq!(
            ModDependencyLockPatch::from_json_str(&json_text).expect("decode json"),
            patch
        );

        let mut reused_json = String::from("dirty-json-prefix");
        patch.to_deterministic_json_into(&mut reused_json, true);
        assert_eq!(reused_json, json_text);

        let tampered = json_text.replace(
            "\"logical_patch_version\": 3",
            "\"logical_patch_version\": 4",
        );
        assert!(matches!(
            ModDependencyLockPatch::from_json_str(&tampered),
            Err(ModDependencyLockPatchError::SelfDigestMismatch { .. })
        ));
    }
}

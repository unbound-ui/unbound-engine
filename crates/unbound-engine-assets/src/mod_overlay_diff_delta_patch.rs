use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::AssetError;
use crate::mod_manifest::{ModId, ModSemVer};
use crate::mod_overlay_diff::{
    AssetOverlayOwnership, AssetShadowConflict, AssetShadowKind, ModOverlaySnapshot,
    OverlayLayerKind, OverlayLayerRef,
};
use crate::virtual_mounts::{MountLayerTier, normalize_virtual_path};

pub const MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_OVERLAY_DIFF_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OVERLAY_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_OVERLAY_PATCH_ID_LEN: usize = 128;
pub const MAX_OVERLAY_MOUNT_ID_LEN: usize = 128;
pub const MAX_OVERLAY_ASSET_PATH_LEN: usize = 512;
pub const MAX_OVERLAY_PATH_PREFIX_LEN: usize = 256;
pub const MAX_OVERLAY_APPROVAL_TOKEN_LEN: usize = 128;
pub const MAX_OVERLAY_LAYERS: usize = 512;
pub const MAX_OVERLAY_ASSETS: usize = 16_384;
pub const MAX_OVERLAY_CONFLICTS: usize = 8_192;
pub const MAX_OVERLAY_SHADOWED_LAYERS_PER_ASSET: usize = 64;
pub const MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT: usize = 64;
pub const MAX_OVERLAY_PROTECTED_PATH_PREFIXES: usize = 256;
pub const MAX_OVERLAY_LOCKED_MOUNT_IDS: usize = 256;
pub const DEFAULT_MAX_ALLOWED_OVERLAY_CONFLICTS: u32 = 64;
const MAX_JSON_NESTING_DEPTH: usize = 32;

pub const MOD_OVERLAY_DIFF_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-snapshot::v1";
pub const MOD_OVERLAY_DIFF_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-delta-payload::v1";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-delta-patch::v1";
pub const MOD_OVERLAY_DIFF_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-delta-rollback::v1";
pub const MOD_OVERLAY_DIFF_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-delta-verification::v1";
pub const MOD_OVERLAY_DIFF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-delta-diagnostic::v1";
pub const MOD_OVERLAY_DIFF_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::mod-overlay-diff-conflict-report::v1";

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(crate) fn encode_hex32(bytes: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    pub(crate) fn decode_hex32(text: &str) -> Result<[u8; 32], String> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return Err(format!(
                "expected 64 lowercase hex characters, got {}",
                bytes.len()
            ));
        }
        let mut out = [0_u8; 32];
        for (idx, slot) in out.iter_mut().enumerate() {
            let hi = decode_nibble(bytes[idx * 2])?;
            let lo = decode_nibble(bytes[idx * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(out)
    }

    fn decode_nibble(byte: u8) -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(format!(
                "invalid lowercase hex character '{}'",
                byte as char
            )),
        }
    }

    pub(crate) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&encode_hex32(bytes))
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        decode_hex32(&text).map_err(D::Error::custom)
    }
}

mod opt_hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    use super::hex32_serde;

    pub(crate) fn serialize<S>(value: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&hex32_serde::encode_hex32(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(text) => hex32_serde::decode_hex32(&text)
                .map(Some)
                .map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModOverlayDiffDeltaPatchError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidVirtualPath {
        field: &'static str,
        value: String,
        reason: String,
    },
    InvalidContentDigest {
        path: String,
        value: String,
        reason: String,
    },
    LimitExceeded {
        field: &'static str,
        limit: usize,
        found: usize,
    },
    DigestMismatch {
        kind: &'static str,
        expected: [u8; 32],
        found: [u8; 32],
    },
    WorkspaceMismatch {
        expected: String,
        found: String,
    },
    RevisionConflict {
        expected_base: u64,
        actual_base: u64,
        target: u64,
    },
    BaselineDrift {
        expected_digest: [u8; 32],
        actual_digest: [u8; 32],
    },
    SafetyGateBlocked {
        code: ModOverlayDiffIssueCode,
        detail: String,
    },
    IdempotentReplayRejected {
        patch_id: String,
        revision: u64,
    },
    PatchConsistencyViolation {
        detail: String,
    },
    PayloadTooLarge {
        bytes: usize,
        limit: usize,
    },
    CodecError {
        format: &'static str,
        message: String,
    },
}

impl fmt::Display for ModOverlayDiffDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema_version: expected {expected}, found {found}"
            ),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} '{value}': {reason}"),
            Self::InvalidVirtualPath {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} '{value}': {reason}"),
            Self::InvalidContentDigest {
                path,
                value,
                reason,
            } => write!(
                f,
                "invalid winning_content_blake3 for '{path}' ('{value}'): {reason}"
            ),
            Self::LimitExceeded {
                field,
                limit,
                found,
            } => write!(f, "{field} exceeds limit {limit}: found {found}"),
            Self::DigestMismatch {
                kind,
                expected,
                found,
            } => write!(
                f,
                "{kind} digest mismatch: expected {}, found {}",
                hex32_serde::encode_hex32(expected),
                hex32_serde::encode_hex32(found)
            ),
            Self::WorkspaceMismatch { expected, found } => write!(
                f,
                "workspace_id mismatch: expected '{expected}', found '{found}'"
            ),
            Self::RevisionConflict {
                expected_base,
                actual_base,
                target,
            } => write!(
                f,
                "revision conflict: patch expects base revision {expected_base} -> {target}, snapshot is at {actual_base}"
            ),
            Self::BaselineDrift {
                expected_digest,
                actual_digest,
            } => write!(
                f,
                "baseline drift: patch expects base digest {}, snapshot has {}",
                hex32_serde::encode_hex32(expected_digest),
                hex32_serde::encode_hex32(actual_digest)
            ),
            Self::SafetyGateBlocked { code, detail } => {
                write!(f, "safety gate blocked [{}]: {detail}", code.as_str())
            }
            Self::IdempotentReplayRejected { patch_id, revision } => write!(
                f,
                "idempotent replay rejected for patch '{patch_id}' at revision {revision}"
            ),
            Self::PatchConsistencyViolation { detail } => {
                write!(f, "patch consistency violation: {detail}")
            }
            Self::PayloadTooLarge { bytes, limit } => {
                write!(f, "serialized payload {bytes} bytes exceeds limit {limit}")
            }
            Self::CodecError { format, message } => {
                write!(f, "{format} codec error: {message}")
            }
        }
    }
}

impl std::error::Error for ModOverlayDiffDeltaPatchError {}

impl From<ModOverlayDiffDeltaPatchError> for AssetError {
    fn from(err: ModOverlayDiffDeltaPatchError) -> Self {
        Self::Deserialize {
            path: String::from("mod_overlay_diff_delta_patch"),
            message: err.to_string(),
        }
    }
}

pub fn validate_overlay_diff_id(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    if value.is_empty() {
        return Err(ModOverlayDiffDeltaPatchError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > max_len {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field,
            limit: max_len,
            found: value.len(),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(ModOverlayDiffDeltaPatchError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must only contain ASCII [A-Za-z0-9._:-]"),
        });
    }
    Ok(())
}

pub fn validate_overlay_mount_id(mount_id: &str) -> Result<(), ModOverlayDiffDeltaPatchError> {
    validate_overlay_diff_id("mount_id", mount_id, MAX_OVERLAY_MOUNT_ID_LEN)
}

pub fn validate_overlay_approval_token(token: &str) -> Result<(), ModOverlayDiffDeltaPatchError> {
    validate_overlay_diff_id("approval_token", token, MAX_OVERLAY_APPROVAL_TOKEN_LEN)
}

pub fn validate_overlay_content_blake3_hex(
    path: &str,
    digest_hex: &str,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    hex32_serde::decode_hex32(digest_hex)
        .map(|_| ())
        .map_err(
            |reason| ModOverlayDiffDeltaPatchError::InvalidContentDigest {
                path: path.to_owned(),
                value: digest_hex.to_owned(),
                reason,
            },
        )
}

pub fn validate_overlay_protected_prefix(
    prefix: &str,
) -> Result<String, ModOverlayDiffDeltaPatchError> {
    if prefix.is_empty() {
        return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field: "protected_path_prefix",
            value: prefix.to_owned(),
            reason: String::from("must not be empty"),
        });
    }
    if prefix.len() > MAX_OVERLAY_PATH_PREFIX_LEN {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "protected_path_prefix",
            limit: MAX_OVERLAY_PATH_PREFIX_LEN,
            found: prefix.len(),
        });
    }
    if prefix.contains('\\') || prefix.starts_with('/') {
        return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field: "protected_path_prefix",
            value: prefix.to_owned(),
            reason: String::from("must use canonical forward slashes without leading '/'"),
        });
    }
    let trimmed = prefix.trim_end_matches('/');
    let normalized = normalize_virtual_path(trimmed).map_err(|err| {
        ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field: "protected_path_prefix",
            value: prefix.to_owned(),
            reason: err.to_string(),
        }
    })?;
    let canonical = if prefix.ends_with('/') {
        format!("{normalized}/")
    } else {
        normalized
    };
    if canonical.len() > MAX_OVERLAY_PATH_PREFIX_LEN {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "protected_path_prefix",
            limit: MAX_OVERLAY_PATH_PREFIX_LEN,
            found: canonical.len(),
        });
    }
    Ok(canonical)
}

fn validate_canonical_asset_path(
    field: &'static str,
    path: &str,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    if path.is_empty() {
        return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field,
            value: path.to_owned(),
            reason: String::from("must not be empty"),
        });
    }
    if path.len() > MAX_OVERLAY_ASSET_PATH_LEN {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field,
            limit: MAX_OVERLAY_ASSET_PATH_LEN,
            found: path.len(),
        });
    }
    let normalized = normalize_virtual_path(path).map_err(|err| {
        ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field,
            value: path.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if normalized != path {
        return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
            field,
            value: path.to_owned(),
            reason: format!("must already be normalized as '{normalized}'"),
        });
    }
    Ok(())
}

fn validate_layer_ref(layer: &OverlayLayerRef) -> Result<(), ModOverlayDiffDeltaPatchError> {
    validate_overlay_mount_id(&layer.mount_id)?;
    let expected_kind = OverlayLayerKind::from_tier(layer.tier);
    if layer.kind != expected_kind {
        return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: format!(
                "layer '{}' kind '{}' does not match tier '{:?}'",
                layer.mount_id,
                layer.kind.as_str(),
                layer.tier
            ),
        });
    }
    if let Some(mod_id) = &layer.mod_id {
        ModId::parse(mod_id.as_str()).map_err(|reason| {
            ModOverlayDiffDeltaPatchError::InvalidIdentifier {
                field: "mod_id",
                value: mod_id.as_str().to_owned(),
                reason,
            }
        })?;
    }
    Ok(())
}

fn validate_asset_ownership(
    map_key: &str,
    ownership: &AssetOverlayOwnership,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    validate_canonical_asset_path("asset.path", map_key)?;
    if ownership.path != map_key {
        return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: format!(
                "asset map key '{map_key}' does not match ownership.path '{}'",
                ownership.path
            ),
        });
    }
    validate_layer_ref(&ownership.winner)?;
    if ownership.shadowed.len() > MAX_OVERLAY_SHADOWED_LAYERS_PER_ASSET {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "ownership.shadowed",
            limit: MAX_OVERLAY_SHADOWED_LAYERS_PER_ASSET,
            found: ownership.shadowed.len(),
        });
    }
    for shadowed in &ownership.shadowed {
        validate_layer_ref(shadowed)?;
    }
    validate_overlay_content_blake3_hex(&ownership.path, &ownership.winning_content_blake3)?;
    Ok(())
}

fn validate_shadow_conflict(
    map_key: &str,
    conflict: &AssetShadowConflict,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    validate_canonical_asset_path("conflict.path", map_key)?;
    if conflict.path != map_key {
        return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: format!(
                "conflict map key '{map_key}' does not match conflict.path '{}'",
                conflict.path
            ),
        });
    }
    validate_layer_ref(&conflict.winner)?;
    if conflict.contending_mods.len() > MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "conflict.contending_mods",
            limit: MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT,
            found: conflict.contending_mods.len(),
        });
    }
    for contender in &conflict.contending_mods {
        validate_layer_ref(contender)?;
    }
    if conflict.same_priority_contenders.len() > MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "conflict.same_priority_contenders",
            limit: MAX_OVERLAY_CONTENDING_MODS_PER_CONFLICT,
            found: conflict.same_priority_contenders.len(),
        });
    }
    for mount_id in &conflict.same_priority_contenders {
        validate_overlay_mount_id(mount_id)?;
    }
    Ok(())
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayConflictPolicy {
    pub forbid_same_priority_mod_conflict: bool,
    pub forbid_mod_vs_mod_conflict: bool,
    pub forbid_patch_overrides_mod: bool,
    pub max_allowed_conflicts: u32,
}

impl Default for ModOverlayConflictPolicy {
    fn default() -> Self {
        Self {
            forbid_same_priority_mod_conflict: true,
            forbid_mod_vs_mod_conflict: false,
            forbid_patch_overrides_mod: false,
            max_allowed_conflicts: DEFAULT_MAX_ALLOWED_OVERLAY_CONFLICTS,
        }
    }
}

impl ModOverlayConflictPolicy {
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            forbid_same_priority_mod_conflict: true,
            forbid_mod_vs_mod_conflict: true,
            forbid_patch_overrides_mod: true,
            max_allowed_conflicts: 0,
        }
    }

    #[must_use]
    pub const fn weakens(&self, next: &Self) -> bool {
        (self.forbid_same_priority_mod_conflict && !next.forbid_same_priority_mod_conflict)
            || (self.forbid_mod_vs_mod_conflict && !next.forbid_mod_vs_mod_conflict)
            || (self.forbid_patch_overrides_mod && !next.forbid_patch_overrides_mod)
            || next.max_allowed_conflicts > self.max_allowed_conflicts
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    #[serde(with = "opt_hex32_serde")]
    pub source_audit_digest_blake3: Option<[u8; 32]>,
    pub conflict_policy: ModOverlayConflictPolicy,
    pub protected_path_prefixes: BTreeSet<String>,
    pub locked_mount_ids: BTreeSet<String>,
    pub layers: BTreeMap<String, OverlayLayerRef>,
    pub assets: BTreeMap<String, AssetOverlayOwnership>,
    pub conflicts: BTreeMap<String, AssetShadowConflict>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModOverlayDiffSnapshot {
    #[must_use]
    pub fn builder(workspace_id: impl Into<String>) -> ModOverlayDiffSnapshotBuilder {
        ModOverlayDiffSnapshotBuilder::new(workspace_id)
    }

    pub fn from_mod_overlay_snapshot(
        workspace_id: impl Into<String>,
        revision: u64,
        overlay: &ModOverlaySnapshot,
        protected_path_prefixes: BTreeSet<String>,
        locked_mount_ids: BTreeSet<String>,
        conflict_policy: ModOverlayConflictPolicy,
    ) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        let mut builder = ModOverlayDiffSnapshotBuilder::new(workspace_id)
            .with_revision(revision)
            .with_source_audit_digest(Some(overlay.audit_digest_blake3))
            .with_conflict_policy(conflict_policy);
        for prefix in protected_path_prefixes {
            builder = builder.protect_path_prefix(prefix);
        }
        for mount_id in locked_mount_ids {
            builder = builder.lock_mount_id(mount_id);
        }
        for layer in &overlay.layers {
            builder = builder.insert_layer(layer.clone());
        }
        for ownership in overlay.assets.values() {
            builder = builder.insert_asset(ownership.clone());
        }
        for conflict in &overlay.conflicts {
            builder = builder.insert_conflict(conflict.clone());
        }
        builder.build()
    }

    #[must_use]
    pub fn is_path_protected(&self, path: &str) -> bool {
        self.protected_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
    }

    #[must_use]
    pub fn is_mount_locked(&self, mount_id: &str) -> bool {
        self.locked_mount_ids.contains(mount_id)
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hex32_serde::encode_hex32(&self.snapshot_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModOverlayDiffDeltaPatchError> {
        if self.schema_version != MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION {
            return Err(ModOverlayDiffDeltaPatchError::UnsupportedSchemaVersion {
                kind: "snapshot",
                expected: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_overlay_diff_id(
            "workspace_id",
            &self.workspace_id,
            MAX_OVERLAY_WORKSPACE_ID_LEN,
        )?;
        if self.protected_path_prefixes.len() > MAX_OVERLAY_PROTECTED_PATH_PREFIXES {
            return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
                field: "protected_path_prefixes",
                limit: MAX_OVERLAY_PROTECTED_PATH_PREFIXES,
                found: self.protected_path_prefixes.len(),
            });
        }
        for prefix in &self.protected_path_prefixes {
            let canonical = validate_overlay_protected_prefix(prefix)?;
            if canonical != *prefix {
                return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
                    field: "protected_path_prefix",
                    value: prefix.clone(),
                    reason: format!("must already be normalized as '{canonical}'"),
                });
            }
        }
        if self.locked_mount_ids.len() > MAX_OVERLAY_LOCKED_MOUNT_IDS {
            return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
                field: "locked_mount_ids",
                limit: MAX_OVERLAY_LOCKED_MOUNT_IDS,
                found: self.locked_mount_ids.len(),
            });
        }
        for mount_id in &self.locked_mount_ids {
            validate_overlay_mount_id(mount_id)?;
        }
        if self.layers.len() > MAX_OVERLAY_LAYERS {
            return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
                field: "layers",
                limit: MAX_OVERLAY_LAYERS,
                found: self.layers.len(),
            });
        }
        for (mount_id, layer) in &self.layers {
            validate_overlay_mount_id(mount_id)?;
            if layer.mount_id != *mount_id {
                return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
                    detail: format!(
                        "layer map key '{mount_id}' does not match layer.mount_id '{}'",
                        layer.mount_id
                    ),
                });
            }
            validate_layer_ref(layer)?;
        }
        if self.assets.len() > MAX_OVERLAY_ASSETS {
            return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
                field: "assets",
                limit: MAX_OVERLAY_ASSETS,
                found: self.assets.len(),
            });
        }
        for (path, ownership) in &self.assets {
            validate_asset_ownership(path, ownership)?;
        }
        if self.conflicts.len() > MAX_OVERLAY_CONFLICTS {
            return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
                field: "conflicts",
                limit: MAX_OVERLAY_CONFLICTS,
                found: self.conflicts.len(),
            });
        }
        for (path, conflict) in &self.conflicts {
            validate_shadow_conflict(path, conflict)?;
        }
        let expected = compute_snapshot_digest(self);
        if self.snapshot_digest_blake3 != expected {
            return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
                kind: "snapshot",
                expected,
                found: self.snapshot_digest_blake3,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        let snapshot: Self = decode_ron_str(input)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        out.clear();
        write_snapshot_json(self, out);
        ensure_payload_size(out.len())?;
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let snapshot = parse_snapshot_from_json(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone)]
pub struct ModOverlayDiffSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    source_audit_digest_blake3: Option<[u8; 32]>,
    conflict_policy: ModOverlayConflictPolicy,
    protected_path_prefixes: Vec<String>,
    locked_mount_ids: BTreeSet<String>,
    layers: BTreeMap<String, OverlayLayerRef>,
    assets: BTreeMap<String, AssetOverlayOwnership>,
    conflicts: BTreeMap<String, AssetShadowConflict>,
}

impl ModOverlayDiffSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision: 0,
            source_audit_digest_blake3: None,
            conflict_policy: ModOverlayConflictPolicy::default(),
            protected_path_prefixes: Vec::new(),
            locked_mount_ids: BTreeSet::new(),
            layers: BTreeMap::new(),
            assets: BTreeMap::new(),
            conflicts: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    #[must_use]
    pub const fn with_source_audit_digest(mut self, digest: Option<[u8; 32]>) -> Self {
        self.source_audit_digest_blake3 = digest;
        self
    }

    #[must_use]
    pub const fn with_conflict_policy(mut self, policy: ModOverlayConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }

    #[must_use]
    pub fn protect_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.protected_path_prefixes.push(prefix.into());
        self
    }

    #[must_use]
    pub fn lock_mount_id(mut self, mount_id: impl Into<String>) -> Self {
        self.locked_mount_ids.insert(mount_id.into());
        self
    }

    #[must_use]
    pub fn insert_layer(mut self, layer: OverlayLayerRef) -> Self {
        self.layers.insert(layer.mount_id.clone(), layer);
        self
    }

    #[must_use]
    pub fn insert_asset(mut self, ownership: AssetOverlayOwnership) -> Self {
        self.assets.insert(ownership.path.clone(), ownership);
        self
    }

    #[must_use]
    pub fn insert_conflict(mut self, conflict: AssetShadowConflict) -> Self {
        self.conflicts.insert(conflict.path.clone(), conflict);
        self
    }

    pub fn build(self) -> Result<ModOverlayDiffSnapshot, ModOverlayDiffDeltaPatchError> {
        let mut normalized_prefixes = BTreeSet::new();
        for prefix in self.protected_path_prefixes {
            let canonical = validate_overlay_protected_prefix(&prefix)?;
            normalized_prefixes.insert(canonical);
        }

        let mut snapshot = ModOverlayDiffSnapshot {
            schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            source_audit_digest_blake3: self.source_audit_digest_blake3,
            conflict_policy: self.conflict_policy,
            protected_path_prefixes: normalized_prefixes,
            locked_mount_ids: self.locked_mount_ids,
            layers: self.layers,
            assets: self.assets,
            conflicts: self.conflicts,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = compute_snapshot_digest(&snapshot);
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverlaySourceAuditDigestChange {
    Set(#[serde(with = "hex32_serde")] [u8; 32]),
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPayload {
    pub source_audit_digest_change: Option<ModOverlaySourceAuditDigestChange>,
    pub conflict_policy_change: Option<ModOverlayConflictPolicy>,
    pub add_protected_path_prefixes: BTreeSet<String>,
    pub remove_protected_path_prefixes: BTreeSet<String>,
    pub add_locked_mount_ids: BTreeSet<String>,
    pub remove_locked_mount_ids: BTreeSet<String>,
    pub add_layers: BTreeMap<String, OverlayLayerRef>,
    pub remove_layers: BTreeSet<String>,
    pub update_layers: BTreeMap<String, OverlayLayerRef>,
    pub add_assets: BTreeMap<String, AssetOverlayOwnership>,
    pub remove_assets: BTreeSet<String>,
    pub update_assets: BTreeMap<String, AssetOverlayOwnership>,
    pub add_conflicts: BTreeMap<String, AssetShadowConflict>,
    pub remove_conflicts: BTreeSet<String>,
    pub update_conflicts: BTreeMap<String, AssetShadowConflict>,
}

impl ModOverlayDiffDeltaPayload {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.source_audit_digest_change.is_none()
            && self.conflict_policy_change.is_none()
            && self.add_protected_path_prefixes.is_empty()
            && self.remove_protected_path_prefixes.is_empty()
            && self.add_locked_mount_ids.is_empty()
            && self.remove_locked_mount_ids.is_empty()
            && self.add_layers.is_empty()
            && self.remove_layers.is_empty()
            && self.update_layers.is_empty()
            && self.add_assets.is_empty()
            && self.remove_assets.is_empty()
            && self.update_assets.is_empty()
            && self.add_conflicts.is_empty()
            && self.remove_conflicts.is_empty()
            && self.update_conflicts.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaStats {
    pub added_layers: u32,
    pub removed_layers: u32,
    pub updated_layers: u32,
    pub added_assets: u32,
    pub removed_assets: u32,
    pub updated_assets: u32,
    pub added_conflicts: u32,
    pub removed_conflicts: u32,
    pub updated_conflicts: u32,
    pub protected_path_prefix_changes: u32,
    pub locked_mount_id_changes: u32,
    pub conflict_policy_changed: bool,
    pub source_audit_digest_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_snapshot_digest_blake3: [u8; 32],
    pub stats: ModOverlayDiffDeltaStats,
    pub payload: ModOverlayDiffDeltaPayload,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModOverlayDiffDeltaPatch {
    pub fn validate_integrity(&self) -> Result<(), ModOverlayDiffDeltaPatchError> {
        if self.schema_version != MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION {
            return Err(ModOverlayDiffDeltaPatchError::UnsupportedSchemaVersion {
                kind: "delta_patch",
                expected: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_overlay_diff_id("patch_id", &self.patch_id, MAX_OVERLAY_PATCH_ID_LEN)?;
        validate_overlay_diff_id(
            "workspace_id",
            &self.workspace_id,
            MAX_OVERLAY_WORKSPACE_ID_LEN,
        )?;
        validate_payload_syntax(&self.payload)?;

        let expected_stats = compute_delta_stats(&self.payload);
        if self.stats != expected_stats {
            return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
                detail: String::from("patch stats do not match payload"),
            });
        }

        let expected_payload_digest = compute_delta_payload_digest(&self.payload);
        if self.payload_digest_blake3 != expected_payload_digest {
            return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
                kind: "delta_payload",
                expected: expected_payload_digest,
                found: self.payload_digest_blake3,
            });
        }

        let expected_patch_digest = compute_delta_patch_digest(self);
        if self.patch_digest_blake3 != expected_patch_digest {
            return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
                kind: "delta_patch",
                expected: expected_patch_digest,
                found: self.patch_digest_blake3,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        let patch: Self = decode_ron_str(input)?;
        patch.validate_integrity()?;
        Ok(patch)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        out.clear();
        write_patch_json(self, out);
        ensure_payload_size(out.len())?;
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let patch = parse_patch_from_json(&value)?;
        patch.validate_integrity()?;
        Ok(patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffRollbackPlan {
    pub schema_version: u32,
    pub forward_patch_id: String,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    pub rollback_patch: ModOverlayDiffDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_plan_digest_blake3: [u8; 32],
}

impl ModOverlayDiffRollbackPlan {
    pub fn validate_integrity(&self) -> Result<(), ModOverlayDiffDeltaPatchError> {
        if self.schema_version != MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION {
            return Err(ModOverlayDiffDeltaPatchError::UnsupportedSchemaVersion {
                kind: "rollback_plan",
                expected: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_overlay_diff_id(
            "forward_patch_id",
            &self.forward_patch_id,
            MAX_OVERLAY_PATCH_ID_LEN,
        )?;
        self.rollback_patch.validate_integrity()?;
        let expected = compute_rollback_plan_digest(self);
        if self.rollback_plan_digest_blake3 != expected {
            return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
                kind: "rollback_plan",
                expected,
                found: self.rollback_plan_digest_blake3,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_ron_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_ron_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        encode_ron_canonical_into(self, out)
    }

    pub fn from_ron_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        let plan: Self = decode_ron_str(input)?;
        plan.validate_integrity()?;
        Ok(plan)
    }

    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        self.validate_integrity()?;
        out.clear();
        write_rollback_plan_json(self, out);
        ensure_payload_size(out.len())?;
        Ok(())
    }

    pub fn from_json_str(input: &str) -> Result<Self, ModOverlayDiffDeltaPatchError> {
        ensure_payload_size(input.len())?;
        let mut parser = StrictJsonParser::new(input);
        let value = parser.parse_root()?;
        let plan = parse_rollback_plan_from_json(&value)?;
        plan.validate_integrity()?;
        Ok(plan)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffApplyOptions {
    pub approval_token: Option<String>,
    pub allow_protected_path_mutation: bool,
    pub allow_locked_mount_mutation: bool,
    pub allow_high_risk_conflict_override: bool,
    pub allow_idempotent_replay: bool,
}

impl Default for ModOverlayDiffApplyOptions {
    fn default() -> Self {
        Self {
            approval_token: None,
            allow_protected_path_mutation: false,
            allow_locked_mount_mutation: false,
            allow_high_risk_conflict_override: false,
            allow_idempotent_replay: true,
        }
    }
}

impl ModOverlayDiffApplyOptions {
    #[must_use]
    pub fn with_approval(
        approval_token: impl Into<String>,
        allow_protected_path_mutation: bool,
        allow_locked_mount_mutation: bool,
        allow_high_risk_conflict_override: bool,
    ) -> Self {
        Self {
            approval_token: Some(approval_token.into()),
            allow_protected_path_mutation,
            allow_locked_mount_mutation,
            allow_high_risk_conflict_override,
            allow_idempotent_replay: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverlayDiffIssueCode {
    InvalidSnapshot,
    InvalidPatchIntegrity,
    WorkspaceMismatch,
    RevisionConflict,
    BaselineDrift,
    ProtectedPathMutationBlocked,
    LockedMountMutationBlocked,
    HighRiskConflictViolation,
    ConflictLimitExceeded,
    ConflictPolicyWeakenedBlocked,
    InvalidApprovalToken,
    MissingTargetLayer,
    DuplicateLayerAddition,
    MissingTargetAsset,
    DuplicateAssetAddition,
    MissingTargetConflict,
    DuplicateConflictAddition,
    TargetDigestMismatch,
    IdempotentReplayDisallowed,
}

impl ModOverlayDiffIssueCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidSnapshot => "invalid_snapshot",
            Self::InvalidPatchIntegrity => "invalid_patch_integrity",
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::RevisionConflict => "revision_conflict",
            Self::BaselineDrift => "baseline_drift",
            Self::ProtectedPathMutationBlocked => "protected_path_mutation_blocked",
            Self::LockedMountMutationBlocked => "locked_mount_mutation_blocked",
            Self::HighRiskConflictViolation => "high_risk_conflict_violation",
            Self::ConflictLimitExceeded => "conflict_limit_exceeded",
            Self::ConflictPolicyWeakenedBlocked => "conflict_policy_weakened_blocked",
            Self::InvalidApprovalToken => "invalid_approval_token",
            Self::MissingTargetLayer => "missing_target_layer",
            Self::DuplicateLayerAddition => "duplicate_layer_addition",
            Self::MissingTargetAsset => "missing_target_asset",
            Self::DuplicateAssetAddition => "duplicate_asset_addition",
            Self::MissingTargetConflict => "missing_target_conflict",
            Self::DuplicateConflictAddition => "duplicate_conflict_addition",
            Self::TargetDigestMismatch => "target_digest_mismatch",
            Self::IdempotentReplayDisallowed => "idempotent_replay_disallowed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffIssue {
    pub code: ModOverlayDiffIssueCode,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverlayDiffPreflightStatus {
    Ready,
    IdempotentReplay,
    Blocked,
}

impl ModOverlayDiffPreflightStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::IdempotentReplay => "idempotent_replay",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffPreflightReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub status: ModOverlayDiffPreflightStatus,
    pub issues: Vec<ModOverlayDiffIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModOverlayDiffPreflightReport {
    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        out.clear();
        write_preflight_report_json(self, out);
        ensure_payload_size(out.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDiagnosticReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub applicable: bool,
    pub idempotent_replay: bool,
    pub stats: ModOverlayDiffDeltaStats,
    pub issues: Vec<ModOverlayDiffIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModOverlayDiffDiagnosticReport {
    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        out.clear();
        write_diagnostic_report_json(self, out);
        ensure_payload_size(out.len())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffVerificationReport {
    pub schema_version: u32,
    pub patch_id: String,
    pub verified: bool,
    pub idempotent_replay: bool,
    #[serde(with = "hex32_serde")]
    pub expected_target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub computed_target_digest_blake3: [u8; 32],
    pub issues: Vec<ModOverlayDiffIssue>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModOverlayDiffVerificationReport {
    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        out.clear();
        write_verification_report_json(self, out);
        ensure_payload_size(out.len())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverlayDiffApplyStatus {
    Applied,
    IdempotentReplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffApplyOutcome {
    pub status: ModOverlayDiffApplyStatus,
    pub patch_id: String,
    pub applied_revision: u64,
    #[serde(with = "hex32_serde")]
    pub before_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub after_snapshot_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverlayDiffConflictKind {
    WorkspaceMismatch,
    BaseSnapshotMismatch,
    SourceAuditDigestConflict,
    ConflictPolicyConflict,
    ProtectedPathPrefixConflict,
    LockedMountIdConflict,
    LayerConflict,
    AssetOwnershipConflict,
    ShadowConflictEntryConflict,
}

impl ModOverlayDiffConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::BaseSnapshotMismatch => "base_snapshot_mismatch",
            Self::SourceAuditDigestConflict => "source_audit_digest_conflict",
            Self::ConflictPolicyConflict => "conflict_policy_conflict",
            Self::ProtectedPathPrefixConflict => "protected_path_prefix_conflict",
            Self::LockedMountIdConflict => "locked_mount_id_conflict",
            Self::LayerConflict => "layer_conflict",
            Self::AssetOwnershipConflict => "asset_ownership_conflict",
            Self::ShadowConflictEntryConflict => "shadow_conflict_entry_conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffConflict {
    pub kind: ModOverlayDiffConflictKind,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffConflictReport {
    pub schema_version: u32,
    pub left_patch_id: String,
    pub right_patch_id: String,
    pub has_conflicts: bool,
    pub conflicts: Vec<ModOverlayDiffConflict>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModOverlayDiffConflictReport {
    pub fn to_json_canonical(&self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        let mut out = String::new();
        self.to_json_canonical_into(&mut out)?;
        Ok(out)
    }

    pub fn to_json_canonical_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchError> {
        out.clear();
        write_conflict_report_json(self, out);
        ensure_payload_size(out.len())
    }
}

pub fn plan_mod_overlay_diff_delta(
    patch_id: impl Into<String>,
    base: &ModOverlayDiffSnapshot,
    target: &ModOverlayDiffSnapshot,
) -> Result<ModOverlayDiffDeltaPatch, ModOverlayDiffDeltaPatchError> {
    let patch_id = patch_id.into();
    validate_overlay_diff_id("patch_id", &patch_id, MAX_OVERLAY_PATCH_ID_LEN)?;
    base.validate_integrity()?;
    target.validate_integrity()?;

    if base.workspace_id != target.workspace_id {
        return Err(ModOverlayDiffDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: target.workspace_id.clone(),
        });
    }

    let source_audit_digest_change =
        if base.source_audit_digest_blake3 == target.source_audit_digest_blake3 {
            None
        } else {
            match target.source_audit_digest_blake3 {
                Some(digest) => Some(ModOverlaySourceAuditDigestChange::Set(digest)),
                None => Some(ModOverlaySourceAuditDigestChange::Clear),
            }
        };

    let conflict_policy_change = if base.conflict_policy == target.conflict_policy {
        None
    } else {
        Some(target.conflict_policy)
    };

    let add_protected_path_prefixes: BTreeSet<String> = target
        .protected_path_prefixes
        .difference(&base.protected_path_prefixes)
        .cloned()
        .collect();
    let remove_protected_path_prefixes: BTreeSet<String> = base
        .protected_path_prefixes
        .difference(&target.protected_path_prefixes)
        .cloned()
        .collect();

    let add_locked_mount_ids: BTreeSet<String> = target
        .locked_mount_ids
        .difference(&base.locked_mount_ids)
        .cloned()
        .collect();
    let remove_locked_mount_ids: BTreeSet<String> = base
        .locked_mount_ids
        .difference(&target.locked_mount_ids)
        .cloned()
        .collect();

    let (add_layers, remove_layers, update_layers) = diff_btreemap(&base.layers, &target.layers);
    let (add_assets, remove_assets, update_assets) = diff_btreemap(&base.assets, &target.assets);
    let (add_conflicts, remove_conflicts, update_conflicts) =
        diff_btreemap(&base.conflicts, &target.conflicts);

    let payload = ModOverlayDiffDeltaPayload {
        source_audit_digest_change,
        conflict_policy_change,
        add_protected_path_prefixes,
        remove_protected_path_prefixes,
        add_locked_mount_ids,
        remove_locked_mount_ids,
        add_layers,
        remove_layers,
        update_layers,
        add_assets,
        remove_assets,
        update_assets,
        add_conflicts,
        remove_conflicts,
        update_conflicts,
    };

    let stats = compute_delta_stats(&payload);
    let payload_digest_blake3 = compute_delta_payload_digest(&payload);

    let mut patch = ModOverlayDiffDeltaPatch {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        patch_id,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_snapshot_digest_blake3: base.snapshot_digest_blake3,
        target_snapshot_digest_blake3: target.snapshot_digest_blake3,
        stats,
        payload,
        payload_digest_blake3,
        patch_digest_blake3: [0_u8; 32],
    };
    patch.patch_digest_blake3 = compute_delta_patch_digest(&patch);
    patch.validate_integrity()?;
    Ok(patch)
}

pub fn build_mod_overlay_diff_rollback_plan(
    base: &ModOverlayDiffSnapshot,
    target: &ModOverlayDiffSnapshot,
    forward_patch: &ModOverlayDiffDeltaPatch,
) -> Result<ModOverlayDiffRollbackPlan, ModOverlayDiffDeltaPatchError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    forward_patch.validate_integrity()?;

    if forward_patch.workspace_id != base.workspace_id {
        return Err(ModOverlayDiffDeltaPatchError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            found: forward_patch.workspace_id.clone(),
        });
    }
    if forward_patch.base_snapshot_digest_blake3 != base.snapshot_digest_blake3 {
        return Err(ModOverlayDiffDeltaPatchError::BaselineDrift {
            expected_digest: forward_patch.base_snapshot_digest_blake3,
            actual_digest: base.snapshot_digest_blake3,
        });
    }
    if forward_patch.target_snapshot_digest_blake3 != target.snapshot_digest_blake3 {
        return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
            kind: "target_snapshot",
            expected: forward_patch.target_snapshot_digest_blake3,
            found: target.snapshot_digest_blake3,
        });
    }

    let rollback_patch_id = format!("{}_rollback", forward_patch.patch_id);
    let rollback_patch = plan_mod_overlay_diff_delta(rollback_patch_id, target, base)?;
    let mut plan = ModOverlayDiffRollbackPlan {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        forward_patch_id: forward_patch.patch_id.clone(),
        forward_patch_digest_blake3: forward_patch.patch_digest_blake3,
        rollback_patch,
        rollback_plan_digest_blake3: [0_u8; 32],
    };
    plan.rollback_plan_digest_blake3 = compute_rollback_plan_digest(&plan);
    plan.validate_integrity()?;
    Ok(plan)
}

pub fn plan_mod_overlay_diff_delta_with_rollback(
    patch_id: impl Into<String>,
    base: &ModOverlayDiffSnapshot,
    target: &ModOverlayDiffSnapshot,
) -> Result<(ModOverlayDiffDeltaPatch, ModOverlayDiffRollbackPlan), ModOverlayDiffDeltaPatchError> {
    let forward = plan_mod_overlay_diff_delta(patch_id, base, target)?;
    let rollback = build_mod_overlay_diff_rollback_plan(base, target, &forward)?;
    Ok((forward, rollback))
}

pub fn detect_mod_overlay_diff_patch_conflicts(
    left: &ModOverlayDiffDeltaPatch,
    right: &ModOverlayDiffDeltaPatch,
) -> Result<ModOverlayDiffConflictReport, ModOverlayDiffDeltaPatchError> {
    left.validate_integrity()?;
    right.validate_integrity()?;

    let mut conflicts = Vec::new();
    if left.workspace_id != right.workspace_id {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::WorkspaceMismatch,
            subject: String::from("workspace_id"),
            detail: format!(
                "left workspace '{}' differs from right workspace '{}'",
                left.workspace_id, right.workspace_id
            ),
        });
    }
    if left.base_snapshot_digest_blake3 != right.base_snapshot_digest_blake3
        || left.base_revision != right.base_revision
    {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::BaseSnapshotMismatch,
            subject: String::from("base_snapshot"),
            detail: format!(
                "left base rev {} ({}) differs from right base rev {} ({})",
                left.base_revision,
                hex32_serde::encode_hex32(&left.base_snapshot_digest_blake3),
                right.base_revision,
                hex32_serde::encode_hex32(&right.base_snapshot_digest_blake3),
            ),
        });
    }

    if let (Some(l_digest), Some(r_digest)) = (
        left.payload.source_audit_digest_change,
        right.payload.source_audit_digest_change,
    ) && l_digest != r_digest
    {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::SourceAuditDigestConflict,
            subject: String::from("source_audit_digest_blake3"),
            detail: String::from("both patches modify source_audit_digest_blake3 differently"),
        });
    }

    if let (Some(l_pol), Some(r_pol)) = (
        left.payload.conflict_policy_change,
        right.payload.conflict_policy_change,
    ) && l_pol != r_pol
    {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::ConflictPolicyConflict,
            subject: String::from("conflict_policy"),
            detail: String::from("both patches modify conflict_policy differently"),
        });
    }

    for prefix in left
        .payload
        .add_protected_path_prefixes
        .intersection(&right.payload.remove_protected_path_prefixes)
        .chain(
            left.payload
                .remove_protected_path_prefixes
                .intersection(&right.payload.add_protected_path_prefixes),
        )
    {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::ProtectedPathPrefixConflict,
            subject: prefix.clone(),
            detail: format!("concurrent add/remove on protected path prefix '{prefix}'"),
        });
    }

    for mount_id in left
        .payload
        .add_locked_mount_ids
        .intersection(&right.payload.remove_locked_mount_ids)
        .chain(
            left.payload
                .remove_locked_mount_ids
                .intersection(&right.payload.add_locked_mount_ids),
        )
    {
        conflicts.push(ModOverlayDiffConflict {
            kind: ModOverlayDiffConflictKind::LockedMountIdConflict,
            subject: mount_id.clone(),
            detail: format!("concurrent add/remove on locked mount_id '{mount_id}'"),
        });
    }

    collect_map_delta_conflicts(
        &left.payload.add_layers,
        &left.payload.remove_layers,
        &left.payload.update_layers,
        &right.payload.add_layers,
        &right.payload.remove_layers,
        &right.payload.update_layers,
        ModOverlayDiffConflictKind::LayerConflict,
        "layer",
        &mut conflicts,
    );

    collect_map_delta_conflicts(
        &left.payload.add_assets,
        &left.payload.remove_assets,
        &left.payload.update_assets,
        &right.payload.add_assets,
        &right.payload.remove_assets,
        &right.payload.update_assets,
        ModOverlayDiffConflictKind::AssetOwnershipConflict,
        "asset",
        &mut conflicts,
    );

    collect_map_delta_conflicts(
        &left.payload.add_conflicts,
        &left.payload.remove_conflicts,
        &left.payload.update_conflicts,
        &right.payload.add_conflicts,
        &right.payload.remove_conflicts,
        &right.payload.update_conflicts,
        ModOverlayDiffConflictKind::ShadowConflictEntryConflict,
        "conflict",
        &mut conflicts,
    );

    conflicts.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    conflicts.dedup();

    let mut report = ModOverlayDiffConflictReport {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        left_patch_id: left.patch_id.clone(),
        right_patch_id: right.patch_id.clone(),
        has_conflicts: !conflicts.is_empty(),
        conflicts,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = compute_conflict_report_digest(&report);
    Ok(report)
}

pub fn preflight_mod_overlay_diff_delta(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
) -> ModOverlayDiffPreflightReport {
    preflight_mod_overlay_diff_delta_with_options(
        snapshot,
        patch,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn preflight_mod_overlay_diff_delta_with_options(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> ModOverlayDiffPreflightReport {
    let evaluation = evaluate_patch_against_snapshot(snapshot, patch, options);
    let status = if !evaluation.issues.is_empty() {
        ModOverlayDiffPreflightStatus::Blocked
    } else if evaluation.idempotent_replay {
        ModOverlayDiffPreflightStatus::IdempotentReplay
    } else {
        ModOverlayDiffPreflightStatus::Ready
    };
    let mut report = ModOverlayDiffPreflightReport {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        status,
        issues: evaluation.issues,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = compute_preflight_report_digest(&report);
    report
}

pub fn diagnose_mod_overlay_diff_delta(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
) -> ModOverlayDiffDiagnosticReport {
    diagnose_mod_overlay_diff_delta_with_options(
        snapshot,
        patch,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn diagnose_mod_overlay_diff_delta_with_options(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> ModOverlayDiffDiagnosticReport {
    let evaluation = evaluate_patch_against_snapshot(snapshot, patch, options);
    let mut report = ModOverlayDiffDiagnosticReport {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        applicable: evaluation.issues.is_empty(),
        idempotent_replay: evaluation.idempotent_replay,
        stats: patch.stats,
        issues: evaluation.issues,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = compute_diagnostic_report_digest(&report);
    report
}

pub fn verify_mod_overlay_diff_delta(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
) -> Result<ModOverlayDiffVerificationReport, ModOverlayDiffDeltaPatchError> {
    verify_mod_overlay_diff_delta_with_options(
        snapshot,
        patch,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn verify_mod_overlay_diff_delta_with_options(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> Result<ModOverlayDiffVerificationReport, ModOverlayDiffDeltaPatchError> {
    let evaluation = evaluate_patch_against_snapshot(snapshot, patch, options);
    let computed_target_digest = evaluation
        .candidate
        .as_ref()
        .map_or(snapshot.snapshot_digest_blake3, |c| {
            c.snapshot_digest_blake3
        });
    let verified = evaluation.issues.is_empty()
        && computed_target_digest == patch.target_snapshot_digest_blake3;
    let mut report = ModOverlayDiffVerificationReport {
        schema_version: MOD_OVERLAY_DIFF_DELTA_SCHEMA_VERSION,
        patch_id: patch.patch_id.clone(),
        verified,
        idempotent_replay: evaluation.idempotent_replay,
        expected_target_digest_blake3: patch.target_snapshot_digest_blake3,
        computed_target_digest_blake3: computed_target_digest,
        issues: evaluation.issues,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = compute_verification_report_digest(&report);
    Ok(report)
}

pub fn apply_mod_overlay_diff_delta(
    snapshot: &mut ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
) -> Result<ModOverlayDiffApplyOutcome, ModOverlayDiffDeltaPatchError> {
    apply_mod_overlay_diff_delta_with_options(
        snapshot,
        patch,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn apply_mod_overlay_diff_delta_with_options(
    snapshot: &mut ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> Result<ModOverlayDiffApplyOutcome, ModOverlayDiffDeltaPatchError> {
    snapshot.validate_integrity()?;
    patch.validate_integrity()?;

    if snapshot.workspace_id != patch.workspace_id {
        return Err(ModOverlayDiffDeltaPatchError::WorkspaceMismatch {
            expected: snapshot.workspace_id.clone(),
            found: patch.workspace_id.clone(),
        });
    }

    if snapshot.revision == patch.target_revision
        && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3
    {
        if !options.allow_idempotent_replay {
            return Err(ModOverlayDiffDeltaPatchError::IdempotentReplayRejected {
                patch_id: patch.patch_id.clone(),
                revision: snapshot.revision,
            });
        }
        return Ok(ModOverlayDiffApplyOutcome {
            status: ModOverlayDiffApplyStatus::IdempotentReplay,
            patch_id: patch.patch_id.clone(),
            applied_revision: snapshot.revision,
            before_snapshot_digest_blake3: snapshot.snapshot_digest_blake3,
            after_snapshot_digest_blake3: snapshot.snapshot_digest_blake3,
            patch_digest_blake3: patch.patch_digest_blake3,
        });
    }

    if snapshot.revision != patch.base_revision {
        return Err(ModOverlayDiffDeltaPatchError::RevisionConflict {
            expected_base: patch.base_revision,
            actual_base: snapshot.revision,
            target: patch.target_revision,
        });
    }

    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        return Err(ModOverlayDiffDeltaPatchError::BaselineDrift {
            expected_digest: patch.base_snapshot_digest_blake3,
            actual_digest: snapshot.snapshot_digest_blake3,
        });
    }

    let evaluation = evaluate_patch_against_snapshot(snapshot, patch, options);
    if let Some(first_issue) = evaluation.issues.first() {
        return Err(ModOverlayDiffDeltaPatchError::SafetyGateBlocked {
            code: first_issue.code,
            detail: format!("{}: {}", first_issue.subject, first_issue.message),
        });
    }

    let candidate = evaluation.candidate.ok_or_else(|| {
        ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: String::from("evaluated patch produced no candidate snapshot"),
        }
    })?;

    if candidate.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
        return Err(ModOverlayDiffDeltaPatchError::DigestMismatch {
            kind: "target_snapshot",
            expected: patch.target_snapshot_digest_blake3,
            found: candidate.snapshot_digest_blake3,
        });
    }

    let before_digest = snapshot.snapshot_digest_blake3;
    let after_digest = candidate.snapshot_digest_blake3;
    let applied_revision = candidate.revision;
    *snapshot = candidate;

    Ok(ModOverlayDiffApplyOutcome {
        status: ModOverlayDiffApplyStatus::Applied,
        patch_id: patch.patch_id.clone(),
        applied_revision,
        before_snapshot_digest_blake3: before_digest,
        after_snapshot_digest_blake3: after_digest,
        patch_digest_blake3: patch.patch_digest_blake3,
    })
}

pub fn apply_mod_overlay_diff_delta_cloned(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
) -> Result<(ModOverlayDiffSnapshot, ModOverlayDiffApplyOutcome), ModOverlayDiffDeltaPatchError> {
    apply_mod_overlay_diff_delta_cloned_with_options(
        snapshot,
        patch,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn apply_mod_overlay_diff_delta_cloned_with_options(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> Result<(ModOverlayDiffSnapshot, ModOverlayDiffApplyOutcome), ModOverlayDiffDeltaPatchError> {
    let mut cloned = snapshot.clone();
    let outcome = apply_mod_overlay_diff_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

pub fn apply_mod_overlay_diff_delta_rollback(
    snapshot: &mut ModOverlayDiffSnapshot,
    rollback_plan: &ModOverlayDiffRollbackPlan,
) -> Result<ModOverlayDiffApplyOutcome, ModOverlayDiffDeltaPatchError> {
    apply_mod_overlay_diff_delta_rollback_with_options(
        snapshot,
        rollback_plan,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn apply_mod_overlay_diff_delta_rollback_with_options(
    snapshot: &mut ModOverlayDiffSnapshot,
    rollback_plan: &ModOverlayDiffRollbackPlan,
    options: &ModOverlayDiffApplyOptions,
) -> Result<ModOverlayDiffApplyOutcome, ModOverlayDiffDeltaPatchError> {
    rollback_plan.validate_integrity()?;
    apply_mod_overlay_diff_delta_with_options(snapshot, &rollback_plan.rollback_patch, options)
}

pub fn apply_mod_overlay_diff_delta_rollback_cloned(
    snapshot: &ModOverlayDiffSnapshot,
    rollback_plan: &ModOverlayDiffRollbackPlan,
) -> Result<(ModOverlayDiffSnapshot, ModOverlayDiffApplyOutcome), ModOverlayDiffDeltaPatchError> {
    apply_mod_overlay_diff_delta_rollback_cloned_with_options(
        snapshot,
        rollback_plan,
        &ModOverlayDiffApplyOptions::default(),
    )
}

pub fn apply_mod_overlay_diff_delta_rollback_cloned_with_options(
    snapshot: &ModOverlayDiffSnapshot,
    rollback_plan: &ModOverlayDiffRollbackPlan,
    options: &ModOverlayDiffApplyOptions,
) -> Result<(ModOverlayDiffSnapshot, ModOverlayDiffApplyOutcome), ModOverlayDiffDeltaPatchError> {
    let mut cloned = snapshot.clone();
    let outcome =
        apply_mod_overlay_diff_delta_rollback_with_options(&mut cloned, rollback_plan, options)?;
    Ok((cloned, outcome))
}

struct PatchEvaluation {
    idempotent_replay: bool,
    issues: Vec<ModOverlayDiffIssue>,
    candidate: Option<ModOverlayDiffSnapshot>,
}

fn evaluate_patch_against_snapshot(
    snapshot: &ModOverlayDiffSnapshot,
    patch: &ModOverlayDiffDeltaPatch,
    options: &ModOverlayDiffApplyOptions,
) -> PatchEvaluation {
    let mut issues = Vec::new();
    let mut snapshot_ok = true;
    if let Err(err) = snapshot.validate_integrity() {
        snapshot_ok = false;
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::InvalidSnapshot,
            subject: snapshot.workspace_id.clone(),
            message: err.to_string(),
        });
    }
    let mut patch_ok = true;
    if let Err(err) = patch.validate_integrity() {
        patch_ok = false;
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::InvalidPatchIntegrity,
            subject: patch.patch_id.clone(),
            message: err.to_string(),
        });
    }
    if !snapshot_ok || !patch_ok {
        return PatchEvaluation {
            idempotent_replay: false,
            issues,
            candidate: None,
        };
    }

    if snapshot.workspace_id != patch.workspace_id {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::WorkspaceMismatch,
            subject: String::from("workspace_id"),
            message: format!(
                "snapshot workspace '{}' does not match patch workspace '{}'",
                snapshot.workspace_id, patch.workspace_id
            ),
        });
        return PatchEvaluation {
            idempotent_replay: false,
            issues,
            candidate: None,
        };
    }

    if snapshot.revision == patch.target_revision
        && snapshot.snapshot_digest_blake3 == patch.target_snapshot_digest_blake3
    {
        if !options.allow_idempotent_replay {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::IdempotentReplayDisallowed,
                subject: patch.patch_id.clone(),
                message: format!(
                    "snapshot already at target revision {} and idempotent replay is disabled",
                    snapshot.revision
                ),
            });
        }
        return PatchEvaluation {
            idempotent_replay: true,
            issues,
            candidate: Some(snapshot.clone()),
        };
    }

    if snapshot.revision != patch.base_revision {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::RevisionConflict,
            subject: String::from("revision"),
            message: format!(
                "patch expects base revision {}, snapshot is at {}",
                patch.base_revision, snapshot.revision
            ),
        });
    }

    if snapshot.snapshot_digest_blake3 != patch.base_snapshot_digest_blake3 {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::BaselineDrift,
            subject: String::from("base_snapshot_digest_blake3"),
            message: format!(
                "patch expects base digest {}, snapshot has {}",
                hex32_serde::encode_hex32(&patch.base_snapshot_digest_blake3),
                hex32_serde::encode_hex32(&snapshot.snapshot_digest_blake3),
            ),
        });
    }

    let valid_approval = match &options.approval_token {
        Some(token) => match validate_overlay_approval_token(token) {
            Ok(()) => true,
            Err(err) => {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::InvalidApprovalToken,
                    subject: String::from("approval_token"),
                    message: err.to_string(),
                });
                false
            }
        },
        None => false,
    };

    let protected_mutation_approved = options.allow_protected_path_mutation && valid_approval;
    let locked_mount_mutation_approved = options.allow_locked_mount_mutation && valid_approval;
    let high_risk_conflict_approved = options.allow_high_risk_conflict_override && valid_approval;

    if !protected_mutation_approved {
        for prefix in &patch.payload.remove_protected_path_prefixes {
            if snapshot.protected_path_prefixes.contains(prefix) {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::ProtectedPathMutationBlocked,
                    subject: prefix.clone(),
                    message: format!(
                        "removing protected path prefix '{prefix}' requires explicit approval"
                    ),
                });
            }
        }
        for path in patch
            .payload
            .add_assets
            .keys()
            .chain(patch.payload.remove_assets.iter())
            .chain(patch.payload.update_assets.keys())
        {
            if snapshot.is_path_protected(path) {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::ProtectedPathMutationBlocked,
                    subject: path.clone(),
                    message: format!(
                        "mutating asset '{path}' under protected path prefix requires explicit approval"
                    ),
                });
            }
        }
    }

    if !locked_mount_mutation_approved {
        for mount_id in &patch.payload.remove_locked_mount_ids {
            if snapshot.locked_mount_ids.contains(mount_id) {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::LockedMountMutationBlocked,
                    subject: mount_id.clone(),
                    message: format!("unlocking mount_id '{mount_id}' requires explicit approval"),
                });
            }
        }
        for mount_id in patch
            .payload
            .remove_layers
            .iter()
            .chain(patch.payload.update_layers.keys())
        {
            if snapshot.is_mount_locked(mount_id) {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::LockedMountMutationBlocked,
                    subject: mount_id.clone(),
                    message: format!(
                        "modifying or removing locked layer '{mount_id}' requires explicit approval"
                    ),
                });
            }
        }
        for path in &patch.payload.remove_assets {
            if let Some(existing) = snapshot.assets.get(path)
                && snapshot.is_mount_locked(&existing.winner.mount_id)
            {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::LockedMountMutationBlocked,
                    subject: path.clone(),
                    message: format!(
                        "removing asset '{path}' owned by locked mount '{}' requires explicit approval",
                        existing.winner.mount_id
                    ),
                });
            }
        }
        for (path, next_ownership) in &patch.payload.update_assets {
            if let Some(existing) = snapshot.assets.get(path)
                && (snapshot.is_mount_locked(&existing.winner.mount_id)
                    || snapshot.is_mount_locked(&next_ownership.winner.mount_id))
            {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::LockedMountMutationBlocked,
                    subject: path.clone(),
                    message: format!(
                        "modifying asset '{path}' involving locked mount ('{}' -> '{}') requires explicit approval",
                        existing.winner.mount_id, next_ownership.winner.mount_id
                    ),
                });
            }
        }
    }

    if let Some(next_policy) = &patch.payload.conflict_policy_change
        && snapshot.conflict_policy.weakens(next_policy)
        && !high_risk_conflict_approved
    {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::ConflictPolicyWeakenedBlocked,
            subject: String::from("conflict_policy"),
            message: String::from("weakening conflict_policy requires explicit approval"),
        });
    }

    let mut candidate = snapshot.clone();
    candidate.revision = patch.target_revision;

    if let Some(digest_change) = patch.payload.source_audit_digest_change {
        candidate.source_audit_digest_blake3 = match digest_change {
            ModOverlaySourceAuditDigestChange::Set(digest) => Some(digest),
            ModOverlaySourceAuditDigestChange::Clear => None,
        };
    }

    if let Some(next_policy) = patch.payload.conflict_policy_change {
        candidate.conflict_policy = next_policy;
    }

    for prefix in &patch.payload.remove_protected_path_prefixes {
        candidate.protected_path_prefixes.remove(prefix);
    }
    for prefix in &patch.payload.add_protected_path_prefixes {
        candidate.protected_path_prefixes.insert(prefix.clone());
    }

    for mount_id in &patch.payload.remove_locked_mount_ids {
        candidate.locked_mount_ids.remove(mount_id);
    }
    for mount_id in &patch.payload.add_locked_mount_ids {
        candidate.locked_mount_ids.insert(mount_id.clone());
    }

    for mount_id in &patch.payload.remove_layers {
        if candidate.layers.remove(mount_id).is_none() {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetLayer,
                subject: mount_id.clone(),
                message: format!("cannot remove missing layer '{mount_id}'"),
            });
        }
    }
    for (mount_id, layer) in &patch.payload.update_layers {
        if !candidate.layers.contains_key(mount_id) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetLayer,
                subject: mount_id.clone(),
                message: format!("cannot update missing layer '{mount_id}'"),
            });
        } else {
            candidate.layers.insert(mount_id.clone(), layer.clone());
        }
    }
    for (mount_id, layer) in &patch.payload.add_layers {
        if candidate.layers.contains_key(mount_id) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::DuplicateLayerAddition,
                subject: mount_id.clone(),
                message: format!("cannot add already existing layer '{mount_id}'"),
            });
        } else {
            candidate.layers.insert(mount_id.clone(), layer.clone());
        }
    }

    for path in &patch.payload.remove_assets {
        if candidate.assets.remove(path).is_none() {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetAsset,
                subject: path.clone(),
                message: format!("cannot remove missing asset '{path}'"),
            });
        }
    }
    for (path, ownership) in &patch.payload.update_assets {
        if !candidate.assets.contains_key(path) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetAsset,
                subject: path.clone(),
                message: format!("cannot update missing asset '{path}'"),
            });
        } else {
            candidate.assets.insert(path.clone(), ownership.clone());
        }
    }
    for (path, ownership) in &patch.payload.add_assets {
        if candidate.assets.contains_key(path) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::DuplicateAssetAddition,
                subject: path.clone(),
                message: format!("cannot add already existing asset '{path}'"),
            });
        } else {
            candidate.assets.insert(path.clone(), ownership.clone());
        }
    }

    for path in &patch.payload.remove_conflicts {
        if candidate.conflicts.remove(path).is_none() {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetConflict,
                subject: path.clone(),
                message: format!("cannot remove missing conflict '{path}'"),
            });
        }
    }
    for (path, conflict) in &patch.payload.update_conflicts {
        if !candidate.conflicts.contains_key(path) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::MissingTargetConflict,
                subject: path.clone(),
                message: format!("cannot update missing conflict '{path}'"),
            });
        } else {
            candidate.conflicts.insert(path.clone(), conflict.clone());
        }
    }
    for (path, conflict) in &patch.payload.add_conflicts {
        if candidate.conflicts.contains_key(path) {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::DuplicateConflictAddition,
                subject: path.clone(),
                message: format!("cannot add already existing conflict '{path}'"),
            });
        } else {
            candidate.conflicts.insert(path.clone(), conflict.clone());
        }
    }

    if !high_risk_conflict_approved {
        let policy = candidate.conflict_policy;
        for (path, conflict) in &candidate.conflicts {
            let violates_same_priority = policy.forbid_same_priority_mod_conflict
                && (conflict.kind == AssetShadowKind::SamePriorityModConflict
                    || !conflict.same_priority_contenders.is_empty());
            let violates_mod_vs_mod = policy.forbid_mod_vs_mod_conflict
                && conflict.kind == AssetShadowKind::ModVsModConflict;
            let violates_patch_over_mod = policy.forbid_patch_overrides_mod
                && (conflict.kind == AssetShadowKind::PatchOverridesMod
                    || conflict.shadowed_by_patch);
            if violates_same_priority || violates_mod_vs_mod || violates_patch_over_mod {
                issues.push(ModOverlayDiffIssue {
                    code: ModOverlayDiffIssueCode::HighRiskConflictViolation,
                    subject: path.clone(),
                    message: format!(
                        "shadow conflict '{}' on '{}' violates active conflict_policy",
                        conflict.kind.as_str(),
                        path
                    ),
                });
            }
        }
        if candidate.conflicts.len() > policy.max_allowed_conflicts as usize {
            issues.push(ModOverlayDiffIssue {
                code: ModOverlayDiffIssueCode::ConflictLimitExceeded,
                subject: String::from("conflicts"),
                message: format!(
                    "resulting conflict count {} exceeds max_allowed_conflicts {}",
                    candidate.conflicts.len(),
                    policy.max_allowed_conflicts
                ),
            });
        }
    }

    candidate.snapshot_digest_blake3 = compute_snapshot_digest(&candidate);
    if let Err(err) = candidate.validate_integrity() {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::InvalidSnapshot,
            subject: candidate.workspace_id.clone(),
            message: err.to_string(),
        });
    } else if candidate.snapshot_digest_blake3 != patch.target_snapshot_digest_blake3 {
        issues.push(ModOverlayDiffIssue {
            code: ModOverlayDiffIssueCode::TargetDigestMismatch,
            subject: String::from("target_snapshot_digest_blake3"),
            message: format!(
                "computed target digest {} does not match patch target digest {}",
                hex32_serde::encode_hex32(&candidate.snapshot_digest_blake3),
                hex32_serde::encode_hex32(&patch.target_snapshot_digest_blake3),
            ),
        });
    }

    PatchEvaluation {
        idempotent_replay: false,
        issues,
        candidate: Some(candidate),
    }
}

fn diff_btreemap<V: Clone + PartialEq>(
    base: &BTreeMap<String, V>,
    target: &BTreeMap<String, V>,
) -> (BTreeMap<String, V>, BTreeSet<String>, BTreeMap<String, V>) {
    let mut added = BTreeMap::new();
    let mut removed = BTreeSet::new();
    let mut updated = BTreeMap::new();

    for (key, base_val) in base {
        match target.get(key) {
            None => {
                removed.insert(key.clone());
            }
            Some(target_val) if target_val != base_val => {
                updated.insert(key.clone(), target_val.clone());
            }
            Some(_) => {}
        }
    }
    for (key, target_val) in target {
        if !base.contains_key(key) {
            added.insert(key.clone(), target_val.clone());
        }
    }
    (added, removed, updated)
}

#[allow(clippy::too_many_arguments)]
fn collect_map_delta_conflicts<V: PartialEq>(
    left_add: &BTreeMap<String, V>,
    left_remove: &BTreeSet<String>,
    left_update: &BTreeMap<String, V>,
    right_add: &BTreeMap<String, V>,
    right_remove: &BTreeSet<String>,
    right_update: &BTreeMap<String, V>,
    kind: ModOverlayDiffConflictKind,
    label: &str,
    out: &mut Vec<ModOverlayDiffConflict>,
) {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(left_add.keys().map(String::as_str));
    all_keys.extend(left_remove.iter().map(String::as_str));
    all_keys.extend(left_update.keys().map(String::as_str));
    all_keys.extend(right_add.keys().map(String::as_str));
    all_keys.extend(right_remove.iter().map(String::as_str));
    all_keys.extend(right_update.keys().map(String::as_str));

    for key in all_keys {
        let l_added = left_add.get(key);
        let l_removed = left_remove.contains(key);
        let l_updated = left_update.get(key);

        let r_added = right_add.get(key);
        let r_removed = right_remove.contains(key);
        let r_updated = right_update.get(key);

        let left_touched = l_added.is_some() || l_removed || l_updated.is_some();
        let right_touched = r_added.is_some() || r_removed || r_updated.is_some();
        if !left_touched || !right_touched {
            continue;
        }

        let identical = match (l_added, l_removed, l_updated, r_added, r_removed, r_updated) {
            (Some(lv), false, None, Some(rv), false, None) => lv == rv,
            (None, true, None, None, true, None) => true,
            (None, false, Some(lv), None, false, Some(rv)) => lv == rv,
            _ => false,
        };
        if !identical {
            out.push(ModOverlayDiffConflict {
                kind,
                subject: key.to_owned(),
                detail: format!("conflicting concurrent mutations on {label} '{key}'"),
            });
        }
    }
}

fn validate_payload_syntax(
    payload: &ModOverlayDiffDeltaPayload,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    if payload.add_protected_path_prefixes.len() > MAX_OVERLAY_PROTECTED_PATH_PREFIXES {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "add_protected_path_prefixes",
            limit: MAX_OVERLAY_PROTECTED_PATH_PREFIXES,
            found: payload.add_protected_path_prefixes.len(),
        });
    }
    if payload.remove_protected_path_prefixes.len() > MAX_OVERLAY_PROTECTED_PATH_PREFIXES {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "remove_protected_path_prefixes",
            limit: MAX_OVERLAY_PROTECTED_PATH_PREFIXES,
            found: payload.remove_protected_path_prefixes.len(),
        });
    }
    for prefix in payload
        .add_protected_path_prefixes
        .iter()
        .chain(payload.remove_protected_path_prefixes.iter())
    {
        let canonical = validate_overlay_protected_prefix(prefix)?;
        if canonical != *prefix {
            return Err(ModOverlayDiffDeltaPatchError::InvalidVirtualPath {
                field: "protected_path_prefix",
                value: prefix.clone(),
                reason: format!("must already be normalized as '{canonical}'"),
            });
        }
    }
    if !payload
        .add_protected_path_prefixes
        .is_disjoint(&payload.remove_protected_path_prefixes)
    {
        return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: String::from(
                "add_protected_path_prefixes and remove_protected_path_prefixes must be disjoint",
            ),
        });
    }

    if payload.add_locked_mount_ids.len() > MAX_OVERLAY_LOCKED_MOUNT_IDS {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "add_locked_mount_ids",
            limit: MAX_OVERLAY_LOCKED_MOUNT_IDS,
            found: payload.add_locked_mount_ids.len(),
        });
    }
    if payload.remove_locked_mount_ids.len() > MAX_OVERLAY_LOCKED_MOUNT_IDS {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field: "remove_locked_mount_ids",
            limit: MAX_OVERLAY_LOCKED_MOUNT_IDS,
            found: payload.remove_locked_mount_ids.len(),
        });
    }
    for mount_id in payload
        .add_locked_mount_ids
        .iter()
        .chain(payload.remove_locked_mount_ids.iter())
    {
        validate_overlay_mount_id(mount_id)?;
    }
    if !payload
        .add_locked_mount_ids
        .is_disjoint(&payload.remove_locked_mount_ids)
    {
        return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
            detail: String::from(
                "add_locked_mount_ids and remove_locked_mount_ids must be disjoint",
            ),
        });
    }

    validate_disjoint_map_ops(
        &payload.add_layers,
        &payload.remove_layers,
        &payload.update_layers,
        "layers",
        MAX_OVERLAY_LAYERS,
    )?;
    for (mount_id, layer) in payload
        .add_layers
        .iter()
        .chain(payload.update_layers.iter())
    {
        validate_overlay_mount_id(mount_id)?;
        if layer.mount_id != *mount_id {
            return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
                detail: format!(
                    "layer delta key '{mount_id}' does not match layer.mount_id '{}'",
                    layer.mount_id
                ),
            });
        }
        validate_layer_ref(layer)?;
    }
    for mount_id in &payload.remove_layers {
        validate_overlay_mount_id(mount_id)?;
    }

    validate_disjoint_map_ops(
        &payload.add_assets,
        &payload.remove_assets,
        &payload.update_assets,
        "assets",
        MAX_OVERLAY_ASSETS,
    )?;
    for (path, ownership) in payload
        .add_assets
        .iter()
        .chain(payload.update_assets.iter())
    {
        validate_asset_ownership(path, ownership)?;
    }
    for path in &payload.remove_assets {
        validate_canonical_asset_path("remove_assets", path)?;
    }

    validate_disjoint_map_ops(
        &payload.add_conflicts,
        &payload.remove_conflicts,
        &payload.update_conflicts,
        "conflicts",
        MAX_OVERLAY_CONFLICTS,
    )?;
    for (path, conflict) in payload
        .add_conflicts
        .iter()
        .chain(payload.update_conflicts.iter())
    {
        validate_shadow_conflict(path, conflict)?;
    }
    for path in &payload.remove_conflicts {
        validate_canonical_asset_path("remove_conflicts", path)?;
    }

    Ok(())
}

fn validate_disjoint_map_ops<V>(
    added: &BTreeMap<String, V>,
    removed: &BTreeSet<String>,
    updated: &BTreeMap<String, V>,
    field: &'static str,
    limit: usize,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    if added.len() > limit {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field,
            limit,
            found: added.len(),
        });
    }
    if removed.len() > limit {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field,
            limit,
            found: removed.len(),
        });
    }
    if updated.len() > limit {
        return Err(ModOverlayDiffDeltaPatchError::LimitExceeded {
            field,
            limit,
            found: updated.len(),
        });
    }
    for key in added.keys() {
        if removed.contains(key) || updated.contains_key(key) {
            return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
                detail: format!("{field} key '{key}' appears in multiple delta buckets"),
            });
        }
    }
    for key in removed {
        if updated.contains_key(key) {
            return Err(ModOverlayDiffDeltaPatchError::PatchConsistencyViolation {
                detail: format!("{field} key '{key}' appears in both remove and update buckets"),
            });
        }
    }
    Ok(())
}

fn compute_delta_stats(payload: &ModOverlayDiffDeltaPayload) -> ModOverlayDiffDeltaStats {
    ModOverlayDiffDeltaStats {
        added_layers: u32::try_from(payload.add_layers.len()).unwrap_or(u32::MAX),
        removed_layers: u32::try_from(payload.remove_layers.len()).unwrap_or(u32::MAX),
        updated_layers: u32::try_from(payload.update_layers.len()).unwrap_or(u32::MAX),
        added_assets: u32::try_from(payload.add_assets.len()).unwrap_or(u32::MAX),
        removed_assets: u32::try_from(payload.remove_assets.len()).unwrap_or(u32::MAX),
        updated_assets: u32::try_from(payload.update_assets.len()).unwrap_or(u32::MAX),
        added_conflicts: u32::try_from(payload.add_conflicts.len()).unwrap_or(u32::MAX),
        removed_conflicts: u32::try_from(payload.remove_conflicts.len()).unwrap_or(u32::MAX),
        updated_conflicts: u32::try_from(payload.update_conflicts.len()).unwrap_or(u32::MAX),
        protected_path_prefix_changes: u32::try_from(
            payload.add_protected_path_prefixes.len()
                + payload.remove_protected_path_prefixes.len(),
        )
        .unwrap_or(u32::MAX),
        locked_mount_id_changes: u32::try_from(
            payload.add_locked_mount_ids.len() + payload.remove_locked_mount_ids.len(),
        )
        .unwrap_or(u32::MAX),
        conflict_policy_changed: payload.conflict_policy_change.is_some(),
        source_audit_digest_changed: payload.source_audit_digest_change.is_some(),
    }
}

fn ensure_payload_size(bytes: usize) -> Result<(), ModOverlayDiffDeltaPatchError> {
    if bytes > MAX_MOD_OVERLAY_DIFF_DELTA_BYTES {
        return Err(ModOverlayDiffDeltaPatchError::PayloadTooLarge {
            bytes,
            limit: MAX_MOD_OVERLAY_DIFF_DELTA_BYTES,
        });
    }
    Ok(())
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.update(&[1]);
            hash_str(hasher, text);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hasher.update(&(set.len() as u64).to_le_bytes());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_conflict_policy(hasher: &mut blake3::Hasher, policy: &ModOverlayConflictPolicy) {
    hasher.update(&[u8::from(policy.forbid_same_priority_mod_conflict)]);
    hasher.update(&[u8::from(policy.forbid_mod_vs_mod_conflict)]);
    hasher.update(&[u8::from(policy.forbid_patch_overrides_mod)]);
    hasher.update(&policy.max_allowed_conflicts.to_le_bytes());
}

fn hash_layer_ref(hasher: &mut blake3::Hasher, layer: &OverlayLayerRef) {
    hash_str(hasher, &layer.mount_id);
    let kind_tag: u8 = match layer.kind {
        OverlayLayerKind::Base => 0,
        OverlayLayerKind::Dlc => 1,
        OverlayLayerKind::Mod => 2,
        OverlayLayerKind::Patch => 3,
    };
    hasher.update(&[kind_tag]);
    let (tier_tag, tier_prio) = match layer.tier {
        MountLayerTier::Base => (0_u8, 0_i32),
        MountLayerTier::Dlc(p) => (1_u8, p),
        MountLayerTier::Mod(p) => (2_u8, p),
        MountLayerTier::Patch(p) => (3_u8, p),
    };
    hasher.update(&[tier_tag]);
    hasher.update(&tier_prio.to_le_bytes());
    hasher.update(&layer.priority.to_le_bytes());
    hash_opt_str(hasher, layer.mod_id.as_ref().map(ModId::as_str));
    match &layer.version {
        Some(ver) => {
            hasher.update(&[1]);
            hasher.update(&ver.major.to_le_bytes());
            hasher.update(&ver.minor.to_le_bytes());
            hasher.update(&ver.patch.to_le_bytes());
            hash_opt_str(hasher, ver.pre.as_deref());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn shadow_kind_tag(kind: AssetShadowKind) -> u8 {
    match kind {
        AssetShadowKind::Uncontested => 0,
        AssetShadowKind::DlcOverridesBase => 1,
        AssetShadowKind::ModOverridesBase => 2,
        AssetShadowKind::ModVsModConflict => 3,
        AssetShadowKind::SamePriorityModConflict => 4,
        AssetShadowKind::PatchOverridesMod => 5,
        AssetShadowKind::PatchOverridesBase => 6,
        AssetShadowKind::LayerOverride => 7,
    }
}

fn hash_asset_ownership(hasher: &mut blake3::Hasher, ownership: &AssetOverlayOwnership) {
    hash_str(hasher, &ownership.path);
    hash_layer_ref(hasher, &ownership.winner);
    hasher.update(&(ownership.shadowed.len() as u64).to_le_bytes());
    for layer in &ownership.shadowed {
        hash_layer_ref(hasher, layer);
    }
    hasher.update(&[shadow_kind_tag(ownership.kind)]);
    hash_str(hasher, &ownership.winning_content_blake3);
    hasher.update(&ownership.winning_byte_len.to_le_bytes());
}

fn hash_shadow_conflict(hasher: &mut blake3::Hasher, conflict: &AssetShadowConflict) {
    hash_str(hasher, &conflict.path);
    hasher.update(&[shadow_kind_tag(conflict.kind)]);
    hash_layer_ref(hasher, &conflict.winner);
    hasher.update(&(conflict.contending_mods.len() as u64).to_le_bytes());
    for contender in &conflict.contending_mods {
        hash_layer_ref(hasher, contender);
    }
    hasher.update(&(conflict.same_priority_contenders.len() as u64).to_le_bytes());
    for mount_id in &conflict.same_priority_contenders {
        hash_str(hasher, mount_id);
    }
    hasher.update(&[u8::from(conflict.shadowed_by_patch)]);
}

fn hash_delta_stats(hasher: &mut blake3::Hasher, stats: &ModOverlayDiffDeltaStats) {
    hasher.update(&stats.added_layers.to_le_bytes());
    hasher.update(&stats.removed_layers.to_le_bytes());
    hasher.update(&stats.updated_layers.to_le_bytes());
    hasher.update(&stats.added_assets.to_le_bytes());
    hasher.update(&stats.removed_assets.to_le_bytes());
    hasher.update(&stats.updated_assets.to_le_bytes());
    hasher.update(&stats.added_conflicts.to_le_bytes());
    hasher.update(&stats.removed_conflicts.to_le_bytes());
    hasher.update(&stats.updated_conflicts.to_le_bytes());
    hasher.update(&stats.protected_path_prefix_changes.to_le_bytes());
    hasher.update(&stats.locked_mount_id_changes.to_le_bytes());
    hasher.update(&[u8::from(stats.conflict_policy_changed)]);
    hasher.update(&[u8::from(stats.source_audit_digest_changed)]);
}

fn compute_snapshot_digest(snapshot: &ModOverlayDiffSnapshot) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_SNAPSHOT_DIGEST_DOMAIN);
    hasher.update(&snapshot.schema_version.to_le_bytes());
    hash_str(&mut hasher, &snapshot.workspace_id);
    hasher.update(&snapshot.revision.to_le_bytes());
    match snapshot.source_audit_digest_blake3 {
        Some(digest) => {
            hasher.update(&[1]);
            hasher.update(&digest);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_conflict_policy(&mut hasher, &snapshot.conflict_policy);
    hash_str_set(&mut hasher, &snapshot.protected_path_prefixes);
    hash_str_set(&mut hasher, &snapshot.locked_mount_ids);

    hasher.update(&(snapshot.layers.len() as u64).to_le_bytes());
    for (mount_id, layer) in &snapshot.layers {
        hash_str(&mut hasher, mount_id);
        hash_layer_ref(&mut hasher, layer);
    }

    hasher.update(&(snapshot.assets.len() as u64).to_le_bytes());
    for (path, ownership) in &snapshot.assets {
        hash_str(&mut hasher, path);
        hash_asset_ownership(&mut hasher, ownership);
    }

    hasher.update(&(snapshot.conflicts.len() as u64).to_le_bytes());
    for (path, conflict) in &snapshot.conflicts {
        hash_str(&mut hasher, path);
        hash_shadow_conflict(&mut hasher, conflict);
    }

    *hasher.finalize().as_bytes()
}

fn compute_delta_payload_digest(payload: &ModOverlayDiffDeltaPayload) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_PAYLOAD_DIGEST_DOMAIN);
    match payload.source_audit_digest_change {
        None => {
            hasher.update(&[0]);
        }
        Some(ModOverlaySourceAuditDigestChange::Set(digest)) => {
            hasher.update(&[1]);
            hasher.update(&digest);
        }
        Some(ModOverlaySourceAuditDigestChange::Clear) => {
            hasher.update(&[2]);
        }
    }
    match &payload.conflict_policy_change {
        None => {
            hasher.update(&[0]);
        }
        Some(policy) => {
            hasher.update(&[1]);
            hash_conflict_policy(&mut hasher, policy);
        }
    }
    hash_str_set(&mut hasher, &payload.add_protected_path_prefixes);
    hash_str_set(&mut hasher, &payload.remove_protected_path_prefixes);
    hash_str_set(&mut hasher, &payload.add_locked_mount_ids);
    hash_str_set(&mut hasher, &payload.remove_locked_mount_ids);

    hasher.update(&(payload.add_layers.len() as u64).to_le_bytes());
    for (key, layer) in &payload.add_layers {
        hash_str(&mut hasher, key);
        hash_layer_ref(&mut hasher, layer);
    }
    hash_str_set(&mut hasher, &payload.remove_layers);
    hasher.update(&(payload.update_layers.len() as u64).to_le_bytes());
    for (key, layer) in &payload.update_layers {
        hash_str(&mut hasher, key);
        hash_layer_ref(&mut hasher, layer);
    }

    hasher.update(&(payload.add_assets.len() as u64).to_le_bytes());
    for (key, ownership) in &payload.add_assets {
        hash_str(&mut hasher, key);
        hash_asset_ownership(&mut hasher, ownership);
    }
    hash_str_set(&mut hasher, &payload.remove_assets);
    hasher.update(&(payload.update_assets.len() as u64).to_le_bytes());
    for (key, ownership) in &payload.update_assets {
        hash_str(&mut hasher, key);
        hash_asset_ownership(&mut hasher, ownership);
    }

    hasher.update(&(payload.add_conflicts.len() as u64).to_le_bytes());
    for (key, conflict) in &payload.add_conflicts {
        hash_str(&mut hasher, key);
        hash_shadow_conflict(&mut hasher, conflict);
    }
    hash_str_set(&mut hasher, &payload.remove_conflicts);
    hasher.update(&(payload.update_conflicts.len() as u64).to_le_bytes());
    for (key, conflict) in &payload.update_conflicts {
        hash_str(&mut hasher, key);
        hash_shadow_conflict(&mut hasher, conflict);
    }

    *hasher.finalize().as_bytes()
}

fn compute_delta_patch_digest(patch: &ModOverlayDiffDeltaPatch) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_PATCH_DIGEST_DOMAIN);
    hasher.update(&patch.schema_version.to_le_bytes());
    hash_str(&mut hasher, &patch.patch_id);
    hash_str(&mut hasher, &patch.workspace_id);
    hasher.update(&patch.base_revision.to_le_bytes());
    hasher.update(&patch.target_revision.to_le_bytes());
    hasher.update(&patch.base_snapshot_digest_blake3);
    hasher.update(&patch.target_snapshot_digest_blake3);
    hash_delta_stats(&mut hasher, &patch.stats);
    hasher.update(&patch.payload_digest_blake3);
    *hasher.finalize().as_bytes()
}

fn compute_rollback_plan_digest(plan: &ModOverlayDiffRollbackPlan) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_ROLLBACK_DIGEST_DOMAIN);
    hasher.update(&plan.schema_version.to_le_bytes());
    hash_str(&mut hasher, &plan.forward_patch_id);
    hasher.update(&plan.forward_patch_digest_blake3);
    hasher.update(&plan.rollback_patch.patch_digest_blake3);
    *hasher.finalize().as_bytes()
}

fn hash_issues(hasher: &mut blake3::Hasher, issues: &[ModOverlayDiffIssue]) {
    hasher.update(&(issues.len() as u64).to_le_bytes());
    for issue in issues {
        hash_str(hasher, issue.code.as_str());
        hash_str(hasher, &issue.subject);
        hash_str(hasher, &issue.message);
    }
}

fn compute_preflight_report_digest(report: &ModOverlayDiffPreflightReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
    hash_str(&mut hasher, "preflight");
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    hash_str(&mut hasher, report.status.as_str());
    hash_issues(&mut hasher, &report.issues);
    *hasher.finalize().as_bytes()
}

fn compute_diagnostic_report_digest(report: &ModOverlayDiffDiagnosticReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diagnostic");
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    hasher.update(&[u8::from(report.applicable)]);
    hasher.update(&[u8::from(report.idempotent_replay)]);
    hash_delta_stats(&mut hasher, &report.stats);
    hash_issues(&mut hasher, &report.issues);
    *hasher.finalize().as_bytes()
}

fn compute_verification_report_digest(report: &ModOverlayDiffVerificationReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_DELTA_VERIFICATION_DIGEST_DOMAIN);
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.patch_id);
    hasher.update(&[u8::from(report.verified)]);
    hasher.update(&[u8::from(report.idempotent_replay)]);
    hasher.update(&report.expected_target_digest_blake3);
    hasher.update(&report.computed_target_digest_blake3);
    hash_issues(&mut hasher, &report.issues);
    *hasher.finalize().as_bytes()
}

fn compute_conflict_report_digest(report: &ModOverlayDiffConflictReport) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_OVERLAY_DIFF_CONFLICT_REPORT_DIGEST_DOMAIN);
    hasher.update(&report.schema_version.to_le_bytes());
    hash_str(&mut hasher, &report.left_patch_id);
    hash_str(&mut hasher, &report.right_patch_id);
    hasher.update(&[u8::from(report.has_conflicts)]);
    hasher.update(&(report.conflicts.len() as u64).to_le_bytes());
    for item in &report.conflicts {
        hash_str(&mut hasher, item.kind.as_str());
        hash_str(&mut hasher, &item.subject);
        hash_str(&mut hasher, &item.detail);
    }
    *hasher.finalize().as_bytes()
}

fn encode_ron_canonical_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let encoded = ron::ser::to_string_pretty(value, config).map_err(|err| {
        ModOverlayDiffDeltaPatchError::CodecError {
            format: "ron",
            message: err.to_string(),
        }
    })?;
    out.clear();
    out.reserve(encoded.len() + 1);
    for ch in encoded.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    ensure_payload_size(out.len())
}

fn decode_ron_str<T: for<'de> Deserialize<'de>>(
    input: &str,
) -> Result<T, ModOverlayDiffDeltaPatchError> {
    ensure_payload_size(input.len())?;
    ron::from_str(input).map_err(|err| ModOverlayDiffDeltaPatchError::CodecError {
        format: "ron",
        message: err.to_string(),
    })
}

fn write_json_str(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_bool(value: bool, out: &mut String) {
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_hex32(bytes: &[u8; 32], out: &mut String) {
    write_json_str(&hex32_serde::encode_hex32(bytes), out);
}

fn write_json_opt_hex32(value: Option<&[u8; 32]>, out: &mut String) {
    match value {
        Some(bytes) => write_json_hex32(bytes, out),
        None => out.push_str("null"),
    }
}

fn write_json_opt_str(value: Option<&str>, out: &mut String) {
    match value {
        Some(text) => write_json_str(text, out),
        None => out.push_str("null"),
    }
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_json_str_slice(items: &[String], out: &mut String) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_conflict_policy_json(policy: &ModOverlayConflictPolicy, out: &mut String) {
    out.push('{');
    out.push_str("\"forbid_same_priority_mod_conflict\":");
    write_json_bool(policy.forbid_same_priority_mod_conflict, out);
    out.push_str(",\"forbid_mod_vs_mod_conflict\":");
    write_json_bool(policy.forbid_mod_vs_mod_conflict, out);
    out.push_str(",\"forbid_patch_overrides_mod\":");
    write_json_bool(policy.forbid_patch_overrides_mod, out);
    out.push_str(",\"max_allowed_conflicts\":");
    let _ = write!(out, "{}", policy.max_allowed_conflicts);
    out.push('}');
}

fn write_mount_tier_json(tier: MountLayerTier, out: &mut String) {
    out.push('{');
    match tier {
        MountLayerTier::Base => {
            out.push_str("\"kind\":\"base\",\"priority\":0");
        }
        MountLayerTier::Dlc(p) => {
            out.push_str("\"kind\":\"dlc\",\"priority\":");
            let _ = write!(out, "{p}");
        }
        MountLayerTier::Mod(p) => {
            out.push_str("\"kind\":\"mod\",\"priority\":");
            let _ = write!(out, "{p}");
        }
        MountLayerTier::Patch(p) => {
            out.push_str("\"kind\":\"patch\",\"priority\":");
            let _ = write!(out, "{p}");
        }
    }
    out.push('}');
}

fn write_semver_json(ver: &ModSemVer, out: &mut String) {
    out.push('{');
    out.push_str("\"major\":");
    let _ = write!(out, "{}", ver.major);
    out.push_str(",\"minor\":");
    let _ = write!(out, "{}", ver.minor);
    out.push_str(",\"patch\":");
    let _ = write!(out, "{}", ver.patch);
    out.push_str(",\"pre\":");
    write_json_opt_str(ver.pre.as_deref(), out);
    out.push('}');
}

fn write_layer_ref_json(layer: &OverlayLayerRef, out: &mut String) {
    out.push('{');
    out.push_str("\"mount_id\":");
    write_json_str(&layer.mount_id, out);
    out.push_str(",\"kind\":");
    write_json_str(layer.kind.as_str(), out);
    out.push_str(",\"tier\":");
    write_mount_tier_json(layer.tier, out);
    out.push_str(",\"priority\":");
    let _ = write!(out, "{}", layer.priority);
    out.push_str(",\"mod_id\":");
    write_json_opt_str(layer.mod_id.as_ref().map(ModId::as_str), out);
    out.push_str(",\"version\":");
    match &layer.version {
        Some(ver) => write_semver_json(ver, out),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_asset_ownership_json(ownership: &AssetOverlayOwnership, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&ownership.path, out);
    out.push_str(",\"winner\":");
    write_layer_ref_json(&ownership.winner, out);
    out.push_str(",\"shadowed\":[");
    for (idx, layer) in ownership.shadowed.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_layer_ref_json(layer, out);
    }
    out.push_str("],\"kind\":");
    write_json_str(ownership.kind.as_str(), out);
    out.push_str(",\"winning_content_blake3\":");
    write_json_str(&ownership.winning_content_blake3, out);
    out.push_str(",\"winning_byte_len\":");
    let _ = write!(out, "{}", ownership.winning_byte_len);
    out.push('}');
}

fn write_shadow_conflict_json(conflict: &AssetShadowConflict, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&conflict.path, out);
    out.push_str(",\"kind\":");
    write_json_str(conflict.kind.as_str(), out);
    out.push_str(",\"winner\":");
    write_layer_ref_json(&conflict.winner, out);
    out.push_str(",\"contending_mods\":[");
    for (idx, layer) in conflict.contending_mods.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_layer_ref_json(layer, out);
    }
    out.push_str("],\"same_priority_contenders\":");
    write_json_str_slice(&conflict.same_priority_contenders, out);
    out.push_str(",\"shadowed_by_patch\":");
    write_json_bool(conflict.shadowed_by_patch, out);
    out.push('}');
}

fn write_layer_map_json(map: &BTreeMap<String, OverlayLayerRef>, out: &mut String) {
    out.push('{');
    for (idx, (key, layer)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(key, out);
        out.push(':');
        write_layer_ref_json(layer, out);
    }
    out.push('}');
}

fn write_asset_map_json(map: &BTreeMap<String, AssetOverlayOwnership>, out: &mut String) {
    out.push('{');
    for (idx, (key, ownership)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(key, out);
        out.push(':');
        write_asset_ownership_json(ownership, out);
    }
    out.push('}');
}

fn write_conflict_map_json(map: &BTreeMap<String, AssetShadowConflict>, out: &mut String) {
    out.push('{');
    for (idx, (key, conflict)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(key, out);
        out.push(':');
        write_shadow_conflict_json(conflict, out);
    }
    out.push('}');
}

fn write_snapshot_json(snapshot: &ModOverlayDiffSnapshot, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", snapshot.schema_version);
    out.push_str(",\"workspace_id\":");
    write_json_str(&snapshot.workspace_id, out);
    out.push_str(",\"revision\":");
    let _ = write!(out, "{}", snapshot.revision);
    out.push_str(",\"source_audit_digest_blake3\":");
    write_json_opt_hex32(snapshot.source_audit_digest_blake3.as_ref(), out);
    out.push_str(",\"conflict_policy\":");
    write_conflict_policy_json(&snapshot.conflict_policy, out);
    out.push_str(",\"protected_path_prefixes\":");
    write_json_str_set(&snapshot.protected_path_prefixes, out);
    out.push_str(",\"locked_mount_ids\":");
    write_json_str_set(&snapshot.locked_mount_ids, out);
    out.push_str(",\"layers\":");
    write_layer_map_json(&snapshot.layers, out);
    out.push_str(",\"assets\":");
    write_asset_map_json(&snapshot.assets, out);
    out.push_str(",\"conflicts\":");
    write_conflict_map_json(&snapshot.conflicts, out);
    out.push_str(",\"snapshot_digest_blake3\":");
    write_json_hex32(&snapshot.snapshot_digest_blake3, out);
    out.push_str("}\n");
}

fn write_stats_json(stats: &ModOverlayDiffDeltaStats, out: &mut String) {
    out.push('{');
    out.push_str("\"added_layers\":");
    let _ = write!(out, "{}", stats.added_layers);
    out.push_str(",\"removed_layers\":");
    let _ = write!(out, "{}", stats.removed_layers);
    out.push_str(",\"updated_layers\":");
    let _ = write!(out, "{}", stats.updated_layers);
    out.push_str(",\"added_assets\":");
    let _ = write!(out, "{}", stats.added_assets);
    out.push_str(",\"removed_assets\":");
    let _ = write!(out, "{}", stats.removed_assets);
    out.push_str(",\"updated_assets\":");
    let _ = write!(out, "{}", stats.updated_assets);
    out.push_str(",\"added_conflicts\":");
    let _ = write!(out, "{}", stats.added_conflicts);
    out.push_str(",\"removed_conflicts\":");
    let _ = write!(out, "{}", stats.removed_conflicts);
    out.push_str(",\"updated_conflicts\":");
    let _ = write!(out, "{}", stats.updated_conflicts);
    out.push_str(",\"protected_path_prefix_changes\":");
    let _ = write!(out, "{}", stats.protected_path_prefix_changes);
    out.push_str(",\"locked_mount_id_changes\":");
    let _ = write!(out, "{}", stats.locked_mount_id_changes);
    out.push_str(",\"conflict_policy_changed\":");
    write_json_bool(stats.conflict_policy_changed, out);
    out.push_str(",\"source_audit_digest_changed\":");
    write_json_bool(stats.source_audit_digest_changed, out);
    out.push('}');
}

fn write_payload_json(payload: &ModOverlayDiffDeltaPayload, out: &mut String) {
    out.push('{');
    out.push_str("\"source_audit_digest_change\":");
    match payload.source_audit_digest_change {
        None => out.push_str("null"),
        Some(ModOverlaySourceAuditDigestChange::Set(digest)) => {
            out.push_str("{\"op\":\"set\",\"digest_blake3\":");
            write_json_hex32(&digest, out);
            out.push('}');
        }
        Some(ModOverlaySourceAuditDigestChange::Clear) => {
            out.push_str("{\"op\":\"clear\"}");
        }
    }
    out.push_str(",\"conflict_policy_change\":");
    match &payload.conflict_policy_change {
        Some(policy) => write_conflict_policy_json(policy, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"add_protected_path_prefixes\":");
    write_json_str_set(&payload.add_protected_path_prefixes, out);
    out.push_str(",\"remove_protected_path_prefixes\":");
    write_json_str_set(&payload.remove_protected_path_prefixes, out);
    out.push_str(",\"add_locked_mount_ids\":");
    write_json_str_set(&payload.add_locked_mount_ids, out);
    out.push_str(",\"remove_locked_mount_ids\":");
    write_json_str_set(&payload.remove_locked_mount_ids, out);
    out.push_str(",\"add_layers\":");
    write_layer_map_json(&payload.add_layers, out);
    out.push_str(",\"remove_layers\":");
    write_json_str_set(&payload.remove_layers, out);
    out.push_str(",\"update_layers\":");
    write_layer_map_json(&payload.update_layers, out);
    out.push_str(",\"add_assets\":");
    write_asset_map_json(&payload.add_assets, out);
    out.push_str(",\"remove_assets\":");
    write_json_str_set(&payload.remove_assets, out);
    out.push_str(",\"update_assets\":");
    write_asset_map_json(&payload.update_assets, out);
    out.push_str(",\"add_conflicts\":");
    write_conflict_map_json(&payload.add_conflicts, out);
    out.push_str(",\"remove_conflicts\":");
    write_json_str_set(&payload.remove_conflicts, out);
    out.push_str(",\"update_conflicts\":");
    write_conflict_map_json(&payload.update_conflicts, out);
    out.push('}');
}

fn write_patch_json_inline(patch: &ModOverlayDiffDeltaPatch, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", patch.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(&patch.patch_id, out);
    out.push_str(",\"workspace_id\":");
    write_json_str(&patch.workspace_id, out);
    out.push_str(",\"base_revision\":");
    let _ = write!(out, "{}", patch.base_revision);
    out.push_str(",\"target_revision\":");
    let _ = write!(out, "{}", patch.target_revision);
    out.push_str(",\"base_snapshot_digest_blake3\":");
    write_json_hex32(&patch.base_snapshot_digest_blake3, out);
    out.push_str(",\"target_snapshot_digest_blake3\":");
    write_json_hex32(&patch.target_snapshot_digest_blake3, out);
    out.push_str(",\"stats\":");
    write_stats_json(&patch.stats, out);
    out.push_str(",\"payload\":");
    write_payload_json(&patch.payload, out);
    out.push_str(",\"payload_digest_blake3\":");
    write_json_hex32(&patch.payload_digest_blake3, out);
    out.push_str(",\"patch_digest_blake3\":");
    write_json_hex32(&patch.patch_digest_blake3, out);
    out.push('}');
}

fn write_patch_json(patch: &ModOverlayDiffDeltaPatch, out: &mut String) {
    write_patch_json_inline(patch, out);
    out.push('\n');
}

fn write_rollback_plan_json(plan: &ModOverlayDiffRollbackPlan, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", plan.schema_version);
    out.push_str(",\"forward_patch_id\":");
    write_json_str(&plan.forward_patch_id, out);
    out.push_str(",\"forward_patch_digest_blake3\":");
    write_json_hex32(&plan.forward_patch_digest_blake3, out);
    out.push_str(",\"rollback_patch\":");
    write_patch_json_inline(&plan.rollback_patch, out);
    out.push_str(",\"rollback_plan_digest_blake3\":");
    write_json_hex32(&plan.rollback_plan_digest_blake3, out);
    out.push_str("}\n");
}

fn write_issues_json(issues: &[ModOverlayDiffIssue], out: &mut String) {
    out.push('[');
    for (idx, issue) in issues.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"code\":");
        write_json_str(issue.code.as_str(), out);
        out.push_str(",\"subject\":");
        write_json_str(&issue.subject, out);
        out.push_str(",\"message\":");
        write_json_str(&issue.message, out);
        out.push('}');
    }
    out.push(']');
}

fn write_preflight_report_json(report: &ModOverlayDiffPreflightReport, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"status\":");
    write_json_str(report.status.as_str(), out);
    out.push_str(",\"issues\":");
    write_issues_json(&report.issues, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str("}\n");
}

fn write_diagnostic_report_json(report: &ModOverlayDiffDiagnosticReport, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"applicable\":");
    write_json_bool(report.applicable, out);
    out.push_str(",\"idempotent_replay\":");
    write_json_bool(report.idempotent_replay, out);
    out.push_str(",\"stats\":");
    write_stats_json(&report.stats, out);
    out.push_str(",\"issues\":");
    write_issues_json(&report.issues, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str("}\n");
}

fn write_verification_report_json(report: &ModOverlayDiffVerificationReport, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(&report.patch_id, out);
    out.push_str(",\"verified\":");
    write_json_bool(report.verified, out);
    out.push_str(",\"idempotent_replay\":");
    write_json_bool(report.idempotent_replay, out);
    out.push_str(",\"expected_target_digest_blake3\":");
    write_json_hex32(&report.expected_target_digest_blake3, out);
    out.push_str(",\"computed_target_digest_blake3\":");
    write_json_hex32(&report.computed_target_digest_blake3, out);
    out.push_str(",\"issues\":");
    write_issues_json(&report.issues, out);
    out.push_str(",\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str("}\n");
}

fn write_conflict_report_json(report: &ModOverlayDiffConflictReport, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", report.schema_version);
    out.push_str(",\"left_patch_id\":");
    write_json_str(&report.left_patch_id, out);
    out.push_str(",\"right_patch_id\":");
    write_json_str(&report.right_patch_id, out);
    out.push_str(",\"has_conflicts\":");
    write_json_bool(report.has_conflicts, out);
    out.push_str(",\"conflicts\":[");
    for (idx, item) in report.conflicts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"kind\":");
        write_json_str(item.kind.as_str(), out);
        out.push_str(",\"subject\":");
        write_json_str(&item.subject, out);
        out.push_str(",\"detail\":");
        write_json_str(&item.detail, out);
        out.push('}');
    }
    out.push_str("],\"report_digest_blake3\":");
    write_json_hex32(&report.report_digest_blake3, out);
    out.push_str("}\n");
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

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModOverlayDiffDeltaPatchError {
        ModOverlayDiffDeltaPatchError::CodecError {
            format: "json",
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing characters after JSON root value"));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'n' => self.parse_null(),
            b't' | b'f' => self.parse_bool(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(self.err(format!("unexpected byte '{}'", b as char))),
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(self.err("invalid literal, expected 'null'"))
        }
    }

    fn parse_bool(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err(self.err("invalid boolean literal"))
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        match self.bytes.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zeros are not allowed in JSON integers"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid integer literal")),
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are strictly forbidden"));
        }
        if self.pos == digit_start {
            return Err(self.err("empty integer literal"));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let parsed = text
            .parse::<i128>()
            .map_err(|err| self.err(format!("integer out of range: {err}")))?;
        Ok(JsonValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModOverlayDiffDeltaPatchError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated string escape"));
                    };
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
                            let code = self.parse_hex_u16()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired high surrogate in JSON string"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex_u16()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid low surrogate in JSON string"));
                                }
                                let combined = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(combined)
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired low surrogate in JSON string"));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid Unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err(format!("invalid escape '\\{}'", esc as char))),
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, ModOverlayDiffDeltaPatchError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape"));
        };
        let mut value = 0_u16;
        for &b in slice {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            value = (value << 4) | nibble;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_array(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        self.depth += 1;
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, ModOverlayDiffDeltaPatchError> {
        self.depth += 1;
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(message: impl Into<String>) -> ModOverlayDiffDeltaPatchError {
    ModOverlayDiffDeltaPatchError::CodecError {
        format: "json",
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(format!("{context} must be a JSON object"))),
    }
}

fn reject_unknown_fields(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModOverlayDiffDeltaPatchError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(format!("unknown field '{key}' in {context}")));
        }
    }
    Ok(())
}

fn get_required<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, ModOverlayDiffDeltaPatchError> {
    obj.get(key)
        .ok_or_else(|| json_err(format!("missing required field '{key}' in {context}")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a str, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(format!("field '{field}' must be a string"))),
    }
}

fn expect_opt_str(
    value: &JsonValue,
    field: &str,
) -> Result<Option<String>, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!(
            "field '{field}' must be a string or null"
        ))),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("field '{field}' must be a boolean"))),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Int(v) => u32::try_from(*v)
            .map_err(|_| json_err(format!("field '{field}' out of u32 range: {v}"))),
        _ => Err(json_err(format!("field '{field}' must be an integer"))),
    }
}

fn expect_i32(value: &JsonValue, field: &str) -> Result<i32, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Int(v) => i32::try_from(*v)
            .map_err(|_| json_err(format!("field '{field}' out of i32 range: {v}"))),
        _ => Err(json_err(format!("field '{field}' must be an integer"))),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Int(v) => u64::try_from(*v)
            .map_err(|_| json_err(format!("field '{field}' out of u64 range: {v}"))),
        _ => Err(json_err(format!("field '{field}' must be an integer"))),
    }
}

fn expect_hex32(value: &JsonValue, field: &str) -> Result<[u8; 32], ModOverlayDiffDeltaPatchError> {
    let text = expect_str(value, field)?;
    hex32_serde::decode_hex32(text).map_err(|msg| json_err(format!("field '{field}': {msg}")))
}

fn expect_opt_hex32(
    value: &JsonValue,
    field: &str,
) -> Result<Option<[u8; 32]>, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(text) => hex32_serde::decode_hex32(text)
            .map(Some)
            .map_err(|msg| json_err(format!("field '{field}': {msg}"))),
        _ => Err(json_err(format!(
            "field '{field}' must be a 64-char hex string or null"
        ))),
    }
}

fn expect_str_set(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, ModOverlayDiffDeltaPatchError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(format!("field '{field}' must be an array")));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let s = expect_str(item, field)?;
        if !set.insert(s.to_owned()) {
            return Err(json_err(format!("duplicate item '{s}' in set '{field}'")));
        }
    }
    Ok(set)
}

fn expect_str_vec(
    value: &JsonValue,
    field: &str,
) -> Result<Vec<String>, ModOverlayDiffDeltaPatchError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(format!("field '{field}' must be an array")));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn parse_overlay_layer_kind(text: &str) -> Result<OverlayLayerKind, ModOverlayDiffDeltaPatchError> {
    match text {
        "base" => Ok(OverlayLayerKind::Base),
        "dlc" => Ok(OverlayLayerKind::Dlc),
        "mod" => Ok(OverlayLayerKind::Mod),
        "patch" => Ok(OverlayLayerKind::Patch),
        _ => Err(json_err(format!("unknown OverlayLayerKind '{text}'"))),
    }
}

fn parse_shadow_kind(text: &str) -> Result<AssetShadowKind, ModOverlayDiffDeltaPatchError> {
    match text {
        "uncontested" => Ok(AssetShadowKind::Uncontested),
        "dlc_overrides_base" => Ok(AssetShadowKind::DlcOverridesBase),
        "mod_overrides_base" => Ok(AssetShadowKind::ModOverridesBase),
        "mod_vs_mod_conflict" => Ok(AssetShadowKind::ModVsModConflict),
        "same_priority_mod_conflict" => Ok(AssetShadowKind::SamePriorityModConflict),
        "patch_overrides_mod" => Ok(AssetShadowKind::PatchOverridesMod),
        "patch_overrides_base" => Ok(AssetShadowKind::PatchOverridesBase),
        "layer_override" => Ok(AssetShadowKind::LayerOverride),
        _ => Err(json_err(format!("unknown AssetShadowKind '{text}'"))),
    }
}

fn parse_conflict_policy_from_json(
    value: &JsonValue,
) -> Result<ModOverlayConflictPolicy, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "conflict_policy")?;
    reject_unknown_fields(
        obj,
        &[
            "forbid_same_priority_mod_conflict",
            "forbid_mod_vs_mod_conflict",
            "forbid_patch_overrides_mod",
            "max_allowed_conflicts",
        ],
        "conflict_policy",
    )?;
    Ok(ModOverlayConflictPolicy {
        forbid_same_priority_mod_conflict: expect_bool(
            get_required(obj, "forbid_same_priority_mod_conflict", "conflict_policy")?,
            "forbid_same_priority_mod_conflict",
        )?,
        forbid_mod_vs_mod_conflict: expect_bool(
            get_required(obj, "forbid_mod_vs_mod_conflict", "conflict_policy")?,
            "forbid_mod_vs_mod_conflict",
        )?,
        forbid_patch_overrides_mod: expect_bool(
            get_required(obj, "forbid_patch_overrides_mod", "conflict_policy")?,
            "forbid_patch_overrides_mod",
        )?,
        max_allowed_conflicts: expect_u32(
            get_required(obj, "max_allowed_conflicts", "conflict_policy")?,
            "max_allowed_conflicts",
        )?,
    })
}

fn parse_mount_tier_from_json(
    value: &JsonValue,
) -> Result<MountLayerTier, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "tier")?;
    reject_unknown_fields(obj, &["kind", "priority"], "tier")?;
    let kind = expect_str(get_required(obj, "kind", "tier")?, "tier.kind")?;
    let priority = expect_i32(get_required(obj, "priority", "tier")?, "tier.priority")?;
    match kind {
        "base" => {
            if priority != 0 {
                return Err(json_err("base tier priority must be 0"));
            }
            Ok(MountLayerTier::Base)
        }
        "dlc" => Ok(MountLayerTier::Dlc(priority)),
        "mod" => Ok(MountLayerTier::Mod(priority)),
        "patch" => Ok(MountLayerTier::Patch(priority)),
        _ => Err(json_err(format!("unknown MountLayerTier kind '{kind}'"))),
    }
}

fn parse_semver_from_json(value: &JsonValue) -> Result<ModSemVer, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "version")?;
    reject_unknown_fields(obj, &["major", "minor", "patch", "pre"], "version")?;
    Ok(ModSemVer {
        major: expect_u32(get_required(obj, "major", "version")?, "version.major")?,
        minor: expect_u32(get_required(obj, "minor", "version")?, "version.minor")?,
        patch: expect_u32(get_required(obj, "patch", "version")?, "version.patch")?,
        pre: expect_opt_str(get_required(obj, "pre", "version")?, "version.pre")?,
    })
}

fn parse_layer_ref_from_json(
    value: &JsonValue,
) -> Result<OverlayLayerRef, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "OverlayLayerRef")?;
    reject_unknown_fields(
        obj,
        &["mount_id", "kind", "tier", "priority", "mod_id", "version"],
        "OverlayLayerRef",
    )?;
    let mount_id = expect_str(
        get_required(obj, "mount_id", "OverlayLayerRef")?,
        "mount_id",
    )?
    .to_owned();
    let kind = parse_overlay_layer_kind(expect_str(
        get_required(obj, "kind", "OverlayLayerRef")?,
        "kind",
    )?)?;
    let tier = parse_mount_tier_from_json(get_required(obj, "tier", "OverlayLayerRef")?)?;
    let priority = expect_i32(
        get_required(obj, "priority", "OverlayLayerRef")?,
        "priority",
    )?;
    let mod_id = match expect_opt_str(get_required(obj, "mod_id", "OverlayLayerRef")?, "mod_id")? {
        Some(raw) => Some(ModId::parse(raw).map_err(|reason| {
            ModOverlayDiffDeltaPatchError::InvalidIdentifier {
                field: "mod_id",
                value: String::new(),
                reason,
            }
        })?),
        None => None,
    };
    let version = match get_required(obj, "version", "OverlayLayerRef")? {
        JsonValue::Null => None,
        other => Some(parse_semver_from_json(other)?),
    };
    Ok(OverlayLayerRef {
        mount_id,
        kind,
        tier,
        priority,
        mod_id,
        version,
    })
}

fn parse_asset_ownership_from_json(
    value: &JsonValue,
) -> Result<AssetOverlayOwnership, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "AssetOverlayOwnership")?;
    reject_unknown_fields(
        obj,
        &[
            "path",
            "winner",
            "shadowed",
            "kind",
            "winning_content_blake3",
            "winning_byte_len",
        ],
        "AssetOverlayOwnership",
    )?;
    let path = expect_str(get_required(obj, "path", "AssetOverlayOwnership")?, "path")?.to_owned();
    let winner = parse_layer_ref_from_json(get_required(obj, "winner", "AssetOverlayOwnership")?)?;
    let JsonValue::Array(shadowed_arr) = get_required(obj, "shadowed", "AssetOverlayOwnership")?
    else {
        return Err(json_err("field 'shadowed' must be an array"));
    };
    let mut shadowed = Vec::with_capacity(shadowed_arr.len());
    for item in shadowed_arr {
        shadowed.push(parse_layer_ref_from_json(item)?);
    }
    let kind = parse_shadow_kind(expect_str(
        get_required(obj, "kind", "AssetOverlayOwnership")?,
        "kind",
    )?)?;
    let winning_content_blake3 = expect_str(
        get_required(obj, "winning_content_blake3", "AssetOverlayOwnership")?,
        "winning_content_blake3",
    )?
    .to_owned();
    let winning_byte_len = expect_u64(
        get_required(obj, "winning_byte_len", "AssetOverlayOwnership")?,
        "winning_byte_len",
    )?;
    Ok(AssetOverlayOwnership {
        path,
        winner,
        shadowed,
        kind,
        winning_content_blake3,
        winning_byte_len,
    })
}

fn parse_shadow_conflict_from_json(
    value: &JsonValue,
) -> Result<AssetShadowConflict, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "AssetShadowConflict")?;
    reject_unknown_fields(
        obj,
        &[
            "path",
            "kind",
            "winner",
            "contending_mods",
            "same_priority_contenders",
            "shadowed_by_patch",
        ],
        "AssetShadowConflict",
    )?;
    let path = expect_str(get_required(obj, "path", "AssetShadowConflict")?, "path")?.to_owned();
    let kind = parse_shadow_kind(expect_str(
        get_required(obj, "kind", "AssetShadowConflict")?,
        "kind",
    )?)?;
    let winner = parse_layer_ref_from_json(get_required(obj, "winner", "AssetShadowConflict")?)?;
    let JsonValue::Array(contenders_arr) =
        get_required(obj, "contending_mods", "AssetShadowConflict")?
    else {
        return Err(json_err("field 'contending_mods' must be an array"));
    };
    let mut contending_mods = Vec::with_capacity(contenders_arr.len());
    for item in contenders_arr {
        contending_mods.push(parse_layer_ref_from_json(item)?);
    }
    let same_priority_contenders = expect_str_vec(
        get_required(obj, "same_priority_contenders", "AssetShadowConflict")?,
        "same_priority_contenders",
    )?;
    let shadowed_by_patch = expect_bool(
        get_required(obj, "shadowed_by_patch", "AssetShadowConflict")?,
        "shadowed_by_patch",
    )?;
    Ok(AssetShadowConflict {
        path,
        kind,
        winner,
        contending_mods,
        same_priority_contenders,
        shadowed_by_patch,
    })
}

fn parse_layer_map_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, OverlayLayerRef>, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, context)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), parse_layer_ref_from_json(v)?);
    }
    Ok(out)
}

fn parse_asset_map_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, AssetOverlayOwnership>, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, context)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), parse_asset_ownership_from_json(v)?);
    }
    Ok(out)
}

fn parse_conflict_map_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, AssetShadowConflict>, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, context)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), parse_shadow_conflict_from_json(v)?);
    }
    Ok(out)
}

fn parse_snapshot_from_json(
    value: &JsonValue,
) -> Result<ModOverlayDiffSnapshot, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "ModOverlayDiffSnapshot")?;
    reject_unknown_fields(
        obj,
        &[
            "schema_version",
            "workspace_id",
            "revision",
            "source_audit_digest_blake3",
            "conflict_policy",
            "protected_path_prefixes",
            "locked_mount_ids",
            "layers",
            "assets",
            "conflicts",
            "snapshot_digest_blake3",
        ],
        "ModOverlayDiffSnapshot",
    )?;
    Ok(ModOverlayDiffSnapshot {
        schema_version: expect_u32(
            get_required(obj, "schema_version", "ModOverlayDiffSnapshot")?,
            "schema_version",
        )?,
        workspace_id: expect_str(
            get_required(obj, "workspace_id", "ModOverlayDiffSnapshot")?,
            "workspace_id",
        )?
        .to_owned(),
        revision: expect_u64(
            get_required(obj, "revision", "ModOverlayDiffSnapshot")?,
            "revision",
        )?,
        source_audit_digest_blake3: expect_opt_hex32(
            get_required(obj, "source_audit_digest_blake3", "ModOverlayDiffSnapshot")?,
            "source_audit_digest_blake3",
        )?,
        conflict_policy: parse_conflict_policy_from_json(get_required(
            obj,
            "conflict_policy",
            "ModOverlayDiffSnapshot",
        )?)?,
        protected_path_prefixes: expect_str_set(
            get_required(obj, "protected_path_prefixes", "ModOverlayDiffSnapshot")?,
            "protected_path_prefixes",
        )?,
        locked_mount_ids: expect_str_set(
            get_required(obj, "locked_mount_ids", "ModOverlayDiffSnapshot")?,
            "locked_mount_ids",
        )?,
        layers: parse_layer_map_from_json(
            get_required(obj, "layers", "ModOverlayDiffSnapshot")?,
            "layers",
        )?,
        assets: parse_asset_map_from_json(
            get_required(obj, "assets", "ModOverlayDiffSnapshot")?,
            "assets",
        )?,
        conflicts: parse_conflict_map_from_json(
            get_required(obj, "conflicts", "ModOverlayDiffSnapshot")?,
            "conflicts",
        )?,
        snapshot_digest_blake3: expect_hex32(
            get_required(obj, "snapshot_digest_blake3", "ModOverlayDiffSnapshot")?,
            "snapshot_digest_blake3",
        )?,
    })
}

fn parse_stats_from_json(
    value: &JsonValue,
) -> Result<ModOverlayDiffDeltaStats, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "ModOverlayDiffDeltaStats")?;
    reject_unknown_fields(
        obj,
        &[
            "added_layers",
            "removed_layers",
            "updated_layers",
            "added_assets",
            "removed_assets",
            "updated_assets",
            "added_conflicts",
            "removed_conflicts",
            "updated_conflicts",
            "protected_path_prefix_changes",
            "locked_mount_id_changes",
            "conflict_policy_changed",
            "source_audit_digest_changed",
        ],
        "ModOverlayDiffDeltaStats",
    )?;
    Ok(ModOverlayDiffDeltaStats {
        added_layers: expect_u32(
            get_required(obj, "added_layers", "ModOverlayDiffDeltaStats")?,
            "added_layers",
        )?,
        removed_layers: expect_u32(
            get_required(obj, "removed_layers", "ModOverlayDiffDeltaStats")?,
            "removed_layers",
        )?,
        updated_layers: expect_u32(
            get_required(obj, "updated_layers", "ModOverlayDiffDeltaStats")?,
            "updated_layers",
        )?,
        added_assets: expect_u32(
            get_required(obj, "added_assets", "ModOverlayDiffDeltaStats")?,
            "added_assets",
        )?,
        removed_assets: expect_u32(
            get_required(obj, "removed_assets", "ModOverlayDiffDeltaStats")?,
            "removed_assets",
        )?,
        updated_assets: expect_u32(
            get_required(obj, "updated_assets", "ModOverlayDiffDeltaStats")?,
            "updated_assets",
        )?,
        added_conflicts: expect_u32(
            get_required(obj, "added_conflicts", "ModOverlayDiffDeltaStats")?,
            "added_conflicts",
        )?,
        removed_conflicts: expect_u32(
            get_required(obj, "removed_conflicts", "ModOverlayDiffDeltaStats")?,
            "removed_conflicts",
        )?,
        updated_conflicts: expect_u32(
            get_required(obj, "updated_conflicts", "ModOverlayDiffDeltaStats")?,
            "updated_conflicts",
        )?,
        protected_path_prefix_changes: expect_u32(
            get_required(
                obj,
                "protected_path_prefix_changes",
                "ModOverlayDiffDeltaStats",
            )?,
            "protected_path_prefix_changes",
        )?,
        locked_mount_id_changes: expect_u32(
            get_required(obj, "locked_mount_id_changes", "ModOverlayDiffDeltaStats")?,
            "locked_mount_id_changes",
        )?,
        conflict_policy_changed: expect_bool(
            get_required(obj, "conflict_policy_changed", "ModOverlayDiffDeltaStats")?,
            "conflict_policy_changed",
        )?,
        source_audit_digest_changed: expect_bool(
            get_required(
                obj,
                "source_audit_digest_changed",
                "ModOverlayDiffDeltaStats",
            )?,
            "source_audit_digest_changed",
        )?,
    })
}

fn parse_source_audit_digest_change_from_json(
    value: &JsonValue,
) -> Result<Option<ModOverlaySourceAuditDigestChange>, ModOverlayDiffDeltaPatchError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Object(obj) => {
            let op = expect_str(
                get_required(obj, "op", "source_audit_digest_change")?,
                "source_audit_digest_change.op",
            )?;
            match op {
                "set" => {
                    reject_unknown_fields(
                        obj,
                        &["op", "digest_blake3"],
                        "source_audit_digest_change",
                    )?;
                    let digest = expect_hex32(
                        get_required(obj, "digest_blake3", "source_audit_digest_change")?,
                        "source_audit_digest_change.digest_blake3",
                    )?;
                    Ok(Some(ModOverlaySourceAuditDigestChange::Set(digest)))
                }
                "clear" => {
                    reject_unknown_fields(obj, &["op"], "source_audit_digest_change")?;
                    Ok(Some(ModOverlaySourceAuditDigestChange::Clear))
                }
                _ => Err(json_err(format!(
                    "unknown source_audit_digest_change op '{op}'"
                ))),
            }
        }
        _ => Err(json_err(
            "source_audit_digest_change must be an object or null",
        )),
    }
}

fn parse_payload_from_json(
    value: &JsonValue,
) -> Result<ModOverlayDiffDeltaPayload, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "ModOverlayDiffDeltaPayload")?;
    reject_unknown_fields(
        obj,
        &[
            "source_audit_digest_change",
            "conflict_policy_change",
            "add_protected_path_prefixes",
            "remove_protected_path_prefixes",
            "add_locked_mount_ids",
            "remove_locked_mount_ids",
            "add_layers",
            "remove_layers",
            "update_layers",
            "add_assets",
            "remove_assets",
            "update_assets",
            "add_conflicts",
            "remove_conflicts",
            "update_conflicts",
        ],
        "ModOverlayDiffDeltaPayload",
    )?;
    let conflict_policy_change =
        match get_required(obj, "conflict_policy_change", "ModOverlayDiffDeltaPayload")? {
            JsonValue::Null => None,
            other => Some(parse_conflict_policy_from_json(other)?),
        };
    Ok(ModOverlayDiffDeltaPayload {
        source_audit_digest_change: parse_source_audit_digest_change_from_json(get_required(
            obj,
            "source_audit_digest_change",
            "ModOverlayDiffDeltaPayload",
        )?)?,
        conflict_policy_change,
        add_protected_path_prefixes: expect_str_set(
            get_required(
                obj,
                "add_protected_path_prefixes",
                "ModOverlayDiffDeltaPayload",
            )?,
            "add_protected_path_prefixes",
        )?,
        remove_protected_path_prefixes: expect_str_set(
            get_required(
                obj,
                "remove_protected_path_prefixes",
                "ModOverlayDiffDeltaPayload",
            )?,
            "remove_protected_path_prefixes",
        )?,
        add_locked_mount_ids: expect_str_set(
            get_required(obj, "add_locked_mount_ids", "ModOverlayDiffDeltaPayload")?,
            "add_locked_mount_ids",
        )?,
        remove_locked_mount_ids: expect_str_set(
            get_required(obj, "remove_locked_mount_ids", "ModOverlayDiffDeltaPayload")?,
            "remove_locked_mount_ids",
        )?,
        add_layers: parse_layer_map_from_json(
            get_required(obj, "add_layers", "ModOverlayDiffDeltaPayload")?,
            "add_layers",
        )?,
        remove_layers: expect_str_set(
            get_required(obj, "remove_layers", "ModOverlayDiffDeltaPayload")?,
            "remove_layers",
        )?,
        update_layers: parse_layer_map_from_json(
            get_required(obj, "update_layers", "ModOverlayDiffDeltaPayload")?,
            "update_layers",
        )?,
        add_assets: parse_asset_map_from_json(
            get_required(obj, "add_assets", "ModOverlayDiffDeltaPayload")?,
            "add_assets",
        )?,
        remove_assets: expect_str_set(
            get_required(obj, "remove_assets", "ModOverlayDiffDeltaPayload")?,
            "remove_assets",
        )?,
        update_assets: parse_asset_map_from_json(
            get_required(obj, "update_assets", "ModOverlayDiffDeltaPayload")?,
            "update_assets",
        )?,
        add_conflicts: parse_conflict_map_from_json(
            get_required(obj, "add_conflicts", "ModOverlayDiffDeltaPayload")?,
            "add_conflicts",
        )?,
        remove_conflicts: expect_str_set(
            get_required(obj, "remove_conflicts", "ModOverlayDiffDeltaPayload")?,
            "remove_conflicts",
        )?,
        update_conflicts: parse_conflict_map_from_json(
            get_required(obj, "update_conflicts", "ModOverlayDiffDeltaPayload")?,
            "update_conflicts",
        )?,
    })
}

fn parse_patch_from_json(
    value: &JsonValue,
) -> Result<ModOverlayDiffDeltaPatch, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "ModOverlayDiffDeltaPatch")?;
    reject_unknown_fields(
        obj,
        &[
            "schema_version",
            "patch_id",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_digest_blake3",
            "target_snapshot_digest_blake3",
            "stats",
            "payload",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
        "ModOverlayDiffDeltaPatch",
    )?;
    Ok(ModOverlayDiffDeltaPatch {
        schema_version: expect_u32(
            get_required(obj, "schema_version", "ModOverlayDiffDeltaPatch")?,
            "schema_version",
        )?,
        patch_id: expect_str(
            get_required(obj, "patch_id", "ModOverlayDiffDeltaPatch")?,
            "patch_id",
        )?
        .to_owned(),
        workspace_id: expect_str(
            get_required(obj, "workspace_id", "ModOverlayDiffDeltaPatch")?,
            "workspace_id",
        )?
        .to_owned(),
        base_revision: expect_u64(
            get_required(obj, "base_revision", "ModOverlayDiffDeltaPatch")?,
            "base_revision",
        )?,
        target_revision: expect_u64(
            get_required(obj, "target_revision", "ModOverlayDiffDeltaPatch")?,
            "target_revision",
        )?,
        base_snapshot_digest_blake3: expect_hex32(
            get_required(
                obj,
                "base_snapshot_digest_blake3",
                "ModOverlayDiffDeltaPatch",
            )?,
            "base_snapshot_digest_blake3",
        )?,
        target_snapshot_digest_blake3: expect_hex32(
            get_required(
                obj,
                "target_snapshot_digest_blake3",
                "ModOverlayDiffDeltaPatch",
            )?,
            "target_snapshot_digest_blake3",
        )?,
        stats: parse_stats_from_json(get_required(obj, "stats", "ModOverlayDiffDeltaPatch")?)?,
        payload: parse_payload_from_json(get_required(
            obj,
            "payload",
            "ModOverlayDiffDeltaPatch",
        )?)?,
        payload_digest_blake3: expect_hex32(
            get_required(obj, "payload_digest_blake3", "ModOverlayDiffDeltaPatch")?,
            "payload_digest_blake3",
        )?,
        patch_digest_blake3: expect_hex32(
            get_required(obj, "patch_digest_blake3", "ModOverlayDiffDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn parse_rollback_plan_from_json(
    value: &JsonValue,
) -> Result<ModOverlayDiffRollbackPlan, ModOverlayDiffDeltaPatchError> {
    let obj = expect_object(value, "ModOverlayDiffRollbackPlan")?;
    reject_unknown_fields(
        obj,
        &[
            "schema_version",
            "forward_patch_id",
            "forward_patch_digest_blake3",
            "rollback_patch",
            "rollback_plan_digest_blake3",
        ],
        "ModOverlayDiffRollbackPlan",
    )?;
    Ok(ModOverlayDiffRollbackPlan {
        schema_version: expect_u32(
            get_required(obj, "schema_version", "ModOverlayDiffRollbackPlan")?,
            "schema_version",
        )?,
        forward_patch_id: expect_str(
            get_required(obj, "forward_patch_id", "ModOverlayDiffRollbackPlan")?,
            "forward_patch_id",
        )?
        .to_owned(),
        forward_patch_digest_blake3: expect_hex32(
            get_required(
                obj,
                "forward_patch_digest_blake3",
                "ModOverlayDiffRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        rollback_patch: parse_patch_from_json(get_required(
            obj,
            "rollback_patch",
            "ModOverlayDiffRollbackPlan",
        )?)?,
        rollback_plan_digest_blake3: expect_hex32(
            get_required(
                obj,
                "rollback_plan_digest_blake3",
                "ModOverlayDiffRollbackPlan",
            )?,
            "rollback_plan_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_overlay_diff::audit_virtual_mount_stack;
    use crate::virtual_mounts::{
        MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount,
        VirtualMountStack,
    };

    fn sample_layer(mount_id: &str, tier: MountLayerTier, priority: i32) -> OverlayLayerRef {
        let kind = OverlayLayerKind::from_tier(tier);
        let mod_id = if kind == OverlayLayerKind::Mod {
            mount_id
                .strip_prefix("mod:")
                .and_then(|raw| ModId::parse(raw).ok())
        } else {
            None
        };
        let version = if mod_id.is_some() {
            Some(ModSemVer::new(1, 0, 0))
        } else {
            None
        };
        OverlayLayerRef {
            mount_id: mount_id.to_owned(),
            kind,
            tier,
            priority,
            mod_id,
            version,
        }
    }

    fn sample_digest(seed: &[u8]) -> String {
        hex32_serde::encode_hex32(blake3::hash(seed).as_bytes())
    }

    #[test]
    fn validates_identifiers_prefixes_and_digests() {
        assert!(validate_overlay_diff_id("workspace_id", "ws_mod_01", 64).is_ok());
        assert!(validate_overlay_diff_id("workspace_id", "", 64).is_err());
        assert!(validate_overlay_diff_id("workspace_id", "bad space", 64).is_err());

        assert_eq!(
            validate_overlay_protected_prefix("core/boot/").expect("valid prefix"),
            "core/boot/"
        );
        assert!(validate_overlay_protected_prefix("/core/boot").is_err());
        assert!(validate_overlay_protected_prefix("core/../secret").is_err());

        let valid_hex = sample_digest(b"hero");
        assert!(validate_overlay_content_blake3_hex("textures/hero.png", &valid_hex).is_ok());
        assert!(validate_overlay_content_blake3_hex("textures/hero.png", "ABCD").is_err());
    }

    #[test]
    fn bridges_from_mod_overlay_snapshot_deterministically() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("core/boot.ron", b"boot-v1".to_vec())
            .expect("base boot");
        base.insert("textures/hero.png", b"hero-base".to_vec())
            .expect("base hero");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");

        let mut mod_alpha = MemoryMount::new();
        mod_alpha
            .insert("textures/hero.png", b"hero-alpha".to_vec())
            .expect("alpha hero");
        stack
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_alpha)
            .expect("mount alpha");

        let overlay = audit_virtual_mount_stack(&stack).expect("audit overlay");
        let mut protected = BTreeSet::new();
        protected.insert(String::from("core/"));
        let mut locked = BTreeSet::new();
        locked.insert(String::from("base"));

        let snap_a = ModOverlayDiffSnapshot::from_mod_overlay_snapshot(
            "ws_bridge",
            1,
            &overlay,
            protected.clone(),
            locked.clone(),
            ModOverlayConflictPolicy::default(),
        )
        .expect("bridge a");
        let snap_b = ModOverlayDiffSnapshot::from_mod_overlay_snapshot(
            "ws_bridge",
            1,
            &overlay,
            protected,
            locked,
            ModOverlayConflictPolicy::default(),
        )
        .expect("bridge b");

        assert_eq!(snap_a, snap_b);
        assert_eq!(
            snap_a.source_audit_digest_blake3,
            Some(overlay.audit_digest_blake3)
        );
        assert_eq!(snap_a.layers.len(), 2);
        assert_eq!(snap_a.assets.len(), 2);
        assert!(snap_a.is_path_protected("core/boot.ron"));
        assert!(!snap_a.is_path_protected("textures/hero.png"));
        assert!(snap_a.is_mount_locked("base"));
    }

    #[test]
    fn codec_roundtrip_and_strict_json_rejection() {
        let base_layer = sample_layer("base", MountLayerTier::Base, MOUNT_PRIORITY_BASE);
        let patch_layer = sample_layer(
            "patch:hotfix",
            MountLayerTier::Patch(0),
            MOUNT_PRIORITY_PATCH,
        );
        let snap = ModOverlayDiffSnapshot::builder("ws_codec")
            .with_revision(1)
            .protect_path_prefix("core/")
            .lock_mount_id("base")
            .insert_layer(base_layer.clone())
            .insert_layer(patch_layer)
            .insert_asset(AssetOverlayOwnership {
                path: String::from("core/boot.ron"),
                winner: base_layer,
                shadowed: Vec::new(),
                kind: AssetShadowKind::Uncontested,
                winning_content_blake3: sample_digest(b"boot"),
                winning_byte_len: 4,
            })
            .build()
            .expect("build snap");

        let mut ron_buf = String::from("dirty");
        snap.to_ron_canonical_into(&mut ron_buf).expect("ron into");
        assert!(!ron_buf.contains("\r\n"));
        assert!(ron_buf.ends_with('\n'));
        assert_eq!(
            ModOverlayDiffSnapshot::from_ron_str(&ron_buf).expect("ron decode"),
            snap
        );

        let mut json_buf = String::from("dirty");
        snap.to_json_canonical_into(&mut json_buf)
            .expect("json into");
        assert!(!json_buf.contains("\r\n"));
        assert!(json_buf.ends_with('\n'));
        assert_eq!(
            ModOverlayDiffSnapshot::from_json_str(&json_buf).expect("json decode"),
            snap
        );

        let with_float = json_buf.replace("\"revision\":1", "\"revision\":1.5");
        assert!(matches!(
            ModOverlayDiffSnapshot::from_json_str(&with_float),
            Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
        ));

        let with_unknown = json_buf.replacen(
            "{\"schema_version\":1",
            "{\"rogue\":1,\"schema_version\":1",
            1,
        );
        assert!(matches!(
            ModOverlayDiffSnapshot::from_json_str(&with_unknown),
            Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
        ));

        let with_dup_key = json_buf.replacen("\"revision\":1", "\"revision\":1,\"revision\":1", 1);
        assert!(matches!(
            ModOverlayDiffSnapshot::from_json_str(&with_dup_key),
            Err(ModOverlayDiffDeltaPatchError::CodecError { format: "json", .. })
        ));
    }
}

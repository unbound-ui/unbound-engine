use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::canonical_f64_bits;

use crate::mod_manifest::{ModCapability, ModId, is_reserved_mod_path};
use crate::mod_stack::ActiveModRecord;
use crate::virtual_mounts::normalize_virtual_path;

pub const CONFIG_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MAX_CONFIG_PATCH_DEPTH: usize = 32;
pub const MAX_CONFIG_PATCH_PATH_LEN: usize = 256;
pub const MAX_CONFIG_PATCH_PATH_SEGMENTS: usize = 32;
pub const CONFIG_PATCH_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:config-patch-merge:v1\0";

const RESERVED_CONFIG_PATH_PREFIXES: &[&str] = &["engine.internal", "meta.package_manifest"];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfigPatchValue {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    FloatBits(u64),
    String(String),
    List(Vec<ConfigPatchValue>),
    Map(BTreeMap<String, ConfigPatchValue>),
}

impl ConfigPatchValue {
    pub fn from_f64(value: f64) -> Result<Self, ConfigPatchError> {
        if !value.is_finite() {
            return Err(ConfigPatchError::NonFiniteFloat {
                path: String::from("<value>"),
            });
        }
        Ok(Self::FloatBits(canonical_f64_bits(value)))
    }

    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::FloatBits(bits) => Some(f64::from_bits(*bits)),
            _ => None,
        }
    }

    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint",
            Self::FloatBits(_) => "float",
            Self::String(_) => "string",
            Self::List(_) => "list",
            Self::Map(_) => "map",
        }
    }

    fn validate_recursive(
        &self,
        patch_id: &str,
        path: &str,
        depth: usize,
    ) -> Result<(), ConfigPatchError> {
        if depth > MAX_CONFIG_PATCH_DEPTH {
            return Err(ConfigPatchError::MaxDepthExceeded {
                patch_id: patch_id.to_owned(),
                path: path.to_owned(),
                max_depth: MAX_CONFIG_PATCH_DEPTH,
            });
        }
        match self {
            Self::Null | Self::Bool(_) | Self::Int(_) | Self::Uint(_) | Self::String(_) => Ok(()),
            Self::FloatBits(bits) => {
                let value = f64::from_bits(*bits);
                if !value.is_finite() {
                    return Err(ConfigPatchError::NonFiniteFloat {
                        path: path.to_owned(),
                    });
                }
                Ok(())
            }
            Self::List(items) => {
                for item in items {
                    item.validate_recursive(patch_id, path, depth + 1)?;
                }
                Ok(())
            }
            Self::Map(entries) => {
                for (key, value) in entries {
                    validate_config_segment(key).map_err(|reason| {
                        ConfigPatchError::MalformedPath {
                            patch_id: patch_id.to_owned(),
                            path: format!("{path}.{key}"),
                            reason,
                        }
                    })?;
                    value.validate_recursive(patch_id, path, depth + 1)?;
                }
                Ok(())
            }
        }
    }

    fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(0),
            Self::Bool(v) => {
                out.push(1);
                out.push(u8::from(*v));
            }
            Self::Int(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Uint(v) => {
                out.push(3);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::FloatBits(bits) => {
                out.push(4);
                let canonical_bits = canonical_f64_bits(f64::from_bits(*bits));
                out.extend_from_slice(&canonical_bits.to_le_bytes());
            }
            Self::String(s) => {
                out.push(5);
                write_len_prefixed_str(out, s);
            }
            Self::List(items) => {
                out.push(6);
                out.extend_from_slice(&(items.len() as u64).to_le_bytes());
                for item in items {
                    item.encode_canonical_bytes_into(out);
                }
            }
            Self::Map(entries) => {
                out.push(7);
                out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
                for (key, value) in entries {
                    write_len_prefixed_str(out, key);
                    value.encode_canonical_bytes_into(out);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ConfigPatchOp {
    Set {
        path: String,
        value: ConfigPatchValue,
    },
    Remove {
        path: String,
    },
    MergeMap {
        path: String,
        entries: BTreeMap<String, ConfigPatchValue>,
    },
    CopyFrom {
        path: String,
        source_path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModConfigPatch {
    pub schema_version: u32,
    pub patch_id: String,
    pub mod_id: ModId,
    pub priority: i32,
    pub target_config: String,
    pub extends: BTreeSet<String>,
    pub ops: Vec<ConfigPatchOp>,
}

impl ModConfigPatch {
    pub fn from_ron_str(raw: &str) -> Result<Self, ConfigPatchError> {
        ron::from_str::<Self>(raw).map_err(|err| ConfigPatchError::Deserialize {
            message: err.to_string(),
        })
    }

    pub fn to_ron_pretty(&self) -> Result<String, ConfigPatchError> {
        let config = PrettyConfig::new().new_line(String::from("\n"));
        ron::ser::to_string_pretty(self, config).map_err(|err| ConfigPatchError::Serialize {
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfigPatchOrigin {
    Base,
    Mod {
        mod_id: ModId,
        patch_id: String,
        priority: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfigPatchConflictKind {
    ValueOverridden,
    KeyRemoved,
    TypeReplaced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatchConflict {
    pub target_config: String,
    pub path: String,
    pub kind: ConfigPatchConflictKind,
    pub previous_origin: ConfigPatchOrigin,
    pub previous_value: Option<ConfigPatchValue>,
    pub winning_mod_id: ModId,
    pub winning_patch_id: String,
    pub winning_priority: i32,
    pub winning_value: Option<ConfigPatchValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedPatchRecord {
    pub mod_id: ModId,
    pub patch_id: String,
    pub priority: i32,
    pub op_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatchMergeReport {
    pub target_config: String,
    pub applied_order: Vec<AppliedPatchRecord>,
    pub merged_tree: BTreeMap<String, ConfigPatchValue>,
    pub flattened: BTreeMap<String, ConfigPatchValue>,
    pub key_origins: BTreeMap<String, ConfigPatchOrigin>,
    pub conflicts: Vec<ConfigPatchConflict>,
    pub merged_digest_blake3: [u8; 32],
}

impl ConfigPatchMergeReport {
    #[must_use]
    pub fn merged_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.merged_digest_blake3, &mut out);
        out
    }

    pub fn write_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        encode_merge_canonical_bytes_into(
            &self.target_config,
            &self.applied_order,
            &self.flattened,
            out,
        );
    }

    #[must_use]
    pub fn conflicts_by_path(&self) -> BTreeMap<&str, Vec<&ConfigPatchConflict>> {
        let mut grouped: BTreeMap<&str, Vec<&ConfigPatchConflict>> = BTreeMap::new();
        for conflict in &self.conflicts {
            grouped
                .entry(conflict.path.as_str())
                .or_default()
                .push(conflict);
        }
        grouped
    }

    #[must_use]
    pub fn conflicts_for_mod(&self, mod_id: &ModId) -> Vec<&ConfigPatchConflict> {
        self.conflicts
            .iter()
            .filter(|conflict| &conflict.winning_mod_id == mod_id)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigPatchError {
    UnsupportedSchemaVersion {
        patch_id: String,
        expected: u32,
        found: u32,
    },
    InvalidModId {
        patch_id: String,
        mod_id: String,
    },
    InvalidPatchId {
        patch_id: String,
        reason: String,
    },
    DuplicatePatchId {
        patch_id: String,
    },
    MalformedTargetConfig {
        patch_id: String,
        target_config: String,
        reason: String,
    },
    TargetConfigMismatch {
        patch_id: String,
        expected: String,
        found: String,
    },
    ReservedConfigPath {
        patch_id: String,
        path: String,
    },
    MalformedPath {
        patch_id: String,
        path: String,
        reason: String,
    },
    MissingCapability {
        mod_id: ModId,
        patch_id: String,
    },
    InactiveMod {
        mod_id: ModId,
        patch_id: String,
    },
    UnknownParentPatch {
        patch_id: String,
        parent_id: String,
    },
    CyclicPatch {
        cycle: Vec<String>,
    },
    MaxDepthExceeded {
        patch_id: String,
        path: String,
        max_depth: usize,
    },
    NonFiniteFloat {
        path: String,
    },
    CopySourceNotFound {
        patch_id: String,
        source_path: String,
        target_path: String,
    },
    Deserialize {
        message: String,
    },
    Serialize {
        message: String,
    },
}

impl fmt::Display for ConfigPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                patch_id,
                expected,
                found,
            } => write!(
                f,
                "config patch `{patch_id}` has unsupported schema_version {found} (expected {expected})"
            ),
            Self::InvalidModId { patch_id, mod_id } => {
                write!(f, "config patch `{patch_id}` has invalid mod_id `{mod_id}`")
            }
            Self::InvalidPatchId { patch_id, reason } => {
                write!(f, "invalid config patch id `{patch_id}`: {reason}")
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate config patch id `{patch_id}`")
            }
            Self::MalformedTargetConfig {
                patch_id,
                target_config,
                reason,
            } => write!(
                f,
                "config patch `{patch_id}` has invalid target_config `{target_config}`: {reason}"
            ),
            Self::TargetConfigMismatch {
                patch_id,
                expected,
                found,
            } => write!(
                f,
                "config patch `{patch_id}` targets `{found}` but expected `{expected}`"
            ),
            Self::ReservedConfigPath { patch_id, path } => write!(
                f,
                "config patch `{patch_id}` attempts to mutate reserved config path `{path}`"
            ),
            Self::MalformedPath {
                patch_id,
                path,
                reason,
            } => write!(
                f,
                "config patch `{patch_id}` has malformed path `{path}`: {reason}"
            ),
            Self::MissingCapability { mod_id, patch_id } => write!(
                f,
                "mod `{mod_id}` patch `{patch_id}` requires `ConfigPatch` capability"
            ),
            Self::InactiveMod { mod_id, patch_id } => write!(
                f,
                "config patch `{patch_id}` references inactive mod `{mod_id}`"
            ),
            Self::UnknownParentPatch {
                patch_id,
                parent_id,
            } => write!(
                f,
                "config patch `{patch_id}` extends unknown parent patch `{parent_id}`"
            ),
            Self::CyclicPatch { cycle } => {
                write!(f, "cyclic config patch detected: {}", cycle.join(" -> "))
            }
            Self::MaxDepthExceeded {
                patch_id,
                path,
                max_depth,
            } => write!(
                f,
                "config patch `{patch_id}` at `{path}` exceeds max depth {max_depth}"
            ),
            Self::NonFiniteFloat { path } => {
                write!(f, "non-finite float value at config path `{path}`")
            }
            Self::CopySourceNotFound {
                patch_id,
                source_path,
                target_path,
            } => write!(
                f,
                "config patch `{patch_id}` copy source `{source_path}` not found for target `{target_path}`"
            ),
            Self::Deserialize { message } => {
                write!(f, "failed to deserialize config patch: {message}")
            }
            Self::Serialize { message } => {
                write!(f, "failed to serialize config patch: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigPatchError {}

pub fn normalize_config_patch_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(String::from("config path must not be empty"));
    }
    if raw.len() > MAX_CONFIG_PATCH_PATH_LEN {
        return Err(format!(
            "config path length {} exceeds max {MAX_CONFIG_PATCH_PATH_LEN}",
            raw.len()
        ));
    }
    if raw.contains('/') || raw.contains('\\') {
        return Err(String::from(
            "config path must use dot-separated segments without slashes",
        ));
    }
    let segments: Vec<&str> = raw.split('.').collect();
    if segments.len() > MAX_CONFIG_PATCH_PATH_SEGMENTS {
        return Err(format!(
            "config path has {} segments, exceeding max {MAX_CONFIG_PATCH_PATH_SEGMENTS}",
            segments.len()
        ));
    }
    for segment in &segments {
        validate_config_segment(segment)?;
    }
    Ok(segments.join("."))
}

#[must_use]
pub fn is_reserved_config_patch_path(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    RESERVED_CONFIG_PATH_PREFIXES
        .iter()
        .any(|prefix| lower == *prefix || lower.starts_with(&format!("{prefix}.")))
}

fn validate_config_segment(segment: &str) -> Result<(), String> {
    if segment.is_empty() {
        return Err(String::from("config path contains empty segment"));
    }
    if !segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(format!(
            "segment `{segment}` contains invalid character (allowed: [A-Za-z0-9_-])"
        ));
    }
    Ok(())
}

fn validate_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.is_empty() || patch_id.len() > 128 {
        return Err(String::from("patch_id must be 1..=128 bytes"));
    }
    if !patch_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(String::from(
            "patch_id contains unsupported character (allowed: [A-Za-z0-9._:-])",
        ));
    }
    Ok(())
}

pub fn merge_mod_config_patches_for_active_mods(
    target_config: &str,
    base: &BTreeMap<String, ConfigPatchValue>,
    active_mods: &[ActiveModRecord],
    patches: &[ModConfigPatch],
) -> Result<ConfigPatchMergeReport, ConfigPatchError> {
    let mut active_by_id: BTreeMap<&ModId, &ActiveModRecord> = BTreeMap::new();
    for record in active_mods {
        active_by_id.insert(&record.id, record);
    }

    let mut normalized_patches = Vec::with_capacity(patches.len());
    for patch in patches {
        let Some(record) = active_by_id.get(&patch.mod_id) else {
            return Err(ConfigPatchError::InactiveMod {
                mod_id: patch.mod_id.clone(),
                patch_id: patch.patch_id.clone(),
            });
        };
        if !record.capabilities.contains(&ModCapability::ConfigPatch) {
            return Err(ConfigPatchError::MissingCapability {
                mod_id: patch.mod_id.clone(),
                patch_id: patch.patch_id.clone(),
            });
        }
        let mut aligned = patch.clone();
        aligned.priority = record.priority;
        normalized_patches.push(aligned);
    }

    merge_mod_config_patches(target_config, base, &normalized_patches)
}

pub fn merge_mod_config_patches(
    target_config: &str,
    base: &BTreeMap<String, ConfigPatchValue>,
    patches: &[ModConfigPatch],
) -> Result<ConfigPatchMergeReport, ConfigPatchError> {
    let canonical_target = normalize_virtual_path(target_config).map_err(|err| {
        ConfigPatchError::MalformedTargetConfig {
            patch_id: String::from("<merge>"),
            target_config: target_config.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if is_reserved_mod_path(&canonical_target) {
        return Err(ConfigPatchError::ReservedConfigPath {
            patch_id: String::from("<merge>"),
            path: canonical_target,
        });
    }

    validate_base_tree(base)?;
    let ordered_patches = validate_and_order_patches(&canonical_target, patches)?;

    let mut merged_tree = base.clone();
    let mut key_origins: BTreeMap<String, ConfigPatchOrigin> = BTreeMap::new();
    let mut base_flattened = BTreeMap::new();
    flatten_map("", &merged_tree, &mut base_flattened);
    for path in base_flattened.keys() {
        key_origins.insert(path.clone(), ConfigPatchOrigin::Base);
    }

    let mut conflicts = Vec::new();
    let mut applied_order = Vec::with_capacity(ordered_patches.len());

    for patch in ordered_patches {
        let mod_origin = ConfigPatchOrigin::Mod {
            mod_id: patch.mod_id.clone(),
            patch_id: patch.patch_id.clone(),
            priority: patch.priority,
        };
        apply_patch_ops(
            &canonical_target,
            patch,
            &mod_origin,
            &mut merged_tree,
            &mut key_origins,
            &mut conflicts,
        )?;
        applied_order.push(AppliedPatchRecord {
            mod_id: patch.mod_id.clone(),
            patch_id: patch.patch_id.clone(),
            priority: patch.priority,
            op_count: patch.ops.len(),
        });
    }

    let mut flattened = BTreeMap::new();
    flatten_map("", &merged_tree, &mut flattened);
    key_origins.retain(|path, _| flattened.contains_key(path));

    let mut scratch = Vec::with_capacity(256);
    encode_merge_canonical_bytes_into(&canonical_target, &applied_order, &flattened, &mut scratch);
    let merged_digest_blake3 = *blake3::hash(&scratch).as_bytes();

    Ok(ConfigPatchMergeReport {
        target_config: canonical_target,
        applied_order,
        merged_tree,
        flattened,
        key_origins,
        conflicts,
        merged_digest_blake3,
    })
}

fn validate_base_tree(base: &BTreeMap<String, ConfigPatchValue>) -> Result<(), ConfigPatchError> {
    for (key, value) in base {
        validate_config_segment(key).map_err(|reason| ConfigPatchError::MalformedPath {
            patch_id: String::from("<base>"),
            path: key.clone(),
            reason,
        })?;
        value.validate_recursive("<base>", key, 1)?;
    }
    Ok(())
}

fn validate_and_order_patches<'a>(
    canonical_target: &str,
    patches: &'a [ModConfigPatch],
) -> Result<Vec<&'a ModConfigPatch>, ConfigPatchError> {
    let mut by_id: BTreeMap<String, &'a ModConfigPatch> = BTreeMap::new();

    for patch in patches {
        validate_patch_id(&patch.patch_id).map_err(|reason| ConfigPatchError::InvalidPatchId {
            patch_id: patch.patch_id.clone(),
            reason,
        })?;
        if patch.schema_version != CONFIG_PATCH_SCHEMA_VERSION {
            return Err(ConfigPatchError::UnsupportedSchemaVersion {
                patch_id: patch.patch_id.clone(),
                expected: CONFIG_PATCH_SCHEMA_VERSION,
                found: patch.schema_version,
            });
        }
        if !patch.mod_id.is_valid() {
            return Err(ConfigPatchError::InvalidModId {
                patch_id: patch.patch_id.clone(),
                mod_id: patch.mod_id.as_str().to_owned(),
            });
        }
        let patch_target = normalize_virtual_path(&patch.target_config).map_err(|err| {
            ConfigPatchError::MalformedTargetConfig {
                patch_id: patch.patch_id.clone(),
                target_config: patch.target_config.clone(),
                reason: err.to_string(),
            }
        })?;
        if is_reserved_mod_path(&patch_target) {
            return Err(ConfigPatchError::ReservedConfigPath {
                patch_id: patch.patch_id.clone(),
                path: patch_target,
            });
        }
        if patch_target != canonical_target {
            return Err(ConfigPatchError::TargetConfigMismatch {
                patch_id: patch.patch_id.clone(),
                expected: canonical_target.to_owned(),
                found: patch_target,
            });
        }
        validate_patch_ops(patch)?;
        if by_id.insert(patch.patch_id.clone(), patch).is_some() {
            return Err(ConfigPatchError::DuplicatePatchId {
                patch_id: patch.patch_id.clone(),
            });
        }
    }

    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (patch_id, patch) in &by_id {
        indegree.entry(patch_id.clone()).or_insert(0);
        for parent_id in &patch.extends {
            if parent_id == patch_id {
                return Err(ConfigPatchError::CyclicPatch {
                    cycle: vec![patch_id.clone(), patch_id.clone()],
                });
            }
            if !by_id.contains_key(parent_id) {
                return Err(ConfigPatchError::UnknownParentPatch {
                    patch_id: patch_id.clone(),
                    parent_id: parent_id.clone(),
                });
            }
            if dependents
                .entry(parent_id.clone())
                .or_default()
                .insert(patch_id.clone())
            {
                let count = indegree.entry(patch_id.clone()).or_insert(0);
                *count += 1;
            }
        }
    }

    let mut ready: BTreeSet<(i32, String, String)> = BTreeSet::new();
    for (patch_id, &deg) in &indegree {
        if deg == 0
            && let Some(patch) = by_id.get(patch_id)
        {
            ready.insert((
                patch.priority,
                patch.mod_id.as_str().to_owned(),
                patch.patch_id.clone(),
            ));
        }
    }

    let mut ordered = Vec::with_capacity(by_id.len());
    while let Some((_, _, next_id)) = ready.pop_first() {
        if let Some(patch) = by_id.get(&next_id) {
            ordered.push(*patch);
        }
        if let Some(children) = dependents.get(&next_id) {
            for child_id in children {
                if let Some(deg) = indegree.get_mut(child_id) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0
                        && let Some(child_patch) = by_id.get(child_id)
                    {
                        ready.insert((
                            child_patch.priority,
                            child_patch.mod_id.as_str().to_owned(),
                            child_patch.patch_id.clone(),
                        ));
                    }
                }
            }
        }
    }

    if ordered.len() != by_id.len() {
        let cycle = find_patch_cycle(&by_id);
        return Err(ConfigPatchError::CyclicPatch { cycle });
    }

    Ok(ordered)
}

fn find_patch_cycle(by_id: &BTreeMap<String, &ModConfigPatch>) -> Vec<String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = Vec::new();
    let mut on_stack: BTreeSet<String> = BTreeSet::new();

    for start_id in by_id.keys() {
        if visited.contains(start_id) {
            continue;
        }
        if let Some(cycle) =
            dfs_patch_cycle(start_id, by_id, &mut visited, &mut stack, &mut on_stack)
        {
            return cycle;
        }
    }

    by_id.keys().cloned().collect()
}

fn dfs_patch_cycle(
    current: &str,
    by_id: &BTreeMap<String, &ModConfigPatch>,
    visited: &mut BTreeSet<String>,
    stack: &mut Vec<String>,
    on_stack: &mut BTreeSet<String>,
) -> Option<Vec<String>> {
    visited.insert(current.to_owned());
    stack.push(current.to_owned());
    on_stack.insert(current.to_owned());

    if let Some(patch) = by_id.get(current) {
        for parent in &patch.extends {
            if on_stack.contains(parent) {
                if let Some(pos) = stack.iter().position(|id| id == parent) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(parent.clone());
                    return Some(cycle);
                }
            } else if !visited.contains(parent)
                && let Some(cycle) = dfs_patch_cycle(parent, by_id, visited, stack, on_stack)
            {
                return Some(cycle);
            }
        }
    }

    let _ = stack.pop();
    on_stack.remove(current);
    None
}

fn validate_patch_ops(patch: &ModConfigPatch) -> Result<(), ConfigPatchError> {
    let mut copy_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for op in &patch.ops {
        match op {
            ConfigPatchOp::Set { path, value } => {
                let canonical = validate_op_path(&patch.patch_id, path)?;
                value.validate_recursive(&patch.patch_id, &canonical, 1)?;
            }
            ConfigPatchOp::Remove { path } => {
                let _ = validate_op_path(&patch.patch_id, path)?;
            }
            ConfigPatchOp::MergeMap { path, entries } => {
                let canonical = validate_op_path(&patch.patch_id, path)?;
                for (key, value) in entries {
                    validate_config_segment(key).map_err(|reason| {
                        ConfigPatchError::MalformedPath {
                            patch_id: patch.patch_id.clone(),
                            path: format!("{canonical}.{key}"),
                            reason,
                        }
                    })?;
                    let full_path = format!("{canonical}.{key}");
                    if is_reserved_config_patch_path(&full_path) {
                        return Err(ConfigPatchError::ReservedConfigPath {
                            patch_id: patch.patch_id.clone(),
                            path: full_path,
                        });
                    }
                    value.validate_recursive(&patch.patch_id, &full_path, 1)?;
                }
            }
            ConfigPatchOp::CopyFrom { path, source_path } => {
                let dst = validate_op_path(&patch.patch_id, path)?;
                let src = validate_op_path(&patch.patch_id, source_path)?;
                if dst == src
                    || dst.starts_with(&format!("{src}."))
                    || src.starts_with(&format!("{dst}."))
                {
                    return Err(ConfigPatchError::CyclicPatch {
                        cycle: vec![dst, src],
                    });
                }
                copy_edges.entry(dst).or_default().insert(src);
            }
        }
    }

    if let Some(cycle) = find_string_graph_cycle(&copy_edges) {
        return Err(ConfigPatchError::CyclicPatch { cycle });
    }

    Ok(())
}

fn find_string_graph_cycle(edges: &BTreeMap<String, BTreeSet<String>>) -> Option<Vec<String>> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = Vec::new();
    let mut on_stack: BTreeSet<String> = BTreeSet::new();

    for node in edges.keys() {
        if visited.contains(node) {
            continue;
        }
        if let Some(cycle) = dfs_string_cycle(node, edges, &mut visited, &mut stack, &mut on_stack)
        {
            return Some(cycle);
        }
    }
    None
}

fn dfs_string_cycle(
    current: &str,
    edges: &BTreeMap<String, BTreeSet<String>>,
    visited: &mut BTreeSet<String>,
    stack: &mut Vec<String>,
    on_stack: &mut BTreeSet<String>,
) -> Option<Vec<String>> {
    visited.insert(current.to_owned());
    stack.push(current.to_owned());
    on_stack.insert(current.to_owned());

    if let Some(neighbors) = edges.get(current) {
        for next in neighbors {
            if on_stack.contains(next) {
                if let Some(pos) = stack.iter().position(|id| id == next) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(next.clone());
                    return Some(cycle);
                }
            } else if !visited.contains(next)
                && let Some(cycle) = dfs_string_cycle(next, edges, visited, stack, on_stack)
            {
                return Some(cycle);
            }
        }
    }

    let _ = stack.pop();
    on_stack.remove(current);
    None
}

fn validate_op_path(patch_id: &str, raw_path: &str) -> Result<String, ConfigPatchError> {
    let canonical = normalize_config_patch_path(raw_path).map_err(|reason| {
        ConfigPatchError::MalformedPath {
            patch_id: patch_id.to_owned(),
            path: raw_path.to_owned(),
            reason,
        }
    })?;
    if is_reserved_config_patch_path(&canonical) {
        return Err(ConfigPatchError::ReservedConfigPath {
            patch_id: patch_id.to_owned(),
            path: canonical,
        });
    }
    Ok(canonical)
}

fn apply_patch_ops(
    target_config: &str,
    patch: &ModConfigPatch,
    mod_origin: &ConfigPatchOrigin,
    tree: &mut BTreeMap<String, ConfigPatchValue>,
    key_origins: &mut BTreeMap<String, ConfigPatchOrigin>,
    conflicts: &mut Vec<ConfigPatchConflict>,
) -> Result<(), ConfigPatchError> {
    for op in &patch.ops {
        match op {
            ConfigPatchOp::Set { path, value } => {
                let canonical = validate_op_path(&patch.patch_id, path)?;
                apply_set_value(
                    target_config,
                    patch,
                    mod_origin,
                    &canonical,
                    value.clone(),
                    tree,
                    key_origins,
                    conflicts,
                );
            }
            ConfigPatchOp::Remove { path } => {
                let canonical = validate_op_path(&patch.patch_id, path)?;
                apply_remove_value(
                    target_config,
                    patch,
                    &canonical,
                    tree,
                    key_origins,
                    conflicts,
                );
            }
            ConfigPatchOp::MergeMap { path, entries } => {
                let canonical = validate_op_path(&patch.patch_id, path)?;
                for (key, value) in entries {
                    let full_path = format!("{canonical}.{key}");
                    apply_set_value(
                        target_config,
                        patch,
                        mod_origin,
                        &full_path,
                        value.clone(),
                        tree,
                        key_origins,
                        conflicts,
                    );
                }
            }
            ConfigPatchOp::CopyFrom { path, source_path } => {
                let dst = validate_op_path(&patch.patch_id, path)?;
                let src = validate_op_path(&patch.patch_id, source_path)?;
                let Some(cloned) = get_path_value(tree, &src).cloned() else {
                    return Err(ConfigPatchError::CopySourceNotFound {
                        patch_id: patch.patch_id.clone(),
                        source_path: src,
                        target_path: dst,
                    });
                };
                apply_set_value(
                    target_config,
                    patch,
                    mod_origin,
                    &dst,
                    cloned,
                    tree,
                    key_origins,
                    conflicts,
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_set_value(
    target_config: &str,
    patch: &ModConfigPatch,
    mod_origin: &ConfigPatchOrigin,
    canonical_path: &str,
    value: ConfigPatchValue,
    tree: &mut BTreeMap<String, ConfigPatchValue>,
    key_origins: &mut BTreeMap<String, ConfigPatchOrigin>,
    conflicts: &mut Vec<ConfigPatchConflict>,
) {
    let previous = set_path_value(tree, canonical_path, value.clone());
    if let Some(prev_value) = previous {
        let prev_origin = key_origins
            .get(canonical_path)
            .cloned()
            .unwrap_or(ConfigPatchOrigin::Base);
        let kind = if prev_value.kind_name() != value.kind_name() {
            ConfigPatchConflictKind::TypeReplaced
        } else {
            ConfigPatchConflictKind::ValueOverridden
        };
        conflicts.push(ConfigPatchConflict {
            target_config: target_config.to_owned(),
            path: canonical_path.to_owned(),
            kind,
            previous_origin: prev_origin,
            previous_value: Some(prev_value),
            winning_mod_id: patch.mod_id.clone(),
            winning_patch_id: patch.patch_id.clone(),
            winning_priority: patch.priority,
            winning_value: Some(value.clone()),
        });
    }

    let prefix = format!("{canonical_path}.");
    key_origins.retain(|key, _| key != canonical_path && !key.starts_with(&prefix));
    let mut sub_flat = BTreeMap::new();
    flatten_value(canonical_path, &value, &mut sub_flat);
    for leaf_path in sub_flat.keys() {
        key_origins.insert(leaf_path.clone(), mod_origin.clone());
    }
}

fn apply_remove_value(
    target_config: &str,
    patch: &ModConfigPatch,
    canonical_path: &str,
    tree: &mut BTreeMap<String, ConfigPatchValue>,
    key_origins: &mut BTreeMap<String, ConfigPatchOrigin>,
    conflicts: &mut Vec<ConfigPatchConflict>,
) {
    if let Some(prev_value) = remove_path_value(tree, canonical_path) {
        let prev_origin = key_origins
            .get(canonical_path)
            .cloned()
            .unwrap_or(ConfigPatchOrigin::Base);
        conflicts.push(ConfigPatchConflict {
            target_config: target_config.to_owned(),
            path: canonical_path.to_owned(),
            kind: ConfigPatchConflictKind::KeyRemoved,
            previous_origin: prev_origin,
            previous_value: Some(prev_value),
            winning_mod_id: patch.mod_id.clone(),
            winning_patch_id: patch.patch_id.clone(),
            winning_priority: patch.priority,
            winning_value: None,
        });
        let prefix = format!("{canonical_path}.");
        key_origins.retain(|key, _| key != canonical_path && !key.starts_with(&prefix));
    }
}

fn get_path_value<'a>(
    tree: &'a BTreeMap<String, ConfigPatchValue>,
    canonical_path: &str,
) -> Option<&'a ConfigPatchValue> {
    let mut segments = canonical_path.split('.');
    let first = segments.next()?;
    let mut current = tree.get(first)?;
    for seg in segments {
        match current {
            ConfigPatchValue::Map(map) => {
                current = map.get(seg)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

fn set_path_value(
    tree: &mut BTreeMap<String, ConfigPatchValue>,
    canonical_path: &str,
    value: ConfigPatchValue,
) -> Option<ConfigPatchValue> {
    let segments: Vec<&str> = canonical_path.split('.').collect();
    let Some((&last, parents)) = segments.split_last() else {
        return None;
    };
    let mut current_map = tree;
    for &seg in parents {
        let needs_map = !matches!(current_map.get(seg), Some(ConfigPatchValue::Map(_)));
        if needs_map {
            current_map.insert(seg.to_owned(), ConfigPatchValue::Map(BTreeMap::new()));
        }
        match current_map.get_mut(seg) {
            Some(ConfigPatchValue::Map(next_map)) => {
                current_map = next_map;
            }
            _ => return None,
        }
    }
    current_map.insert(last.to_owned(), value)
}

fn remove_path_value(
    tree: &mut BTreeMap<String, ConfigPatchValue>,
    canonical_path: &str,
) -> Option<ConfigPatchValue> {
    let segments: Vec<&str> = canonical_path.split('.').collect();
    let Some((&last, parents)) = segments.split_last() else {
        return None;
    };
    let mut current_map = tree;
    for &seg in parents {
        match current_map.get_mut(seg) {
            Some(ConfigPatchValue::Map(next_map)) => {
                current_map = next_map;
            }
            _ => return None,
        }
    }
    current_map.remove(last)
}

fn flatten_map(
    prefix: &str,
    map: &BTreeMap<String, ConfigPatchValue>,
    out: &mut BTreeMap<String, ConfigPatchValue>,
) {
    for (key, value) in map {
        let full = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        flatten_value(&full, value, out);
    }
}

fn flatten_value(
    path: &str,
    value: &ConfigPatchValue,
    out: &mut BTreeMap<String, ConfigPatchValue>,
) {
    match value {
        ConfigPatchValue::Map(map) if !map.is_empty() => flatten_map(path, map, out),
        _ => {
            out.insert(path.to_owned(), value.clone());
        }
    }
}

fn encode_merge_canonical_bytes_into(
    target_config: &str,
    applied_order: &[AppliedPatchRecord],
    flattened: &BTreeMap<String, ConfigPatchValue>,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(CONFIG_PATCH_DIGEST_DOMAIN);
    out.extend_from_slice(&CONFIG_PATCH_SCHEMA_VERSION.to_le_bytes());
    write_len_prefixed_str(out, target_config);
    out.extend_from_slice(&(applied_order.len() as u64).to_le_bytes());
    for record in applied_order {
        write_len_prefixed_str(out, record.mod_id.as_str());
        write_len_prefixed_str(out, &record.patch_id);
        out.extend_from_slice(&record.priority.to_le_bytes());
        out.extend_from_slice(&(record.op_count as u64).to_le_bytes());
    }
    out.extend_from_slice(&(flattened.len() as u64).to_le_bytes());
    for (path, value) in flattened {
        write_len_prefixed_str(out, path);
        value.encode_canonical_bytes_into(out);
    }
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtual_mounts::MOUNT_PRIORITY_MOD;

    fn make_patch(
        patch_id: &str,
        mod_id: &str,
        priority: i32,
        ops: Vec<ConfigPatchOp>,
    ) -> ModConfigPatch {
        ModConfigPatch {
            schema_version: CONFIG_PATCH_SCHEMA_VERSION,
            patch_id: patch_id.to_owned(),
            mod_id: ModId::parse(mod_id).expect("mod id"),
            priority,
            target_config: String::from("config/gameplay.ron"),
            extends: BTreeSet::new(),
            ops,
        }
    }

    #[test]
    fn higher_priority_mod_overrides_lower_priority_and_records_audit() {
        let mut base = BTreeMap::new();
        let mut combat = BTreeMap::new();
        combat.insert(String::from("damage"), ConfigPatchValue::Int(10));
        combat.insert(
            String::from("crit_rate"),
            ConfigPatchValue::from_f64(0.1).expect("f64"),
        );
        base.insert(String::from("combat"), ConfigPatchValue::Map(combat));

        let patch_a = make_patch(
            "patch.a",
            "community.alpha",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::Int(20),
            }],
        );
        let patch_b = make_patch(
            "patch.b",
            "community.beta",
            MOUNT_PRIORITY_MOD + 1,
            vec![ConfigPatchOp::Set {
                path: String::from("combat.damage"),
                value: ConfigPatchValue::Int(35),
            }],
        );

        let report_ab = merge_mod_config_patches(
            "config/gameplay.ron",
            &base,
            &[patch_a.clone(), patch_b.clone()],
        )
        .expect("merge ab");
        let report_ba = merge_mod_config_patches("config/gameplay.ron", &base, &[patch_b, patch_a])
            .expect("merge ba");

        assert_eq!(
            report_ab.merged_digest_blake3,
            report_ba.merged_digest_blake3
        );
        assert_eq!(
            report_ab.flattened.get("combat.damage"),
            Some(&ConfigPatchValue::Int(35))
        );
        assert_eq!(report_ab.conflicts.len(), 2);
        assert_eq!(
            report_ab.conflicts[0].previous_origin,
            ConfigPatchOrigin::Base
        );
        assert_eq!(
            report_ab.conflicts[0].winning_mod_id.as_str(),
            "community.alpha"
        );
        assert_eq!(
            report_ab.conflicts[1].previous_origin,
            ConfigPatchOrigin::Mod {
                mod_id: ModId::parse("community.alpha").expect("id"),
                patch_id: String::from("patch.a"),
                priority: MOUNT_PRIORITY_MOD,
            }
        );
        assert_eq!(
            report_ab.conflicts[1].winning_mod_id.as_str(),
            "community.beta"
        );
    }

    #[test]
    fn rejects_malformed_paths_reserved_paths_and_cyclic_patches() {
        let base = BTreeMap::new();
        let bad_path = make_patch(
            "patch.bad",
            "community.bad",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("combat..damage"),
                value: ConfigPatchValue::Int(1),
            }],
        );
        assert!(matches!(
            merge_mod_config_patches("config/gameplay.ron", &base, &[bad_path]),
            Err(ConfigPatchError::MalformedPath { .. })
        ));

        let reserved = make_patch(
            "patch.reserved",
            "community.bad",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("engine.internal.boot"),
                value: ConfigPatchValue::Bool(false),
            }],
        );
        assert!(matches!(
            merge_mod_config_patches("config/gameplay.ron", &base, &[reserved]),
            Err(ConfigPatchError::ReservedConfigPath { .. })
        ));

        let mut cyc_a = make_patch("patch.cyc_a", "community.a", MOUNT_PRIORITY_MOD, vec![]);
        cyc_a.extends.insert(String::from("patch.cyc_b"));
        let mut cyc_b = make_patch("patch.cyc_b", "community.b", MOUNT_PRIORITY_MOD + 1, vec![]);
        cyc_b.extends.insert(String::from("patch.cyc_a"));
        assert!(matches!(
            merge_mod_config_patches("config/gameplay.ron", &base, &[cyc_a, cyc_b]),
            Err(ConfigPatchError::CyclicPatch { .. })
        ));
    }
}

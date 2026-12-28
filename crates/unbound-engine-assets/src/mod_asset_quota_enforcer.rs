use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::mod_manifest::MAX_ACTIVE_MODS;

pub const MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION: u32 = 1;
pub const MOD_ASSET_QUOTA_ENFORCER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.mod_asset_quota_enforcer.v1";

pub const DEFAULT_MOD_MAX_FILES_PER_MOD: usize = 4_096;
pub const DEFAULT_MOD_MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MOD_MAX_TOTAL_BYTES_PER_MOD: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MOD_MAX_ACTIVE_MODS: usize = MAX_ACTIVE_MODS;

pub const DEFAULT_QUOTA_RESERVED_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/"];
pub const DEFAULT_QUOTA_RESERVED_EXACT_PATHS: &[&str] = &[
    "engine/internal",
    "meta/package-manifest.json",
    "crash-bundle",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModQuotaPolicy {
    pub max_files_per_mod: usize,
    pub max_single_file_bytes: u64,
    pub max_total_bytes_per_mod: u64,
    pub max_active_mods: usize,
    pub extra_reserved_prefixes: BTreeSet<String>,
}

impl Default for ModQuotaPolicy {
    fn default() -> Self {
        Self {
            max_files_per_mod: DEFAULT_MOD_MAX_FILES_PER_MOD,
            max_single_file_bytes: DEFAULT_MOD_MAX_SINGLE_FILE_BYTES,
            max_total_bytes_per_mod: DEFAULT_MOD_MAX_TOTAL_BYTES_PER_MOD,
            max_active_mods: DEFAULT_MOD_MAX_ACTIVE_MODS,
            extra_reserved_prefixes: BTreeSet::new(),
        }
    }
}

impl ModQuotaPolicy {
    #[must_use]
    pub fn with_extra_reserved_prefix(mut self, prefix: impl Into<String>) -> Self {
        let raw = prefix.into();
        if let Some(normalized) = normalize_reserved_prefix(&raw) {
            self.extra_reserved_prefixes.insert(normalized);
        }
        self
    }

    pub fn validate(&self) -> Result<(), ModAssetQuotaError> {
        if self.max_active_mods > MAX_ACTIVE_MODS {
            return Err(ModAssetQuotaError::InvalidPolicyActiveModLimit {
                requested: self.max_active_mods,
                max_allowed: MAX_ACTIVE_MODS,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn normalized(&self) -> Self {
        let extra_reserved_prefixes = self
            .extra_reserved_prefixes
            .iter()
            .filter_map(|prefix| normalize_reserved_prefix(prefix))
            .collect();
        Self {
            max_files_per_mod: self.max_files_per_mod,
            max_single_file_bytes: self.max_single_file_bytes,
            max_total_bytes_per_mod: self.max_total_bytes_per_mod,
            max_active_mods: self.max_active_mods.min(MAX_ACTIVE_MODS),
            extra_reserved_prefixes,
        }
    }

    #[must_use]
    pub fn is_reserved_path(&self, normalized_path: &str) -> bool {
        let lower = normalized_path.to_ascii_lowercase();
        if DEFAULT_QUOTA_RESERVED_EXACT_PATHS
            .iter()
            .any(|exact| lower == *exact)
            || DEFAULT_QUOTA_RESERVED_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
            || lower.starts_with("meta/package-manifest.json/")
        {
            return true;
        }

        self.extra_reserved_prefixes.iter().any(|raw_prefix| {
            let Some(prefix) = normalize_reserved_prefix(raw_prefix) else {
                return false;
            };
            matches_reserved_prefix(&lower, &prefix)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModAssetMountEntry {
    pub path: String,
    pub size_bytes: u64,
    pub content_digest: [u8; 32],
}

impl ModAssetMountEntry {
    #[must_use]
    pub fn new(path: impl Into<String>, size_bytes: u64, content_digest: [u8; 32]) -> Self {
        Self {
            path: path.into(),
            size_bytes,
            content_digest,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuotaViolationKind {
    ReservedNamespace,
    PathTraversal,
    SingleFileTooLarge,
    FileCountExceeded,
    TotalBytesExceeded,
    ActiveModLimitExceeded,
}

impl QuotaViolationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReservedNamespace => "reserved_namespace",
            Self::PathTraversal => "path_traversal",
            Self::SingleFileTooLarge => "single_file_too_large",
            Self::FileCountExceeded => "file_count_exceeded",
            Self::TotalBytesExceeded => "total_bytes_exceeded",
            Self::ActiveModLimitExceeded => "active_mod_limit_exceeded",
        }
    }

    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::ReservedNamespace => 1,
            Self::PathTraversal => 2,
            Self::SingleFileTooLarge => 3,
            Self::FileCountExceeded => 4,
            Self::TotalBytesExceeded => 5,
            Self::ActiveModLimitExceeded => 6,
        }
    }
}

impl fmt::Display for QuotaViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QuotaViolationRecord {
    pub mod_id: String,
    pub path: String,
    pub violation_kind: QuotaViolationKind,
    pub detail: String,
}

impl QuotaViolationRecord {
    #[must_use]
    pub fn new(
        mod_id: impl Into<String>,
        path: impl Into<String>,
        violation_kind: QuotaViolationKind,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            path: path.into(),
            violation_kind,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModQuotaUsage {
    pub mod_id: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub mounted_entries: BTreeMap<String, ModAssetMountEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModQuotaReport {
    pub mod_id: String,
    pub dry_run: bool,
    pub admitted: bool,
    pub evaluated_file_count: usize,
    pub evaluated_total_bytes: u64,
    pub projected_file_count: usize,
    pub projected_total_bytes: u64,
    pub projected_active_mods: usize,
    pub violations: Vec<QuotaViolationRecord>,
}

impl ModQuotaReport {
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.admitted
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModAssetQuotaError {
    EmptyModId,
    InvalidModId {
        mod_id: String,
    },
    InvalidPolicyActiveModLimit {
        requested: usize,
        max_allowed: usize,
    },
    ModAlreadyRegistered {
        mod_id: String,
    },
    ModNotFound {
        mod_id: String,
    },
    QuotaRejected {
        report: Box<ModQuotaReport>,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        found: u32,
    },
}

impl fmt::Display for ModAssetQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyModId => write!(f, "mod_id must not be empty"),
            Self::InvalidModId { mod_id } => {
                write!(f, "mod_id `{mod_id}` contains invalid control characters")
            }
            Self::InvalidPolicyActiveModLimit {
                requested,
                max_allowed,
            } => write!(
                f,
                "policy max_active_mods ({requested}) exceeds hard ceiling ({max_allowed})"
            ),
            Self::ModAlreadyRegistered { mod_id } => {
                write!(f, "mod `{mod_id}` is already registered in quota enforcer")
            }
            Self::ModNotFound { mod_id } => {
                write!(f, "mod `{mod_id}` is not registered in quota enforcer")
            }
            Self::QuotaRejected { report } => write!(
                f,
                "mod `{}` rejected with {} quota violation(s)",
                report.mod_id,
                report.violations.len()
            ),
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "unsupported mod asset quota enforcer schema version: expected {expected}, found {found}"
            ),
        }
    }
}

impl std::error::Error for ModAssetQuotaError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModAssetQuotaEnforcerSnapshot {
    pub schema_version: u32,
    pub policy: ModQuotaPolicy,
    pub active_mods: BTreeMap<String, ModQuotaUsage>,
    pub violation_ledger: Vec<QuotaViolationRecord>,
}

#[derive(Debug, Clone)]
pub struct ModAssetQuotaEnforcer {
    policy: ModQuotaPolicy,
    active_mods: BTreeMap<String, ModQuotaUsage>,
    violation_ledger: Vec<QuotaViolationRecord>,
    pie_snapshot: Option<ModAssetQuotaEnforcerSnapshot>,
}

impl Default for ModAssetQuotaEnforcer {
    fn default() -> Self {
        Self::new(ModQuotaPolicy::default())
    }
}

impl ModAssetQuotaEnforcer {
    /// Creates a new enforcer, clamping `policy.max_active_mods` to `MAX_ACTIVE_MODS` (99)
    /// and normalizing extra reserved prefixes without panicking.
    #[must_use]
    pub fn new(policy: ModQuotaPolicy) -> Self {
        Self {
            policy: policy.normalized(),
            active_mods: BTreeMap::new(),
            violation_ledger: Vec::new(),
            pie_snapshot: None,
        }
    }

    /// Creates a new enforcer after strictly validating the policy (rejecting `max_active_mods > 99`).
    pub fn try_new(policy: ModQuotaPolicy) -> Result<Self, ModAssetQuotaError> {
        policy.validate()?;
        Ok(Self::new(policy))
    }

    #[must_use]
    pub fn policy(&self) -> &ModQuotaPolicy {
        &self.policy
    }

    #[must_use]
    pub fn active_mod_count(&self) -> usize {
        self.active_mods.len()
    }

    #[must_use]
    pub fn active_mods(&self) -> &BTreeMap<String, ModQuotaUsage> {
        &self.active_mods
    }

    #[must_use]
    pub fn mod_usage(&self, mod_id: &str) -> Option<&ModQuotaUsage> {
        self.active_mods.get(mod_id)
    }

    #[must_use]
    pub fn total_mounted_files(&self) -> usize {
        self.active_mods
            .values()
            .fold(0usize, |acc, usage| acc.saturating_add(usage.file_count))
    }

    #[must_use]
    pub fn total_mounted_bytes(&self) -> u64 {
        self.active_mods
            .values()
            .fold(0u64, |acc, usage| acc.saturating_add(usage.total_bytes))
    }

    #[must_use]
    pub fn violation_ledger(&self) -> &[QuotaViolationRecord] {
        &self.violation_ledger
    }

    pub fn clear_violation_ledger(&mut self) {
        self.violation_ledger.clear();
    }

    /// Evaluates a full or incremental mod mount without mutating any internal state (zero side effects).
    pub fn preflight_mod_mount(
        &self,
        mod_id: &str,
        entries: &[ModAssetMountEntry],
    ) -> Result<ModQuotaReport, ModAssetQuotaError> {
        validate_mod_id(mod_id)?;
        let (report, _) = self.evaluate_mount(mod_id, entries, true);
        Ok(report)
    }

    /// Registers a brand-new mod package. Fails explicitly if `mod_id` is already registered.
    pub fn register_mod(
        &mut self,
        mod_id: &str,
        entries: &[ModAssetMountEntry],
    ) -> Result<ModQuotaReport, ModAssetQuotaError> {
        validate_mod_id(mod_id)?;
        if self.active_mods.contains_key(mod_id) {
            return Err(ModAssetQuotaError::ModAlreadyRegistered {
                mod_id: mod_id.to_string(),
            });
        }
        self.commit_evaluated_mount(mod_id, entries)
    }

    /// Incrementally registers or updates asset entries for a new or already-active mod.
    /// Rejected batches are atomic and never partially mutate active mod quota state.
    pub fn mount_mod_incremental(
        &mut self,
        mod_id: &str,
        entries: &[ModAssetMountEntry],
    ) -> Result<ModQuotaReport, ModAssetQuotaError> {
        validate_mod_id(mod_id)?;
        self.commit_evaluated_mount(mod_id, entries)
    }

    /// Unloads an active mod and releases all of its file count and byte quota.
    pub fn unload_mod(&mut self, mod_id: &str) -> Result<ModQuotaUsage, ModAssetQuotaError> {
        validate_mod_id(mod_id)?;
        self.active_mods
            .remove(mod_id)
            .ok_or_else(|| ModAssetQuotaError::ModNotFound {
                mod_id: mod_id.to_string(),
            })
    }

    /// Clears all mounted mods and recorded violations while preserving the configured policy.
    pub fn reset(&mut self) {
        self.active_mods.clear();
        self.violation_ledger.clear();
    }

    #[must_use]
    pub fn snapshot(&self) -> ModAssetQuotaEnforcerSnapshot {
        ModAssetQuotaEnforcerSnapshot {
            schema_version: MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION,
            policy: self.policy.clone(),
            active_mods: self.active_mods.clone(),
            violation_ledger: self.violation_ledger.clone(),
        }
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot: &ModAssetQuotaEnforcerSnapshot,
    ) -> Result<(), ModAssetQuotaError> {
        if snapshot.schema_version != MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION {
            return Err(ModAssetQuotaError::UnsupportedSchemaVersion {
                expected: MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION,
                found: snapshot.schema_version,
            });
        }
        snapshot.policy.validate()?;
        self.policy = snapshot.policy.normalized();
        self.active_mods = snapshot.active_mods.clone();
        self.violation_ledger = snapshot.violation_ledger.clone();
        sort_and_dedup_violations(&mut self.violation_ledger);
        Ok(())
    }

    /// Computes a domain-separated BLAKE3 state hash covering policy, extra reserved prefixes,
    /// active mod usages, and violation ledger.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_ASSET_QUOTA_ENFORCER_STATE_HASH_DOMAIN);
        hasher.update(&MOD_ASSET_QUOTA_ENFORCER_SCHEMA_VERSION.to_le_bytes());

        hasher.update(&(self.policy.max_files_per_mod as u64).to_le_bytes());
        hasher.update(&self.policy.max_single_file_bytes.to_le_bytes());
        hasher.update(&self.policy.max_total_bytes_per_mod.to_le_bytes());
        hasher.update(&(self.policy.max_active_mods as u64).to_le_bytes());
        hasher.update(&(self.policy.extra_reserved_prefixes.len() as u64).to_le_bytes());
        for prefix in &self.policy.extra_reserved_prefixes {
            hash_str(&mut hasher, prefix);
        }

        hasher.update(&(self.active_mods.len() as u64).to_le_bytes());
        for (mod_id, usage) in &self.active_mods {
            hash_str(&mut hasher, mod_id);
            hasher.update(&(usage.file_count as u64).to_le_bytes());
            hasher.update(&usage.total_bytes.to_le_bytes());
            hasher.update(&(usage.mounted_entries.len() as u64).to_le_bytes());
            for (path, entry) in &usage.mounted_entries {
                hash_str(&mut hasher, path);
                hasher.update(&entry.size_bytes.to_le_bytes());
                hasher.update(&entry.content_digest);
            }
        }

        hasher.update(&(self.violation_ledger.len() as u64).to_le_bytes());
        for record in &self.violation_ledger {
            hash_str(&mut hasher, &record.mod_id);
            hash_str(&mut hasher, &record.path);
            hasher.update(&[record.violation_kind.discriminant()]);
            hash_str(&mut hasher, &record.detail);
        }

        *hasher.finalize().as_bytes()
    }

    fn commit_evaluated_mount(
        &mut self,
        mod_id: &str,
        entries: &[ModAssetMountEntry],
    ) -> Result<ModQuotaReport, ModAssetQuotaError> {
        let (report, projected_usage) = self.evaluate_mount(mod_id, entries, false);
        if report.admitted {
            self.active_mods.insert(mod_id.to_string(), projected_usage);
            Ok(report)
        } else {
            self.violation_ledger
                .extend(report.violations.iter().cloned());
            sort_and_dedup_violations(&mut self.violation_ledger);
            Err(ModAssetQuotaError::QuotaRejected {
                report: Box::new(report),
            })
        }
    }

    fn evaluate_mount(
        &self,
        mod_id: &str,
        entries: &[ModAssetMountEntry],
        dry_run: bool,
    ) -> (ModQuotaReport, ModQuotaUsage) {
        let mut violations = Vec::new();
        let existing_mod = self.active_mods.get(mod_id);
        let projected_active_mods = if existing_mod.is_some() {
            self.active_mods.len()
        } else {
            self.active_mods.len().saturating_add(1)
        };

        let effective_active_mod_limit = self.policy.max_active_mods.min(MAX_ACTIVE_MODS);
        if existing_mod.is_none() && projected_active_mods > effective_active_mod_limit {
            violations.push(QuotaViolationRecord::new(
                mod_id,
                "",
                QuotaViolationKind::ActiveModLimitExceeded,
                format!(
                    "active mod count {projected_active_mods} exceeds policy limit {effective_active_mod_limit}"
                ),
            ));
        }

        let mut simulated_entries = existing_mod
            .map(|usage| usage.mounted_entries.clone())
            .unwrap_or_default();
        let mut simulated_total_bytes = existing_mod.map_or(0u64, |usage| usage.total_bytes);
        let mut total_bytes_overflowed = false;

        let mut evaluated_total_bytes = 0u64;

        for entry in entries {
            evaluated_total_bytes = evaluated_total_bytes.saturating_add(entry.size_bytes);

            let normalized_path = match normalize_mod_virtual_path(&entry.path) {
                Ok(path) => path,
                Err(reason) => {
                    violations.push(QuotaViolationRecord::new(
                        mod_id,
                        &entry.path,
                        QuotaViolationKind::PathTraversal,
                        reason,
                    ));
                    continue;
                }
            };

            if self.policy.is_reserved_path(&normalized_path) {
                violations.push(QuotaViolationRecord::new(
                    mod_id,
                    &normalized_path,
                    QuotaViolationKind::ReservedNamespace,
                    format!("virtual path `{normalized_path}` targets a reserved namespace"),
                ));
            }

            if entry.size_bytes > self.policy.max_single_file_bytes {
                violations.push(QuotaViolationRecord::new(
                    mod_id,
                    &normalized_path,
                    QuotaViolationKind::SingleFileTooLarge,
                    format!(
                        "file size {} bytes exceeds single-file limit {} bytes",
                        entry.size_bytes, self.policy.max_single_file_bytes
                    ),
                ));
            }

            if let Some(previous) = simulated_entries.get(&normalized_path) {
                simulated_total_bytes = simulated_total_bytes.saturating_sub(previous.size_bytes);
            }

            match simulated_total_bytes.checked_add(entry.size_bytes) {
                Some(sum) => simulated_total_bytes = sum,
                None => {
                    simulated_total_bytes = simulated_total_bytes.saturating_add(entry.size_bytes);
                    total_bytes_overflowed = true;
                }
            }

            simulated_entries.insert(
                normalized_path.clone(),
                ModAssetMountEntry {
                    path: normalized_path.clone(),
                    size_bytes: entry.size_bytes,
                    content_digest: entry.content_digest,
                },
            );

            if simulated_entries.len() > self.policy.max_files_per_mod {
                violations.push(QuotaViolationRecord::new(
                    mod_id,
                    &normalized_path,
                    QuotaViolationKind::FileCountExceeded,
                    format!(
                        "mod file count {} exceeds limit {}",
                        simulated_entries.len(),
                        self.policy.max_files_per_mod
                    ),
                ));
            }

            if total_bytes_overflowed || simulated_total_bytes > self.policy.max_total_bytes_per_mod
            {
                let detail = if total_bytes_overflowed {
                    format!(
                        "mod total bytes overflowed u64::MAX (saturated at {simulated_total_bytes}, limit {})",
                        self.policy.max_total_bytes_per_mod
                    )
                } else {
                    format!(
                        "mod total bytes {simulated_total_bytes} exceeds budget {}",
                        self.policy.max_total_bytes_per_mod
                    )
                };
                violations.push(QuotaViolationRecord::new(
                    mod_id,
                    &normalized_path,
                    QuotaViolationKind::TotalBytesExceeded,
                    detail,
                ));
            }
        }

        sort_and_dedup_violations(&mut violations);

        let projected_file_count = simulated_entries.len();
        let admitted = violations.is_empty();

        let report = ModQuotaReport {
            mod_id: mod_id.to_string(),
            dry_run,
            admitted,
            evaluated_file_count: entries.len(),
            evaluated_total_bytes,
            projected_file_count,
            projected_total_bytes: simulated_total_bytes,
            projected_active_mods,
            violations,
        };

        let projected_usage = ModQuotaUsage {
            mod_id: mod_id.to_string(),
            file_count: projected_file_count,
            total_bytes: simulated_total_bytes,
            mounted_entries: simulated_entries,
        };

        (report, projected_usage)
    }
}

impl PieParticipant for ModAssetQuotaEnforcer {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_assets::ModAssetQuotaEnforcer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            let _ = self.restore_snapshot(&snapshot);
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Normalizes a mod virtual asset path and rejects traversal, absolute paths, drive letters,
/// empty paths, and illegal path characters.
pub fn normalize_mod_virtual_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(String::from("virtual path must not be empty"));
    }

    if let Some(bad_char) = raw.chars().find(|ch| is_illegal_path_char(*ch)) {
        return Err(format!(
            "virtual path contains illegal character `{}` (U+{:04X})",
            bad_char.escape_default(),
            bad_char as u32
        ));
    }

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("absolute virtual path `{raw}` is forbidden"));
    }

    if has_drive_or_scheme_prefix(raw) {
        return Err(format!(
            "virtual path `{raw}` with drive letter or scheme prefix is forbidden"
        ));
    }

    let unified = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for segment in unified.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(format!(
                "path traversal segment `..` in `{raw}` is forbidden"
            ));
        }
        segments.push(segment);
    }

    if segments.is_empty() {
        return Err(format!("virtual path `{raw}` normalizes to an empty path"));
    }

    Ok(segments.join("/"))
}

fn validate_mod_id(mod_id: &str) -> Result<(), ModAssetQuotaError> {
    if mod_id.is_empty() || mod_id.trim().is_empty() {
        return Err(ModAssetQuotaError::EmptyModId);
    }
    if mod_id.chars().any(char::is_control) {
        return Err(ModAssetQuotaError::InvalidModId {
            mod_id: mod_id.to_string(),
        });
    }
    Ok(())
}

fn is_illegal_path_char(ch: char) -> bool {
    ch == '\0' || ch.is_control() || matches!(ch, '?' | '*' | '<' | '>' | '|' | '"')
}

fn has_drive_or_scheme_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    raw.split(['/', '\\'])
        .next()
        .is_some_and(|first_segment| first_segment.contains(':'))
}

fn normalize_reserved_prefix(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .replace('\\', "/")
        .trim_matches('/')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn matches_reserved_prefix(lower_path: &str, normalized_prefix: &str) -> bool {
    if lower_path == normalized_prefix {
        return true;
    }
    lower_path
        .strip_prefix(normalized_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn sort_and_dedup_violations(violations: &mut Vec<QuotaViolationRecord>) {
    violations.sort_by(|a, b| {
        a.mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.violation_kind.cmp(&b.violation_kind))
            .then_with(|| a.detail.cmp(&b.detail))
    });
    violations.dedup();
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

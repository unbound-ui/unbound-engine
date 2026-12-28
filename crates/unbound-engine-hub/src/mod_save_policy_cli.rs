use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::HubError;
use crate::json::ParsedJson;

/// Mod 存档兼容策略离线 CLI 报告 JSON schema 版本号。
pub const MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION: u32 = 1;
/// Mod 存档兼容策略报告与隔离清单 schema 版本号（与 `unbound-engine-persist::mod_save_policy` 对齐）。
pub const MOD_SAVE_POLICY_SCHEMA_VERSION: u32 = 1;
/// Mod 栈指纹 schema 版本号（与 `unbound-engine-persist::mod_fingerprint` 对齐）。
pub const MOD_FINGERPRINT_SCHEMA_VERSION: u32 = 1;

/// Mod 栈指纹 BLAKE3 域分离前缀。
pub const MOD_STACK_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-stack-fingerprint:v1\0";
/// 批量策略评估报告 BLAKE3 域分离前缀。
pub const MOD_POLICY_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-save-policy-report:v1\0";
/// 隔离清单 BLAKE3 域分离前缀。
pub const MOD_QUARANTINE_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-manifest:v1\0";

/// 诊断码：严格模式阻断。
pub const POLICY_DIAG_STRICT_BLOCKED: &str = "MOD_POLICY_STRICT_BLOCKED";
/// 诊断码：软降级缺失 Mod 告警。
pub const POLICY_DIAG_SOFT_DEGRADE_MISSING: &str = "MOD_POLICY_SOFT_DEGRADE_MISSING";
/// 诊断码：受保护 Mod 缺失阻断。
pub const POLICY_DIAG_PROTECTED_MOD_MISSING: &str = "MOD_POLICY_PROTECTED_MOD_MISSING";
/// 诊断码：软降级缺失 Mod 数量超限阻断。
pub const POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED: &str = "MOD_POLICY_SOFT_DEGRADE_LIMIT_EXCEEDED";
/// 诊断码：Mod 版本降级阻断。
pub const POLICY_DIAG_VERSION_DOWNGRADE: &str = "MOD_POLICY_VERSION_DOWNGRADE";
/// 诊断码：Mod 版本升级。
pub const POLICY_DIAG_VERSION_UPGRADE: &str = "MOD_POLICY_VERSION_UPGRADE";
/// 诊断码：Mod 清单哈希漂移阻断。
pub const POLICY_DIAG_MANIFEST_HASH_DRIFT: &str = "MOD_POLICY_MANIFEST_HASH_DRIFT";
/// 诊断码：VFS 快照哈希漂移。
pub const POLICY_DIAG_VFS_HASH_DRIFT: &str = "MOD_POLICY_VFS_HASH_DRIFT";
/// 诊断码：多余 Mod。
pub const POLICY_DIAG_EXTRA_MOD: &str = "MOD_POLICY_EXTRA_MOD";
/// 诊断码：隔离只读模式打开。
pub const POLICY_DIAG_QUARANTINE_READ_ONLY: &str = "MOD_POLICY_QUARANTINE_READ_ONLY";
/// 诊断码：存档槽位损坏或元数据非法。
pub const POLICY_DIAG_CORRUPTED_SLOT: &str = "MOD_POLICY_CORRUPTED_SLOT";
/// 诊断码：隔离清单校验失败。
pub const POLICY_DIAG_QUARANTINE_MANIFEST_INVALID: &str = "MOD_QUARANTINE_MANIFEST_INVALID";

const MAX_RON_PARSE_DEPTH: usize = 32;
static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// CLI 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSavePolicyOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModSavePolicyOutputFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format '{other}'; expected one of: text, json, ron"
            )),
        }
    }
}

/// 单个活跃 Mod 指纹条目（与 `unbound_engine_persist::mod_fingerprint::ModFingerprintEntry` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModFingerprintEntry {
    pub id: String,
    pub version: String,
    pub manifest_sha256: [u8; 32],
}

impl ModFingerprintEntry {
    pub fn manifest_sha256_hex(&self) -> String {
        hash_to_hex(&self.manifest_sha256)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_mod_save_policy_mod_id(&self.id)?;
        parse_semver(&self.version)?;
        Ok(())
    }
}

/// Mod 栈指纹记录（与 `unbound_engine_persist::mod_fingerprint::ModStackFingerprint` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModStackFingerprintRecord {
    pub schema_version: u32,
    pub active_mods: Vec<ModFingerprintEntry>,
    pub vfs_snapshot_blake3: [u8; 32],
}

impl ModStackFingerprintRecord {
    pub fn vfs_snapshot_blake3_hex(&self) -> String {
        hash_to_hex(&self.vfs_snapshot_blake3)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_FINGERPRINT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod stack fingerprint schema_version {} (expected {MOD_FINGERPRINT_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        let mut prev_id: Option<&str> = None;
        for entry in &self.active_mods {
            entry.validate()?;
            if let Some(prev) = prev_id {
                if entry.id.as_str() == prev {
                    return Err(format!("duplicate active mod id '{}'", entry.id));
                }
                if entry.id.as_str() < prev {
                    return Err(format!(
                        "active_mods must be sorted lexicographically by id ('{}' after '{prev}')",
                        entry.id
                    ));
                }
            }
            prev_id = Some(entry.id.as_str());
        }
        Ok(())
    }

    /// 计算与 `unbound_engine_persist::mod_fingerprint::ModStackFingerprint::compute_stack_digest`
    /// 逐字节一致的 BLAKE3 栈摘要。
    pub fn compute_stack_digest(&self) -> Result<[u8; 32], String> {
        self.validate()?;
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_STACK_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hasher.write_bytes(&self.vfs_snapshot_blake3);
        hasher.write_bytes(&(self.active_mods.len() as u64).to_le_bytes());
        for entry in &self.active_mods {
            hasher.write_bytes(&(entry.id.len() as u64).to_le_bytes());
            hasher.write_bytes(entry.id.as_bytes());
            hasher.write_bytes(&(entry.version.len() as u64).to_le_bytes());
            hasher.write_bytes(entry.version.as_bytes());
            hasher.write_bytes(&entry.manifest_sha256);
        }
        Ok(hasher.finalize())
    }

    pub fn compute_stack_digest_hex(&self) -> Result<String, String> {
        let digest = self.compute_stack_digest()?;
        Ok(hash_to_hex(&digest))
    }
}

/// 存档 Mod 兼容策略模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSavePolicyMode {
    #[default]
    StrictBlock,
    SoftDegradeMissing,
    QuarantineReadOnly,
}

impl ModSavePolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StrictBlock => "strict_block",
            Self::SoftDegradeMissing => "soft_degrade_missing",
            Self::QuarantineReadOnly => "quarantine_read_only",
        }
    }

    pub fn ron_variant(self) -> &'static str {
        match self {
            Self::StrictBlock => "StrictBlock",
            Self::SoftDegradeMissing => "SoftDegradeMissing",
            Self::QuarantineReadOnly => "QuarantineReadOnly",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" | "strict_block" | "strict-block" | "strictblock" => Ok(Self::StrictBlock),
            "soft"
            | "soft_degrade"
            | "soft-degrade"
            | "soft_degrade_missing"
            | "soft-degrade-missing"
            | "softdegrademissing" => Ok(Self::SoftDegradeMissing),
            "quarantine"
            | "quarantine_read_only"
            | "quarantine-read-only"
            | "quarantinereadonly" => Ok(Self::QuarantineReadOnly),
            other => Err(format!(
                "unsupported policy mode '{other}'; expected one of: strict, soft-degrade, quarantine-read-only"
            )),
        }
    }
}

/// 存档 Mod 兼容策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSavePolicyConfig {
    pub mode: ModSavePolicyMode,
    pub allow_extra_mods_in_soft_degrade: bool,
    pub allow_version_upgrade_in_soft_degrade: bool,
    pub strict_vfs_hash_on_soft_degrade: bool,
    pub max_soft_degrade_missing_mods: Option<usize>,
    pub protected_mod_ids: BTreeSet<String>,
}

impl Default for ModSavePolicyConfig {
    fn default() -> Self {
        Self::strict()
    }
}

impl ModSavePolicyConfig {
    pub fn strict() -> Self {
        Self {
            mode: ModSavePolicyMode::StrictBlock,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: true,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    pub fn soft_degrade_missing() -> Self {
        Self {
            mode: ModSavePolicyMode::SoftDegradeMissing,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: false,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    pub fn quarantine_read_only() -> Self {
        Self {
            mode: ModSavePolicyMode::QuarantineReadOnly,
            allow_extra_mods_in_soft_degrade: false,
            allow_version_upgrade_in_soft_degrade: false,
            strict_vfs_hash_on_soft_degrade: true,
            max_soft_degrade_missing_mods: None,
            protected_mod_ids: BTreeSet::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        for mod_id in &self.protected_mod_ids {
            validate_mod_save_policy_mod_id(mod_id)?;
        }
        Ok(())
    }
}

/// SemVer 2.0.0 版本关系。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModVersionRelation {
    Equal,
    Upgraded,
    Downgraded,
    BuildMetadataOnly,
}

impl ModVersionRelation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::Upgraded => "upgraded",
            Self::Downgraded => "downgraded",
            Self::BuildMetadataOnly => "build_metadata_only",
        }
    }
}

/// 策略危害类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModHazardKind {
    MissingMod,
    ProtectedModMissing,
    ExtraMod,
    VersionDowngrade,
    VersionUpgrade,
    ManifestHashDrift,
    VfsHashDrift,
    CorruptedEnvelope,
    CorruptedMetadata,
}

impl ModHazardKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingMod => "missing_mod",
            Self::ProtectedModMissing => "protected_mod_missing",
            Self::ExtraMod => "extra_mod",
            Self::VersionDowngrade => "version_downgrade",
            Self::VersionUpgrade => "version_upgrade",
            Self::ManifestHashDrift => "manifest_hash_drift",
            Self::VfsHashDrift => "vfs_hash_drift",
            Self::CorruptedEnvelope => "corrupted_envelope",
            Self::CorruptedMetadata => "corrupted_metadata",
        }
    }

    pub fn ron_variant(self) -> &'static str {
        match self {
            Self::MissingMod => "MissingMod",
            Self::ProtectedModMissing => "ProtectedModMissing",
            Self::ExtraMod => "ExtraMod",
            Self::VersionDowngrade => "VersionDowngrade",
            Self::VersionUpgrade => "VersionUpgrade",
            Self::ManifestHashDrift => "ManifestHashDrift",
            Self::VfsHashDrift => "VfsHashDrift",
            Self::CorruptedEnvelope => "CorruptedEnvelope",
            Self::CorruptedMetadata => "CorruptedMetadata",
        }
    }
}

/// 单项策略危害明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModPolicyHazard {
    pub kind: ModHazardKind,
    pub mod_id: Option<String>,
    pub saved_version: Option<String>,
    pub current_version: Option<String>,
    pub blocking: bool,
    pub detail: String,
}

/// 单槽位最终打开决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSaveOpenDecision {
    AllowReadWrite,
    AllowSoftDegraded,
    OpenQuarantineReadOnly,
    BlockAndQuarantine,
}

impl ModSaveOpenDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllowReadWrite => "allow_read_write",
            Self::AllowSoftDegraded => "allow_soft_degraded",
            Self::OpenQuarantineReadOnly => "open_quarantine_read_only",
            Self::BlockAndQuarantine => "block_and_quarantine",
        }
    }

    pub fn ron_variant(self) -> &'static str {
        match self {
            Self::AllowReadWrite => "AllowReadWrite",
            Self::AllowSoftDegraded => "AllowSoftDegraded",
            Self::OpenQuarantineReadOnly => "OpenQuarantineReadOnly",
            Self::BlockAndQuarantine => "BlockAndQuarantine",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow_read_write" | "allowreadwrite" => Ok(Self::AllowReadWrite),
            "allow_soft_degraded" | "allowsoftdegraded" => Ok(Self::AllowSoftDegraded),
            "open_quarantine_read_only" | "openquarantinereadonly" => {
                Ok(Self::OpenQuarantineReadOnly)
            }
            "block_and_quarantine" | "blockandquarantine" => Ok(Self::BlockAndQuarantine),
            other => Err(format!("unknown ModSaveOpenDecision '{other}'")),
        }
    }

    pub fn is_writable(self) -> bool {
        matches!(self, Self::AllowReadWrite | Self::AllowSoftDegraded)
    }

    pub fn is_quarantined(self) -> bool {
        matches!(
            self,
            Self::OpenQuarantineReadOnly | Self::BlockAndQuarantine
        )
    }
}

/// 单槽位策略评估结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotModPolicyEvaluation {
    pub slot_name: String,
    pub decision: ModSaveOpenDecision,
    pub writable: bool,
    pub quarantined: bool,
    pub legacy_baseline: bool,
    pub saved_stack_digest_hex: Option<String>,
    pub hazards: Vec<ModPolicyHazard>,
    pub degraded_missing_mods: Vec<String>,
    pub downgraded_mods: Vec<String>,
    pub hash_drifted_mods: Vec<String>,
    pub vfs_hash_drifted: bool,
    pub diagnostic_codes: Vec<String>,
    pub summary: String,
}

/// 隔离清单条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineManifestEntry {
    pub slot_name: String,
    pub decision: ModSaveOpenDecision,
    pub read_only_allowed: bool,
    pub saved_stack_digest_hex: Option<String>,
    pub reason_codes: Vec<String>,
    pub missing_mods: Vec<String>,
    pub downgraded_mods: Vec<String>,
    pub hash_drifted_mods: Vec<String>,
    pub vfs_hash_drifted: bool,
    pub summary: String,
}

/// 隔离清单（`ModQuarantineManifest`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineManifest {
    pub schema_version: u32,
    pub policy_mode: ModSavePolicyMode,
    pub target_stack_digest_hex: Option<String>,
    pub entries: BTreeMap<String, QuarantineManifestEntry>,
    pub total_quarantined: usize,
    pub read_only_openable_count: usize,
    pub hard_blocked_count: usize,
    pub manifest_digest_hex: String,
}

/// 批量 Mod 存档策略评估报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchModSavePolicyReport {
    pub schema_version: u32,
    pub policy: ModSavePolicyConfig,
    pub target_mods: Vec<String>,
    pub target_stack_digest_hex: Option<String>,
    pub entries: BTreeMap<String, SlotModPolicyEvaluation>,
    pub quarantine_manifest: ModQuarantineManifest,
    pub total_slots: usize,
    pub allow_read_write_count: usize,
    pub allow_soft_degraded_count: usize,
    pub quarantine_read_only_count: usize,
    pub blocked_count: usize,
    pub report_digest_hex: String,
}

/// 隔离清单校验发现项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineManifestVerifyFinding {
    pub code: String,
    pub slot_name: Option<String>,
    pub detail: String,
}

/// 隔离清单校验报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineManifestVerifyReport {
    pub schema_version: u32,
    pub valid: bool,
    pub policy_mode: ModSavePolicyMode,
    pub total_quarantined: usize,
    pub read_only_openable_count: usize,
    pub hard_blocked_count: usize,
    pub declared_manifest_digest_hex: String,
    pub computed_manifest_digest_hex: String,
    pub digest_matches: bool,
    pub findings: Vec<ModQuarantineManifestVerifyFinding>,
}

/// 结构化策略摘要统计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSavePolicySummaryReport {
    pub schema_version: u32,
    pub policy_mode: ModSavePolicyMode,
    pub target_stack_digest_hex: Option<String>,
    pub total_slots: usize,
    pub allow_read_write_count: usize,
    pub allow_soft_degraded_count: usize,
    pub quarantine_read_only_count: usize,
    pub blocked_count: usize,
    pub total_quarantined: usize,
    pub total_hazards: usize,
    pub blocking_hazards: usize,
    pub hazard_kind_counts: BTreeMap<String, usize>,
    pub diagnostic_code_counts: BTreeMap<String, usize>,
    pub missing_mod_slot_counts: BTreeMap<String, usize>,
    pub downgraded_mod_slot_counts: BTreeMap<String, usize>,
    pub hash_drifted_mod_slot_counts: BTreeMap<String, usize>,
    pub blocked_slots: Vec<String>,
    pub quarantine_read_only_slots: Vec<String>,
    pub soft_degraded_slots: Vec<String>,
    pub report_digest_hex: String,
    pub manifest_digest_hex: String,
}

/// 迁移审计报告中的单槽位输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationAuditSlotInput {
    pub slot_name: String,
    pub saved_fingerprint: Option<ModStackFingerprintRecord>,
    pub saved_stack_digest_hex: Option<String>,
    pub legacy_baseline: bool,
    pub corrupted: bool,
    pub corruption_reason: Option<String>,
}

/// 迁移审计报告输入（用于二次策略评估）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationAuditReportInput {
    pub target_fingerprint: Option<ModStackFingerprintRecord>,
    pub entries: BTreeMap<String, MigrationAuditSlotInput>,
}

/// 单槽位输入来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotFingerprintSource {
    Valid(Option<ModStackFingerprintRecord>),
    Corrupted { kind: ModHazardKind, reason: String },
}

// ============================================================================
// Validation & SemVer 2.0.0 comparison
// ============================================================================

pub fn validate_mod_save_policy_mod_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("mod id must not be empty".to_owned());
    }
    if id.len() > 128 {
        return Err(format!("mod id '{id}' exceeds 128 bytes"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(format!(
            "mod id '{id}' contains invalid characters (allowed: ASCII alphanumeric, '-', '_', '.', '/')"
        ));
    }
    Ok(())
}

pub fn validate_mod_save_policy_slot_name(slot_name: &str) -> Result<(), String> {
    if slot_name.is_empty() {
        return Err("slot_name must not be empty".to_owned());
    }
    if slot_name.contains('/') || slot_name.contains('\\') || slot_name.contains("..") {
        return Err(format!(
            "slot_name '{slot_name}' must not contain path separators or '..'"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemVer<'a> {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Option<&'a str>,
    build_metadata: Option<&'a str>,
}

fn parse_semver(raw: &str) -> Result<ParsedSemVer<'_>, String> {
    if raw.is_empty() {
        return Err("semver version string must not be empty".to_owned());
    }
    let (core_and_pre, build_metadata) = match raw.split_once('+') {
        Some((left, right)) => {
            if right.is_empty() {
                return Err(format!("invalid semver '{raw}': empty build metadata"));
            }
            (left, Some(right))
        }
        None => (raw, None),
    };
    let (core, pre_release) = match core_and_pre.split_once('-') {
        Some((left, right)) => {
            if right.is_empty() {
                return Err(format!("invalid semver '{raw}': empty pre-release"));
            }
            (left, Some(right))
        }
        None => (core_and_pre, None),
    };
    let mut parts = core.split('.');
    let major_str = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing major"))?;
    let minor_str = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing minor"))?;
    let patch_str = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing patch"))?;
    if parts.next().is_some() {
        return Err(format!("invalid semver '{raw}': too many version segments"));
    }
    let major = major_str
        .parse::<u64>()
        .map_err(|_| format!("invalid semver '{raw}': bad major '{major_str}'"))?;
    let minor = minor_str
        .parse::<u64>()
        .map_err(|_| format!("invalid semver '{raw}': bad minor '{minor_str}'"))?;
    let patch = patch_str
        .parse::<u64>()
        .map_err(|_| format!("invalid semver '{raw}': bad patch '{patch_str}'"))?;
    Ok(ParsedSemVer {
        major,
        minor,
        patch,
        pre_release,
        build_metadata,
    })
}

fn compare_prerelease_ident(lhs: &str, rhs: &str) -> std::cmp::Ordering {
    let l_num = lhs.bytes().all(|b| b.is_ascii_digit());
    let r_num = rhs.bytes().all(|b| b.is_ascii_digit());
    match (l_num, r_num) {
        (true, true) => {
            let l_trimmed = lhs.trim_start_matches('0');
            let r_trimmed = rhs.trim_start_matches('0');
            l_trimmed
                .len()
                .cmp(&r_trimmed.len())
                .then_with(|| l_trimmed.cmp(r_trimmed))
        }
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => lhs.cmp(rhs),
    }
}

fn compare_prerelease(lhs: &str, rhs: &str) -> std::cmp::Ordering {
    let mut l_iter = lhs.split('.');
    let mut r_iter = rhs.split('.');
    loop {
        match (l_iter.next(), r_iter.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(l_id), Some(r_id)) => {
                let ord = compare_prerelease_ident(l_id, r_id);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn compare_semver_precedence(lhs: &ParsedSemVer<'_>, rhs: &ParsedSemVer<'_>) -> std::cmp::Ordering {
    lhs.major
        .cmp(&rhs.major)
        .then_with(|| lhs.minor.cmp(&rhs.minor))
        .then_with(|| lhs.patch.cmp(&rhs.patch))
        .then_with(|| match (lhs.pre_release, rhs.pre_release) {
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
            (Some(l_pre), Some(r_pre)) => compare_prerelease(l_pre, r_pre),
        })
}

/// 比较存档版本与当前运行版本之间的 SemVer 关系。
pub fn classify_mod_version_relation(
    saved: &str,
    current: &str,
) -> Result<ModVersionRelation, String> {
    let lhs = parse_semver(saved)?;
    let rhs = parse_semver(current)?;
    match compare_semver_precedence(&lhs, &rhs) {
        std::cmp::Ordering::Less => Ok(ModVersionRelation::Upgraded),
        std::cmp::Ordering::Greater => Ok(ModVersionRelation::Downgraded),
        std::cmp::Ordering::Equal => {
            if lhs.build_metadata == rhs.build_metadata {
                Ok(ModVersionRelation::Equal)
            } else {
                Ok(ModVersionRelation::BuildMetadataOnly)
            }
        }
    }
}

// ============================================================================
// Core Policy Evaluation Engine (aligned with unbound-engine-persist)
// ============================================================================

/// 评估单个存档槽位的 Mod 兼容策略。
pub fn evaluate_slot_mod_policy(
    slot_name: &str,
    saved: Option<&ModStackFingerprintRecord>,
    current: Option<&ModStackFingerprintRecord>,
    config: &ModSavePolicyConfig,
) -> Result<SlotModPolicyEvaluation, String> {
    validate_mod_save_policy_slot_name(slot_name)?;
    config.validate()?;
    if let Some(fp) = saved {
        fp.validate()?;
    }
    if let Some(fp) = current {
        fp.validate()?;
    }

    let saved_stack_digest_hex = match saved {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };
    let legacy_baseline = saved.is_none();

    let saved_mods: BTreeMap<&str, &ModFingerprintEntry> = saved
        .map(|fp| {
            fp.active_mods
                .iter()
                .map(|entry| (entry.id.as_str(), entry))
                .collect()
        })
        .unwrap_or_default();
    let current_mods: BTreeMap<&str, &ModFingerprintEntry> = current
        .map(|fp| {
            fp.active_mods
                .iter()
                .map(|entry| (entry.id.as_str(), entry))
                .collect()
        })
        .unwrap_or_default();

    let mut missing_mods: Vec<String> = Vec::new();
    let mut extra_mods: Vec<String> = Vec::new();
    let mut upgraded_mods: Vec<String> = Vec::new();
    let mut downgraded_mods: Vec<String> = Vec::new();
    let mut hash_drifted_mods: Vec<String> = Vec::new();
    let mut hazards: Vec<ModPolicyHazard> = Vec::new();
    let mut diag_set: BTreeSet<String> = BTreeSet::new();

    // 1. Missing mods (in saved, absent in current)
    for (mod_id, saved_entry) in &saved_mods {
        if !current_mods.contains_key(mod_id) {
            let is_protected = config.protected_mod_ids.contains(*mod_id);
            missing_mods.push((*mod_id).to_owned());
            if is_protected {
                diag_set.insert(POLICY_DIAG_PROTECTED_MOD_MISSING.to_owned());
                hazards.push(ModPolicyHazard {
                    kind: ModHazardKind::ProtectedModMissing,
                    mod_id: Some((*mod_id).to_owned()),
                    saved_version: Some(saved_entry.version.clone()),
                    current_version: None,
                    blocking: true,
                    detail: format!(
                        "protected mod '{mod_id}' (saved v{}) is missing in target mod stack",
                        saved_entry.version
                    ),
                });
            } else {
                let blocking = config.mode != ModSavePolicyMode::SoftDegradeMissing;
                if config.mode == ModSavePolicyMode::SoftDegradeMissing {
                    diag_set.insert(POLICY_DIAG_SOFT_DEGRADE_MISSING.to_owned());
                }
                hazards.push(ModPolicyHazard {
                    kind: ModHazardKind::MissingMod,
                    mod_id: Some((*mod_id).to_owned()),
                    saved_version: Some(saved_entry.version.clone()),
                    current_version: None,
                    blocking,
                    detail: format!(
                        "saved mod '{mod_id}' (v{}) is missing in target mod stack",
                        saved_entry.version
                    ),
                });
            }
        }
    }

    // 2. Extra mods (in current, absent in saved)
    for (mod_id, current_entry) in &current_mods {
        if !saved_mods.contains_key(mod_id) {
            extra_mods.push((*mod_id).to_owned());
            diag_set.insert(POLICY_DIAG_EXTRA_MOD.to_owned());
            let blocking = !(config.mode == ModSavePolicyMode::SoftDegradeMissing
                && config.allow_extra_mods_in_soft_degrade);
            hazards.push(ModPolicyHazard {
                kind: ModHazardKind::ExtraMod,
                mod_id: Some((*mod_id).to_owned()),
                saved_version: None,
                current_version: Some(current_entry.version.clone()),
                blocking,
                detail: format!(
                    "target mod stack adds extra mod '{mod_id}' (v{}) absent from save",
                    current_entry.version
                ),
            });
        }
    }

    // 3. Version & manifest digest comparisons for shared mods
    for (mod_id, saved_entry) in &saved_mods {
        if let Some(current_entry) = current_mods.get(mod_id) {
            if saved_entry.version != current_entry.version {
                let relation =
                    classify_mod_version_relation(&saved_entry.version, &current_entry.version)?;
                match relation {
                    ModVersionRelation::Downgraded => {
                        downgraded_mods.push((*mod_id).to_owned());
                        diag_set.insert(POLICY_DIAG_VERSION_DOWNGRADE.to_owned());
                        hazards.push(ModPolicyHazard {
                            kind: ModHazardKind::VersionDowngrade,
                            mod_id: Some((*mod_id).to_owned()),
                            saved_version: Some(saved_entry.version.clone()),
                            current_version: Some(current_entry.version.clone()),
                            blocking: true,
                            detail: format!(
                                "mod '{mod_id}' downgraded from v{} to v{}",
                                saved_entry.version, current_entry.version
                            ),
                        });
                    }
                    ModVersionRelation::Upgraded | ModVersionRelation::BuildMetadataOnly => {
                        upgraded_mods.push((*mod_id).to_owned());
                        diag_set.insert(POLICY_DIAG_VERSION_UPGRADE.to_owned());
                        let blocking = !(config.mode == ModSavePolicyMode::SoftDegradeMissing
                            && config.allow_version_upgrade_in_soft_degrade);
                        hazards.push(ModPolicyHazard {
                            kind: ModHazardKind::VersionUpgrade,
                            mod_id: Some((*mod_id).to_owned()),
                            saved_version: Some(saved_entry.version.clone()),
                            current_version: Some(current_entry.version.clone()),
                            blocking,
                            detail: format!(
                                "mod '{mod_id}' version changed ({}) from v{} to v{}",
                                relation.as_str(),
                                saved_entry.version,
                                current_entry.version
                            ),
                        });
                    }
                    ModVersionRelation::Equal => {}
                }
            } else if saved_entry.manifest_sha256 != current_entry.manifest_sha256 {
                hash_drifted_mods.push((*mod_id).to_owned());
                diag_set.insert(POLICY_DIAG_MANIFEST_HASH_DRIFT.to_owned());
                hazards.push(ModPolicyHazard {
                    kind: ModHazardKind::ManifestHashDrift,
                    mod_id: Some((*mod_id).to_owned()),
                    saved_version: Some(saved_entry.version.clone()),
                    current_version: Some(current_entry.version.clone()),
                    blocking: true,
                    detail: format!(
                        "mod '{mod_id}' (v{}) manifest SHA-256 drifted: saved={} target={}",
                        saved_entry.version,
                        saved_entry.manifest_sha256_hex(),
                        current_entry.manifest_sha256_hex()
                    ),
                });
            }
        }
    }

    // 4. VFS snapshot BLAKE3 comparison
    let raw_vfs_mismatch = match (saved, current) {
        (Some(s), Some(c)) => s.vfs_snapshot_blake3 != c.vfs_snapshot_blake3,
        (Some(s), None) => s.vfs_snapshot_blake3 != [0u8; 32],
        (None, Some(c)) => c.vfs_snapshot_blake3 != [0u8; 32],
        (None, None) => false,
    };
    let vfs_hash_drifted = if raw_vfs_mismatch {
        match config.mode {
            ModSavePolicyMode::SoftDegradeMissing => {
                let mod_set_explained_vfs = !missing_mods.is_empty()
                    || (!extra_mods.is_empty() && config.allow_extra_mods_in_soft_degrade)
                    || (!upgraded_mods.is_empty() && config.allow_version_upgrade_in_soft_degrade);
                config.strict_vfs_hash_on_soft_degrade || !mod_set_explained_vfs
            }
            ModSavePolicyMode::StrictBlock | ModSavePolicyMode::QuarantineReadOnly => true,
        }
    } else {
        false
    };
    if vfs_hash_drifted {
        diag_set.insert(POLICY_DIAG_VFS_HASH_DRIFT.to_owned());
        hazards.push(ModPolicyHazard {
            kind: ModHazardKind::VfsHashDrift,
            mod_id: None,
            saved_version: None,
            current_version: None,
            blocking: true,
            detail: "VFS snapshot BLAKE3 digest differs between save and target mod stack"
                .to_owned(),
        });
    }

    // 5. Soft-degrade missing mod cap
    let mut exceeded_missing_cap = false;
    if config.mode == ModSavePolicyMode::SoftDegradeMissing
        && let Some(max_missing) = config.max_soft_degrade_missing_mods
        && missing_mods.len() > max_missing
    {
        exceeded_missing_cap = true;
        diag_set.insert(POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED.to_owned());
        for hazard in &mut hazards {
            if hazard.kind == ModHazardKind::MissingMod {
                hazard.blocking = true;
            }
        }
    }

    // 6. Final decision
    let any_mismatch = !hazards.is_empty() || raw_vfs_mismatch;
    let has_blocking_hazard = exceeded_missing_cap || hazards.iter().any(|h| h.blocking);

    let decision = if !any_mismatch {
        ModSaveOpenDecision::AllowReadWrite
    } else {
        match config.mode {
            ModSavePolicyMode::StrictBlock => {
                diag_set.insert(POLICY_DIAG_STRICT_BLOCKED.to_owned());
                ModSaveOpenDecision::BlockAndQuarantine
            }
            ModSavePolicyMode::SoftDegradeMissing => {
                if has_blocking_hazard {
                    ModSaveOpenDecision::BlockAndQuarantine
                } else {
                    ModSaveOpenDecision::AllowSoftDegraded
                }
            }
            ModSavePolicyMode::QuarantineReadOnly => {
                diag_set.insert(POLICY_DIAG_QUARANTINE_READ_ONLY.to_owned());
                ModSaveOpenDecision::OpenQuarantineReadOnly
            }
        }
    };

    let degraded_missing_mods = if decision == ModSaveOpenDecision::AllowSoftDegraded {
        missing_mods.clone()
    } else {
        Vec::new()
    };

    let diagnostic_codes: Vec<String> = diag_set.into_iter().collect();
    let summary = build_slot_summary(slot_name, decision, &hazards, &degraded_missing_mods);

    Ok(SlotModPolicyEvaluation {
        slot_name: slot_name.to_owned(),
        decision,
        writable: decision.is_writable(),
        quarantined: decision.is_quarantined(),
        legacy_baseline,
        saved_stack_digest_hex,
        hazards,
        degraded_missing_mods,
        downgraded_mods,
        hash_drifted_mods,
        vfs_hash_drifted,
        diagnostic_codes,
        summary,
    })
}

/// 构造损坏槽位的阻断评估结果。
pub fn evaluate_corrupted_slot_mod_policy(
    slot_name: &str,
    kind: ModHazardKind,
    reason: &str,
    saved_stack_digest_hex: Option<String>,
) -> Result<SlotModPolicyEvaluation, String> {
    validate_mod_save_policy_slot_name(slot_name)?;
    let hazard = ModPolicyHazard {
        kind,
        mod_id: None,
        saved_version: None,
        current_version: None,
        blocking: true,
        detail: reason.to_owned(),
    };
    let decision = ModSaveOpenDecision::BlockAndQuarantine;
    let summary = format!(
        "slot '{slot_name}' blocked & quarantined due to corrupted save metadata: {reason}"
    );
    Ok(SlotModPolicyEvaluation {
        slot_name: slot_name.to_owned(),
        decision,
        writable: false,
        quarantined: true,
        legacy_baseline: false,
        saved_stack_digest_hex,
        hazards: vec![hazard],
        degraded_missing_mods: Vec::new(),
        downgraded_mods: Vec::new(),
        hash_drifted_mods: Vec::new(),
        vfs_hash_drifted: false,
        diagnostic_codes: vec![POLICY_DIAG_CORRUPTED_SLOT.to_owned()],
        summary,
    })
}

fn build_slot_summary(
    slot_name: &str,
    decision: ModSaveOpenDecision,
    hazards: &[ModPolicyHazard],
    degraded_missing_mods: &[String],
) -> String {
    match decision {
        ModSaveOpenDecision::AllowReadWrite => {
            format!("slot '{slot_name}': exact mod stack match, read-write allowed")
        }
        ModSaveOpenDecision::AllowSoftDegraded => format!(
            "slot '{slot_name}': soft-degraded read-write allowed ({} missing mod(s), {} hazard(s))",
            degraded_missing_mods.len(),
            hazards.len()
        ),
        ModSaveOpenDecision::OpenQuarantineReadOnly => format!(
            "slot '{slot_name}': quarantined in read-only mode ({} hazard(s))",
            hazards.len()
        ),
        ModSaveOpenDecision::BlockAndQuarantine => format!(
            "slot '{slot_name}': blocked and quarantined ({} hazard(s))",
            hazards.len()
        ),
    }
}

/// 批量评估一组槽位并生成完整策略报告与隔离清单。
pub fn evaluate_slots_mod_policy(
    slots: &BTreeMap<String, SlotFingerprintSource>,
    current: Option<&ModStackFingerprintRecord>,
    config: &ModSavePolicyConfig,
) -> Result<BatchModSavePolicyReport, String> {
    config.validate()?;
    if let Some(fp) = current {
        fp.validate()?;
    }

    let target_mods: Vec<String> = current
        .map(|fp| fp.active_mods.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();
    let target_stack_digest_hex = match current {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };

    let mut entries = BTreeMap::new();
    for (slot_name, source) in slots {
        let eval = match source {
            SlotFingerprintSource::Valid(saved_opt) => {
                evaluate_slot_mod_policy(slot_name, saved_opt.as_ref(), current, config)?
            }
            SlotFingerprintSource::Corrupted { kind, reason } => {
                evaluate_corrupted_slot_mod_policy(slot_name, *kind, reason, None)?
            }
        };
        entries.insert(slot_name.clone(), eval);
    }

    build_batch_report(config, target_mods, target_stack_digest_hex, entries)
}

/// 对迁移审计报告执行二次策略评估。
pub fn evaluate_migration_audit_mod_policy(
    audit: &MigrationAuditReportInput,
    target_override: Option<&ModStackFingerprintRecord>,
    config: &ModSavePolicyConfig,
) -> Result<BatchModSavePolicyReport, String> {
    config.validate()?;
    let effective_target = target_override.or(audit.target_fingerprint.as_ref());
    if let Some(fp) = effective_target {
        fp.validate()?;
    }

    let target_mods: Vec<String> = effective_target
        .map(|fp| fp.active_mods.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();
    let target_stack_digest_hex = match effective_target {
        Some(fp) => Some(fp.compute_stack_digest_hex()?),
        None => None,
    };

    let mut entries = BTreeMap::new();
    for (slot_name, slot_input) in &audit.entries {
        let eval = if slot_input.corrupted {
            let reason = slot_input
                .corruption_reason
                .as_deref()
                .unwrap_or("corrupted slot recorded in migration audit report");
            evaluate_corrupted_slot_mod_policy(
                slot_name,
                ModHazardKind::CorruptedEnvelope,
                reason,
                slot_input.saved_stack_digest_hex.clone(),
            )?
        } else {
            let saved_ref = if slot_input.legacy_baseline {
                None
            } else {
                slot_input.saved_fingerprint.as_ref()
            };
            evaluate_slot_mod_policy(slot_name, saved_ref, effective_target, config)?
        };
        entries.insert(slot_name.clone(), eval);
    }

    build_batch_report(config, target_mods, target_stack_digest_hex, entries)
}

fn build_batch_report(
    config: &ModSavePolicyConfig,
    target_mods: Vec<String>,
    target_stack_digest_hex: Option<String>,
    entries: BTreeMap<String, SlotModPolicyEvaluation>,
) -> Result<BatchModSavePolicyReport, String> {
    let mut allow_read_write_count = 0usize;
    let mut allow_soft_degraded_count = 0usize;
    let mut quarantine_read_only_count = 0usize;
    let mut blocked_count = 0usize;

    let mut quarantine_entries = BTreeMap::new();
    for (slot_name, eval) in &entries {
        match eval.decision {
            ModSaveOpenDecision::AllowReadWrite => allow_read_write_count += 1,
            ModSaveOpenDecision::AllowSoftDegraded => allow_soft_degraded_count += 1,
            ModSaveOpenDecision::OpenQuarantineReadOnly => quarantine_read_only_count += 1,
            ModSaveOpenDecision::BlockAndQuarantine => blocked_count += 1,
        }
        if eval.quarantined {
            let missing_mods: Vec<String> = eval
                .hazards
                .iter()
                .filter(|h| {
                    matches!(
                        h.kind,
                        ModHazardKind::MissingMod | ModHazardKind::ProtectedModMissing
                    )
                })
                .filter_map(|h| h.mod_id.clone())
                .collect();
            let reason_codes = if eval.diagnostic_codes.is_empty() {
                vec![POLICY_DIAG_STRICT_BLOCKED.to_owned()]
            } else {
                eval.diagnostic_codes.clone()
            };
            quarantine_entries.insert(
                slot_name.clone(),
                QuarantineManifestEntry {
                    slot_name: eval.slot_name.clone(),
                    decision: eval.decision,
                    read_only_allowed: eval.decision == ModSaveOpenDecision::OpenQuarantineReadOnly,
                    saved_stack_digest_hex: eval.saved_stack_digest_hex.clone(),
                    reason_codes,
                    missing_mods,
                    downgraded_mods: eval.downgraded_mods.clone(),
                    hash_drifted_mods: eval.hash_drifted_mods.clone(),
                    vfs_hash_drifted: eval.vfs_hash_drifted,
                    summary: eval.summary.clone(),
                },
            );
        }
    }

    let quarantine_manifest = build_quarantine_manifest(
        config.mode,
        target_stack_digest_hex.clone(),
        quarantine_entries,
    );

    let total_slots = entries.len();
    let mut report = BatchModSavePolicyReport {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy: config.clone(),
        target_mods,
        target_stack_digest_hex,
        entries,
        quarantine_manifest,
        total_slots,
        allow_read_write_count,
        allow_soft_degraded_count,
        quarantine_read_only_count,
        blocked_count,
        report_digest_hex: String::new(),
    };
    report.report_digest_hex = compute_batch_report_digest_hex(&report);
    Ok(report)
}

/// 构造隔离清单并计算其域分离 BLAKE3 摘要。
pub fn build_quarantine_manifest(
    policy_mode: ModSavePolicyMode,
    target_stack_digest_hex: Option<String>,
    entries: BTreeMap<String, QuarantineManifestEntry>,
) -> ModQuarantineManifest {
    let mut read_only_openable_count = 0usize;
    let mut hard_blocked_count = 0usize;
    for entry in entries.values() {
        match entry.decision {
            ModSaveOpenDecision::OpenQuarantineReadOnly => read_only_openable_count += 1,
            ModSaveOpenDecision::BlockAndQuarantine => hard_blocked_count += 1,
            _ => {}
        }
    }
    let total_quarantined = entries.len();
    let mut manifest = ModQuarantineManifest {
        schema_version: MOD_SAVE_POLICY_SCHEMA_VERSION,
        policy_mode,
        target_stack_digest_hex,
        entries,
        total_quarantined,
        read_only_openable_count,
        hard_blocked_count,
        manifest_digest_hex: String::new(),
    };
    manifest.manifest_digest_hex = compute_quarantine_manifest_digest_hex(&manifest);
    manifest
}

/// 计算隔离清单的确定性 BLAKE3 摘要。
pub fn compute_quarantine_manifest_digest_hex(manifest: &ModQuarantineManifest) -> String {
    let canonical = serialize_quarantine_manifest_body_for_digest(manifest);
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_MANIFEST_DIGEST_DOMAIN);
    hasher.write_bytes(canonical.as_bytes());
    hash_to_hex(&hasher.finalize())
}

/// 计算批量策略报告的确定性 BLAKE3 摘要。
pub fn compute_batch_report_digest_hex(report: &BatchModSavePolicyReport) -> String {
    let canonical = serialize_batch_report_body_for_digest(report);
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_POLICY_REPORT_DIGEST_DOMAIN);
    hasher.write_bytes(canonical.as_bytes());
    hash_to_hex(&hasher.finalize())
}

/// 校验隔离清单完整性与字段一致性。
pub fn verify_quarantine_manifest(
    manifest: &ModQuarantineManifest,
) -> ModQuarantineManifestVerifyReport {
    let mut findings: Vec<ModQuarantineManifestVerifyFinding> = Vec::new();

    if manifest.schema_version != MOD_SAVE_POLICY_SCHEMA_VERSION {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "SCHEMA_VERSION_MISMATCH".to_owned(),
            slot_name: None,
            detail: format!(
                "unsupported schema_version {} (expected {MOD_SAVE_POLICY_SCHEMA_VERSION})",
                manifest.schema_version
            ),
        });
    }

    if let Some(ref target_hex) = manifest.target_stack_digest_hex
        && hex_to_hash(target_hex).is_none()
    {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "INVALID_TARGET_DIGEST".to_owned(),
            slot_name: None,
            detail: format!("target_stack_digest_hex '{target_hex}' is not a valid 64-char hex"),
        });
    }

    let mut actual_ro = 0usize;
    let mut actual_blocked = 0usize;
    for (key, entry) in &manifest.entries {
        if key != &entry.slot_name {
            findings.push(ModQuarantineManifestVerifyFinding {
                code: "SLOT_KEY_MISMATCH".to_owned(),
                slot_name: Some(key.clone()),
                detail: format!(
                    "manifest key '{key}' does not match entry.slot_name '{}'",
                    entry.slot_name
                ),
            });
        }
        if let Err(err) = validate_mod_save_policy_slot_name(&entry.slot_name) {
            findings.push(ModQuarantineManifestVerifyFinding {
                code: "INVALID_SLOT_NAME".to_owned(),
                slot_name: Some(key.clone()),
                detail: err,
            });
        }
        match entry.decision {
            ModSaveOpenDecision::OpenQuarantineReadOnly => {
                actual_ro += 1;
                if !entry.read_only_allowed {
                    findings.push(ModQuarantineManifestVerifyFinding {
                        code: "READ_ONLY_FLAG_MISMATCH".to_owned(),
                        slot_name: Some(key.clone()),
                        detail: "decision is open_quarantine_read_only but read_only_allowed=false"
                            .to_owned(),
                    });
                }
            }
            ModSaveOpenDecision::BlockAndQuarantine => {
                actual_blocked += 1;
                if entry.read_only_allowed {
                    findings.push(ModQuarantineManifestVerifyFinding {
                        code: "READ_ONLY_FLAG_MISMATCH".to_owned(),
                        slot_name: Some(key.clone()),
                        detail: "decision is block_and_quarantine but read_only_allowed=true"
                            .to_owned(),
                    });
                }
            }
            other => {
                findings.push(ModQuarantineManifestVerifyFinding {
                    code: "NON_QUARANTINE_DECISION".to_owned(),
                    slot_name: Some(key.clone()),
                    detail: format!(
                        "quarantine manifest entry has non-quarantine decision '{}'",
                        other.as_str()
                    ),
                });
            }
        }
        if entry.reason_codes.is_empty() {
            findings.push(ModQuarantineManifestVerifyFinding {
                code: "EMPTY_REASON_CODES".to_owned(),
                slot_name: Some(key.clone()),
                detail: "quarantine entry must list at least one reason_code".to_owned(),
            });
        }
        if let Some(ref saved_hex) = entry.saved_stack_digest_hex
            && hex_to_hash(saved_hex).is_none()
        {
            findings.push(ModQuarantineManifestVerifyFinding {
                code: "INVALID_SAVED_DIGEST".to_owned(),
                slot_name: Some(key.clone()),
                detail: format!("saved_stack_digest_hex '{saved_hex}' is not a valid 64-char hex"),
            });
        }
    }

    if manifest.total_quarantined != manifest.entries.len() {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "TOTAL_COUNT_MISMATCH".to_owned(),
            slot_name: None,
            detail: format!(
                "total_quarantined={} does not match entries.len()={}",
                manifest.total_quarantined,
                manifest.entries.len()
            ),
        });
    }
    if manifest.read_only_openable_count != actual_ro {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "READ_ONLY_COUNT_MISMATCH".to_owned(),
            slot_name: None,
            detail: format!(
                "read_only_openable_count={} does not match actual={actual_ro}",
                manifest.read_only_openable_count
            ),
        });
    }
    if manifest.hard_blocked_count != actual_blocked {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "HARD_BLOCKED_COUNT_MISMATCH".to_owned(),
            slot_name: None,
            detail: format!(
                "hard_blocked_count={} does not match actual={actual_blocked}",
                manifest.hard_blocked_count
            ),
        });
    }

    let computed = compute_quarantine_manifest_digest_hex(manifest);
    let digest_matches = !manifest.manifest_digest_hex.is_empty()
        && manifest.manifest_digest_hex.eq_ignore_ascii_case(&computed);
    if !digest_matches {
        findings.push(ModQuarantineManifestVerifyFinding {
            code: "DIGEST_MISMATCH".to_owned(),
            slot_name: None,
            detail: format!(
                "manifest_digest_hex '{}' does not match computed '{computed}'",
                manifest.manifest_digest_hex
            ),
        });
    }

    ModQuarantineManifestVerifyReport {
        schema_version: MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION,
        valid: findings.is_empty(),
        policy_mode: manifest.policy_mode,
        total_quarantined: manifest.total_quarantined,
        read_only_openable_count: manifest.read_only_openable_count,
        hard_blocked_count: manifest.hard_blocked_count,
        declared_manifest_digest_hex: manifest.manifest_digest_hex.clone(),
        computed_manifest_digest_hex: computed,
        digest_matches,
        findings,
    }
}

/// 从批量策略报告聚合结构化摘要统计。
pub fn summarize_batch_policy_report(
    report: &BatchModSavePolicyReport,
) -> ModSavePolicySummaryReport {
    let mut total_hazards = 0usize;
    let mut blocking_hazards = 0usize;
    let mut hazard_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut diagnostic_code_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut missing_mod_slot_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut downgraded_mod_slot_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut hash_drifted_mod_slot_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut blocked_slots = Vec::new();
    let mut quarantine_read_only_slots = Vec::new();
    let mut soft_degraded_slots = Vec::new();

    for (slot_name, eval) in &report.entries {
        match eval.decision {
            ModSaveOpenDecision::BlockAndQuarantine => blocked_slots.push(slot_name.clone()),
            ModSaveOpenDecision::OpenQuarantineReadOnly => {
                quarantine_read_only_slots.push(slot_name.clone())
            }
            ModSaveOpenDecision::AllowSoftDegraded => soft_degraded_slots.push(slot_name.clone()),
            ModSaveOpenDecision::AllowReadWrite => {}
        }

        for hazard in &eval.hazards {
            total_hazards += 1;
            if hazard.blocking {
                blocking_hazards += 1;
            }
            *hazard_kind_counts
                .entry(hazard.kind.as_str().to_owned())
                .or_insert(0) += 1;
            if matches!(
                hazard.kind,
                ModHazardKind::MissingMod | ModHazardKind::ProtectedModMissing
            ) && let Some(ref mod_id) = hazard.mod_id
            {
                *missing_mod_slot_counts.entry(mod_id.clone()).or_insert(0) += 1;
            }
        }
        for code in &eval.diagnostic_codes {
            *diagnostic_code_counts.entry(code.clone()).or_insert(0) += 1;
        }
        for mod_id in &eval.downgraded_mods {
            *downgraded_mod_slot_counts
                .entry(mod_id.clone())
                .or_insert(0) += 1;
        }
        for mod_id in &eval.hash_drifted_mods {
            *hash_drifted_mod_slot_counts
                .entry(mod_id.clone())
                .or_insert(0) += 1;
        }
    }

    ModSavePolicySummaryReport {
        schema_version: MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION,
        policy_mode: report.policy.mode,
        target_stack_digest_hex: report.target_stack_digest_hex.clone(),
        total_slots: report.total_slots,
        allow_read_write_count: report.allow_read_write_count,
        allow_soft_degraded_count: report.allow_soft_degraded_count,
        quarantine_read_only_count: report.quarantine_read_only_count,
        blocked_count: report.blocked_count,
        total_quarantined: report.quarantine_manifest.total_quarantined,
        total_hazards,
        blocking_hazards,
        hazard_kind_counts,
        diagnostic_code_counts,
        missing_mod_slot_counts,
        downgraded_mod_slot_counts,
        hash_drifted_mod_slot_counts,
        blocked_slots,
        quarantine_read_only_slots,
        soft_degraded_slots,
        report_digest_hex: report.report_digest_hex.clone(),
        manifest_digest_hex: report.quarantine_manifest.manifest_digest_hex.clone(),
    }
}

// ============================================================================
// Self-contained RON parser (zero external dependencies)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    None,
    Bool(bool),
    Int(i64),
    Str(String),
    Ident(String),
    Seq(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    Struct(BTreeMap<String, RonValue>),
}

impl RonValue {
    fn as_fields(&self) -> Result<&BTreeMap<String, RonValue>, String> {
        match self {
            Self::Struct(m) | Self::Map(m) => Ok(m),
            other => Err(format!("expected RON struct/map, got {other:?}")),
        }
    }

    fn as_seq(&self) -> Result<&[RonValue], String> {
        match self {
            Self::Seq(v) => Ok(v),
            other => Err(format!("expected RON sequence, got {other:?}")),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) | Self::Ident(s) => Ok(s.as_str()),
            other => Err(format!("expected RON string/ident, got {other:?}")),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            other => Err(format!("expected RON bool, got {other:?}")),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::Int(v) if *v >= 0 => Ok(*v as u64),
            other => Err(format!("expected non-negative RON integer, got {other:?}")),
        }
    }

    fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse_root(input: &'a str) -> Result<RonValue, String> {
        let mut p = Self::new(input);
        p.skip_ws_and_comments()?;
        let val = p.parse_value()?;
        p.skip_ws_and_comments()?;
        if p.pos < p.src.len() {
            return Err(format!("unexpected trailing RON token at byte {}", p.pos));
        }
        Ok(val)
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err("unterminated RON block comment".to_owned());
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum of {MAX_RON_PARSE_DEPTH}"
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let b = self
            .peek()
            .ok_or_else(|| "unexpected EOF while parsing RON value".to_owned())?;
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_seq(),
            b'{' => self.parse_map(),
            b'(' => self.parse_paren_struct(),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ if is_ident_start(b) => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                if ident == "true" {
                    return Ok(RonValue::Bool(true));
                }
                if ident == "false" {
                    return Ok(RonValue::Bool(false));
                }
                if ident == "None" {
                    return Ok(RonValue::None);
                }
                if ident == "Some" && self.peek() == Some(b'(') {
                    self.enter_depth()?;
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    let inner = self.parse_value()?;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b',') {
                        self.pos += 1;
                        self.skip_ws_and_comments()?;
                    }
                    if self.peek() != Some(b')') {
                        return Err(format!("expected ')' after Some(...) at byte {}", self.pos));
                    }
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(inner);
                }
                if self.peek() == Some(b'(') {
                    return self.parse_paren_struct();
                }
                Ok(RonValue::Ident(ident))
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} in RON at byte {}",
                self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if is_ident_continue(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at byte {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|e| format!("invalid UTF-8 in RON identifier: {e}"))
    }

    fn parse_int(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| format!("invalid UTF-8 in RON number: {e}"))?;
        let cleaned = raw.replace('_', "");
        let value = cleaned
            .parse::<i64>()
            .map_err(|e| format!("invalid RON integer '{raw}': {e}"))?;
        Ok(RonValue::Int(value))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated RON string escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        b'u' => {
                            if self.peek() == Some(b'{') {
                                self.pos += 1;
                                let hex_start = self.pos;
                                while let Some(hb) = self.peek() {
                                    if hb == b'}' {
                                        break;
                                    }
                                    self.pos += 1;
                                }
                                let hex = std::str::from_utf8(&self.src[hex_start..self.pos])
                                    .map_err(|_| "invalid unicode escape".to_owned())?;
                                if self.peek() != Some(b'}') {
                                    return Err("unterminated \\u{...} escape in RON".to_owned());
                                }
                                self.pos += 1;
                                let code = u32::from_str_radix(hex, 16)
                                    .map_err(|_| format!("invalid \\u{{{hex}}} escape"))?;
                                let ch = char::from_u32(code)
                                    .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                                out.push(ch);
                            } else {
                                return Err("expected '{' after \\u in RON string".to_owned());
                            }
                        }
                        other => {
                            return Err(format!("unsupported RON escape '\\{}'", other as char));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let ch = std::str::from_utf8(&self.src[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| "invalid UTF-8 inside RON string".to_owned())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated RON string literal".to_owned())
    }

    fn parse_seq(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Seq(items));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in RON list at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Map(map));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' in RON map at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Map(map));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in RON map at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_paren_struct(&mut self) -> Result<RonValue, String> {
        self.enter_depth()?;
        self.pos += 1; // '('
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonValue::Struct(fields));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' in RON struct at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            fields.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    self.leave_depth();
                    return Ok(RonValue::Struct(fields));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ')' in RON struct at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ============================================================================
// Parsing Input Documents (JSON & RON auto-detect)
// ============================================================================

fn decode_hex32_field(field_name: &str, raw: &str) -> Result<[u8; 32], String> {
    hex_to_hash(raw)
        .ok_or_else(|| format!("invalid 32-byte hex in '{field_name}': expected 64 hex characters"))
}

fn parse_fingerprint_from_json(val: &ParsedJson) -> Result<ModStackFingerprintRecord, String> {
    let obj = val.as_object()?;
    let schema_version = obj
        .get("schema_version")
        .map(|v| v.as_u64().map(|n| n as u32))
        .transpose()?
        .unwrap_or(MOD_FINGERPRINT_SCHEMA_VERSION);
    let vfs_hex = obj
        .get("vfs_snapshot_blake3")
        .ok_or_else(|| "missing field 'vfs_snapshot_blake3'".to_owned())?
        .as_str()?;
    let vfs_snapshot_blake3 = decode_hex32_field("vfs_snapshot_blake3", vfs_hex)?;

    let mods_arr = obj
        .get("active_mods")
        .ok_or_else(|| "missing field 'active_mods'".to_owned())?
        .as_array()?;
    let mut active_mods = Vec::with_capacity(mods_arr.len());
    for item in mods_arr {
        let m_obj = item.as_object()?;
        let id = m_obj
            .get("id")
            .ok_or_else(|| "missing field 'active_mods[].id'".to_owned())?
            .as_str()?
            .to_owned();
        let version = m_obj
            .get("version")
            .ok_or_else(|| "missing field 'active_mods[].version'".to_owned())?
            .as_str()?
            .to_owned();
        let sha_hex = m_obj
            .get("manifest_sha256")
            .ok_or_else(|| "missing field 'active_mods[].manifest_sha256'".to_owned())?
            .as_str()?;
        let manifest_sha256 = decode_hex32_field("manifest_sha256", sha_hex)?;
        active_mods.push(ModFingerprintEntry {
            id,
            version,
            manifest_sha256,
        });
    }
    let fp = ModStackFingerprintRecord {
        schema_version,
        active_mods,
        vfs_snapshot_blake3,
    };
    fp.validate()?;
    Ok(fp)
}

fn parse_fingerprint_from_ron(val: &RonValue) -> Result<ModStackFingerprintRecord, String> {
    let obj = val.as_fields()?;
    let schema_version = obj
        .get("schema_version")
        .map(|v| v.as_u64().map(|n| n as u32))
        .transpose()?
        .unwrap_or(MOD_FINGERPRINT_SCHEMA_VERSION);
    let vfs_hex = obj
        .get("vfs_snapshot_blake3")
        .ok_or_else(|| "missing field 'vfs_snapshot_blake3'".to_owned())?
        .as_str()?;
    let vfs_snapshot_blake3 = decode_hex32_field("vfs_snapshot_blake3", vfs_hex)?;

    let mods_arr = obj
        .get("active_mods")
        .ok_or_else(|| "missing field 'active_mods'".to_owned())?
        .as_seq()?;
    let mut active_mods = Vec::with_capacity(mods_arr.len());
    for item in mods_arr {
        let m_obj = item.as_fields()?;
        let id = m_obj
            .get("id")
            .ok_or_else(|| "missing field 'active_mods[].id'".to_owned())?
            .as_str()?
            .to_owned();
        let version = m_obj
            .get("version")
            .ok_or_else(|| "missing field 'active_mods[].version'".to_owned())?
            .as_str()?
            .to_owned();
        let sha_hex = m_obj
            .get("manifest_sha256")
            .ok_or_else(|| "missing field 'active_mods[].manifest_sha256'".to_owned())?
            .as_str()?;
        let manifest_sha256 = decode_hex32_field("manifest_sha256", sha_hex)?;
        active_mods.push(ModFingerprintEntry {
            id,
            version,
            manifest_sha256,
        });
    }
    let fp = ModStackFingerprintRecord {
        schema_version,
        active_mods,
        vfs_snapshot_blake3,
    };
    fp.validate()?;
    Ok(fp)
}

/// 自动识别 JSON 或 RON 并解析 Mod 栈指纹。
pub fn parse_mod_stack_fingerprint_auto_str(
    input: &str,
) -> Result<ModStackFingerprintRecord, String> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        let json = ParsedJson::parse(trimmed)?;
        parse_fingerprint_from_json(&json)
    } else {
        let ron = RonParser::parse_root(trimmed)?;
        parse_fingerprint_from_ron(&ron)
    }
}

fn json_opt_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => Ok(Some(v.as_str()?.to_owned())),
    }
}

fn json_str_vec(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None | Some(ParsedJson::Null) => Ok(Vec::new()),
        Some(v) => v
            .as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect(),
    }
}

fn ron_opt_str(obj: &BTreeMap<String, RonValue>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) if v.is_none() => Ok(None),
        Some(v) => Ok(Some(v.as_str()?.to_owned())),
    }
}

fn ron_str_vec(obj: &BTreeMap<String, RonValue>, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(v) if v.is_none() => Ok(Vec::new()),
        Some(v) => v
            .as_seq()?
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect(),
    }
}

fn parse_quarantine_manifest_from_json(val: &ParsedJson) -> Result<ModQuarantineManifest, String> {
    let obj = val.as_object()?;
    let schema_version = obj
        .get("schema_version")
        .ok_or_else(|| "missing field 'schema_version'".to_owned())?
        .as_u64()? as u32;
    let policy_mode_raw = obj
        .get("policy_mode")
        .ok_or_else(|| "missing field 'policy_mode'".to_owned())?
        .as_str()?;
    let policy_mode = ModSavePolicyMode::parse(policy_mode_raw)?;
    let target_stack_digest_hex = json_opt_str(obj, "target_stack_digest_hex")?;
    let total_quarantined = obj
        .get("total_quarantined")
        .ok_or_else(|| "missing field 'total_quarantined'".to_owned())?
        .as_u64()? as usize;
    let read_only_openable_count = obj
        .get("read_only_openable_count")
        .ok_or_else(|| "missing field 'read_only_openable_count'".to_owned())?
        .as_u64()? as usize;
    let hard_blocked_count = obj
        .get("hard_blocked_count")
        .ok_or_else(|| "missing field 'hard_blocked_count'".to_owned())?
        .as_u64()? as usize;
    let manifest_digest_hex = obj
        .get("manifest_digest_hex")
        .ok_or_else(|| "missing field 'manifest_digest_hex'".to_owned())?
        .as_str()?
        .to_owned();

    let entries_obj = obj
        .get("entries")
        .ok_or_else(|| "missing field 'entries'".to_owned())?
        .as_object()?;
    let mut entries = BTreeMap::new();
    for (key, ev) in entries_obj {
        let eo = ev.as_object()?;
        let slot_name = eo
            .get("slot_name")
            .ok_or_else(|| format!("missing 'entries.{key}.slot_name'"))?
            .as_str()?
            .to_owned();
        let decision_raw = eo
            .get("decision")
            .ok_or_else(|| format!("missing 'entries.{key}.decision'"))?
            .as_str()?;
        let decision = ModSaveOpenDecision::parse(decision_raw)?;
        let read_only_allowed = eo
            .get("read_only_allowed")
            .ok_or_else(|| format!("missing 'entries.{key}.read_only_allowed'"))?
            .as_bool()?;
        let saved_stack_digest_hex = json_opt_str(eo, "saved_stack_digest_hex")?;
        let reason_codes = json_str_vec(eo, "reason_codes")?;
        let missing_mods = json_str_vec(eo, "missing_mods")?;
        let downgraded_mods = json_str_vec(eo, "downgraded_mods")?;
        let hash_drifted_mods = json_str_vec(eo, "hash_drifted_mods")?;
        let vfs_hash_drifted = eo
            .get("vfs_hash_drifted")
            .map(ParsedJson::as_bool)
            .transpose()?
            .unwrap_or(false);
        let summary = eo
            .get("summary")
            .map(ParsedJson::as_str)
            .transpose()?
            .unwrap_or("")
            .to_owned();
        entries.insert(
            key.clone(),
            QuarantineManifestEntry {
                slot_name,
                decision,
                read_only_allowed,
                saved_stack_digest_hex,
                reason_codes,
                missing_mods,
                downgraded_mods,
                hash_drifted_mods,
                vfs_hash_drifted,
                summary,
            },
        );
    }

    Ok(ModQuarantineManifest {
        schema_version,
        policy_mode,
        target_stack_digest_hex,
        entries,
        total_quarantined,
        read_only_openable_count,
        hard_blocked_count,
        manifest_digest_hex,
    })
}

fn parse_quarantine_manifest_from_ron(val: &RonValue) -> Result<ModQuarantineManifest, String> {
    let obj = val.as_fields()?;
    let schema_version = obj
        .get("schema_version")
        .ok_or_else(|| "missing field 'schema_version'".to_owned())?
        .as_u64()? as u32;
    let policy_mode_raw = obj
        .get("policy_mode")
        .ok_or_else(|| "missing field 'policy_mode'".to_owned())?
        .as_str()?;
    let policy_mode = ModSavePolicyMode::parse(policy_mode_raw)?;
    let target_stack_digest_hex = ron_opt_str(obj, "target_stack_digest_hex")?;
    let total_quarantined = obj
        .get("total_quarantined")
        .ok_or_else(|| "missing field 'total_quarantined'".to_owned())?
        .as_u64()? as usize;
    let read_only_openable_count = obj
        .get("read_only_openable_count")
        .ok_or_else(|| "missing field 'read_only_openable_count'".to_owned())?
        .as_u64()? as usize;
    let hard_blocked_count = obj
        .get("hard_blocked_count")
        .ok_or_else(|| "missing field 'hard_blocked_count'".to_owned())?
        .as_u64()? as usize;
    let manifest_digest_hex = obj
        .get("manifest_digest_hex")
        .ok_or_else(|| "missing field 'manifest_digest_hex'".to_owned())?
        .as_str()?
        .to_owned();

    let entries_obj = obj
        .get("entries")
        .ok_or_else(|| "missing field 'entries'".to_owned())?
        .as_fields()?;
    let mut entries = BTreeMap::new();
    for (key, ev) in entries_obj {
        let eo = ev.as_fields()?;
        let slot_name = eo
            .get("slot_name")
            .ok_or_else(|| format!("missing 'entries.{key}.slot_name'"))?
            .as_str()?
            .to_owned();
        let decision_raw = eo
            .get("decision")
            .ok_or_else(|| format!("missing 'entries.{key}.decision'"))?
            .as_str()?;
        let decision = ModSaveOpenDecision::parse(decision_raw)?;
        let read_only_allowed = eo
            .get("read_only_allowed")
            .ok_or_else(|| format!("missing 'entries.{key}.read_only_allowed'"))?
            .as_bool()?;
        let saved_stack_digest_hex = ron_opt_str(eo, "saved_stack_digest_hex")?;
        let reason_codes = ron_str_vec(eo, "reason_codes")?;
        let missing_mods = ron_str_vec(eo, "missing_mods")?;
        let downgraded_mods = ron_str_vec(eo, "downgraded_mods")?;
        let hash_drifted_mods = ron_str_vec(eo, "hash_drifted_mods")?;
        let vfs_hash_drifted = eo
            .get("vfs_hash_drifted")
            .map(RonValue::as_bool)
            .transpose()?
            .unwrap_or(false);
        let summary = eo
            .get("summary")
            .map(RonValue::as_str)
            .transpose()?
            .unwrap_or("")
            .to_owned();
        entries.insert(
            key.clone(),
            QuarantineManifestEntry {
                slot_name,
                decision,
                read_only_allowed,
                saved_stack_digest_hex,
                reason_codes,
                missing_mods,
                downgraded_mods,
                hash_drifted_mods,
                vfs_hash_drifted,
                summary,
            },
        );
    }

    Ok(ModQuarantineManifest {
        schema_version,
        policy_mode,
        target_stack_digest_hex,
        entries,
        total_quarantined,
        read_only_openable_count,
        hard_blocked_count,
        manifest_digest_hex,
    })
}

/// 自动识别 JSON 或 RON 并解析隔离清单（`ModQuarantineManifest`）。
pub fn parse_quarantine_manifest_auto_str(input: &str) -> Result<ModQuarantineManifest, String> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        let json = ParsedJson::parse(trimmed)?;
        parse_quarantine_manifest_from_json(&json)
    } else {
        let ron = RonParser::parse_root(trimmed)?;
        parse_quarantine_manifest_from_ron(&ron)
    }
}

/// 自动识别 JSON 或 RON 并解析迁移审计报告输入。
pub fn parse_migration_audit_report_auto_str(
    input: &str,
) -> Result<MigrationAuditReportInput, String> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        let json = ParsedJson::parse(trimmed)?;
        parse_migration_audit_from_json(&json)
    } else {
        let ron = RonParser::parse_root(trimmed)?;
        parse_migration_audit_from_ron(&ron)
    }
}

fn parse_migration_audit_from_json(val: &ParsedJson) -> Result<MigrationAuditReportInput, String> {
    let obj = val.as_object()?;
    let target_fingerprint = match obj.get("target_fingerprint") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(parse_fingerprint_from_json(v)?),
    };
    let entries_val = obj
        .get("entries")
        .ok_or_else(|| "migration audit report missing field 'entries'".to_owned())?;
    let mut entries = BTreeMap::new();
    match entries_val {
        ParsedJson::Object(map) => {
            for (slot_key, ev) in map {
                let entry = parse_audit_slot_from_json(Some(slot_key), ev)?;
                entries.insert(entry.slot_name.clone(), entry);
            }
        }
        ParsedJson::Array(arr) => {
            for ev in arr {
                let entry = parse_audit_slot_from_json(None, ev)?;
                entries.insert(entry.slot_name.clone(), entry);
            }
        }
        _ => return Err("migration audit 'entries' must be an object or array".to_owned()),
    }
    Ok(MigrationAuditReportInput {
        target_fingerprint,
        entries,
    })
}

fn parse_audit_slot_from_json(
    key_hint: Option<&str>,
    val: &ParsedJson,
) -> Result<MigrationAuditSlotInput, String> {
    let obj = val.as_object()?;
    let slot_name = match obj.get("slot_name") {
        Some(v) => v.as_str()?.to_owned(),
        None => key_hint
            .ok_or_else(|| "audit entry missing 'slot_name'".to_owned())?
            .to_owned(),
    };
    validate_mod_save_policy_slot_name(&slot_name)?;
    let saved_fingerprint = match obj.get("saved_fingerprint") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(parse_fingerprint_from_json(v)?),
    };
    let saved_stack_digest_hex = json_opt_str(obj, "saved_stack_digest_hex")?;
    let legacy_baseline = obj
        .get("legacy_baseline")
        .map(ParsedJson::as_bool)
        .transpose()?
        .unwrap_or(false);
    let corrupted = obj
        .get("corrupted")
        .map(ParsedJson::as_bool)
        .transpose()?
        .unwrap_or(false);
    let corruption_reason = json_opt_str(obj, "corruption_reason")?;
    Ok(MigrationAuditSlotInput {
        slot_name,
        saved_fingerprint,
        saved_stack_digest_hex,
        legacy_baseline,
        corrupted,
        corruption_reason,
    })
}

fn parse_migration_audit_from_ron(val: &RonValue) -> Result<MigrationAuditReportInput, String> {
    let obj = val.as_fields()?;
    let target_fingerprint = match obj.get("target_fingerprint") {
        None => None,
        Some(v) if v.is_none() => None,
        Some(v) => Some(parse_fingerprint_from_ron(v)?),
    };
    let entries_val = obj
        .get("entries")
        .ok_or_else(|| "migration audit report missing field 'entries'".to_owned())?;
    let mut entries = BTreeMap::new();
    match entries_val {
        RonValue::Map(map) | RonValue::Struct(map) => {
            for (slot_key, ev) in map {
                let entry = parse_audit_slot_from_ron(Some(slot_key), ev)?;
                entries.insert(entry.slot_name.clone(), entry);
            }
        }
        RonValue::Seq(arr) => {
            for ev in arr {
                let entry = parse_audit_slot_from_ron(None, ev)?;
                entries.insert(entry.slot_name.clone(), entry);
            }
        }
        _ => return Err("migration audit 'entries' must be a map or sequence".to_owned()),
    }
    Ok(MigrationAuditReportInput {
        target_fingerprint,
        entries,
    })
}

fn parse_audit_slot_from_ron(
    key_hint: Option<&str>,
    val: &RonValue,
) -> Result<MigrationAuditSlotInput, String> {
    let obj = val.as_fields()?;
    let slot_name = match obj.get("slot_name") {
        Some(v) => v.as_str()?.to_owned(),
        None => key_hint
            .ok_or_else(|| "audit entry missing 'slot_name'".to_owned())?
            .to_owned(),
    };
    validate_mod_save_policy_slot_name(&slot_name)?;
    let saved_fingerprint = match obj.get("saved_fingerprint") {
        None => None,
        Some(v) if v.is_none() => None,
        Some(v) => Some(parse_fingerprint_from_ron(v)?),
    };
    let saved_stack_digest_hex = ron_opt_str(obj, "saved_stack_digest_hex")?;
    let legacy_baseline = obj
        .get("legacy_baseline")
        .map(RonValue::as_bool)
        .transpose()?
        .unwrap_or(false);
    let corrupted = obj
        .get("corrupted")
        .map(RonValue::as_bool)
        .transpose()?
        .unwrap_or(false);
    let corruption_reason = ron_opt_str(obj, "corruption_reason")?;
    Ok(MigrationAuditSlotInput {
        slot_name,
        saved_fingerprint,
        saved_stack_digest_hex,
        legacy_baseline,
        corrupted,
        corruption_reason,
    })
}

/// 扫描存档目录中的 `.json` / `.ron` 槽位指纹文件（按槽位名确定性字典序）。
/// 若单个槽位文件无法解析或字段非法，记录为 `CorruptedEnvelope` 而非中止整批扫描。
pub fn load_slots_from_directory(
    dir: &Path,
) -> Result<BTreeMap<String, SlotFingerprintSource>, String> {
    if !dir.is_dir() {
        return Err(format!("slots directory does not exist: {}", dir.display()));
    }
    let read_dir = fs::read_dir(dir)
        .map_err(|err| format!("failed to read slots directory '{}': {err}", dir.display()))?;
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            format!(
                "failed to iterate slots directory '{}': {err}",
                dir.display()
            )
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        if !matches!(ext.as_deref(), Some("json" | "ron")) {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("non-UTF-8 slot filename: {}", path.display()))?
            .to_owned();
        if files.contains_key(&stem) {
            return Err(format!(
                "duplicate slot stem '{stem}' in directory '{}' (both .json and .ron present)",
                dir.display()
            ));
        }
        files.insert(stem, path);
    }

    let mut slots = BTreeMap::new();
    for (slot_name, path) in files {
        match fs::read_to_string(&path) {
            Ok(raw) => match parse_mod_stack_fingerprint_auto_str(&raw) {
                Ok(fp) => {
                    slots.insert(slot_name, SlotFingerprintSource::Valid(Some(fp)));
                }
                Err(err) => {
                    slots.insert(
                        slot_name,
                        SlotFingerprintSource::Corrupted {
                            kind: ModHazardKind::CorruptedEnvelope,
                            reason: format!("failed to parse '{}': {err}", path.display()),
                        },
                    );
                }
            },
            Err(err) => {
                slots.insert(
                    slot_name,
                    SlotFingerprintSource::Corrupted {
                        kind: ModHazardKind::CorruptedEnvelope,
                        reason: format!("failed to read '{}': {err}", path.display()),
                    },
                );
            }
        }
    }
    Ok(slots)
}

// ============================================================================
// Canonical JSON, RON & Text Serializers (LF-only)
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_bool(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_json_opt_usize(out: &mut String, value: Option<usize>) {
    match value {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_json_str_set(out: &mut String, items: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_json_usize_map(out: &mut String, map: &BTreeMap<String, usize>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        let _ = write!(out, "{v}");
    }
    out.push('}');
}

fn write_ron_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push_str("Some(");
            write_ron_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_opt_usize(out: &mut String, value: Option<usize>) {
    match value {
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
        None => out.push_str("None"),
    }
}

fn write_ron_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, item);
    }
    out.push(']');
}

fn write_ron_str_set(out: &mut String, items: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, item);
    }
    out.push(']');
}

fn write_policy_config_json(config: &ModSavePolicyConfig, out: &mut String) {
    out.push_str("{\"allow_extra_mods_in_soft_degrade\":");
    write_json_bool(out, config.allow_extra_mods_in_soft_degrade);
    out.push_str(",\"allow_version_upgrade_in_soft_degrade\":");
    write_json_bool(out, config.allow_version_upgrade_in_soft_degrade);
    out.push_str(",\"max_soft_degrade_missing_mods\":");
    write_json_opt_usize(out, config.max_soft_degrade_missing_mods);
    out.push_str(",\"mode\":");
    write_json_str(out, config.mode.as_str());
    out.push_str(",\"protected_mod_ids\":");
    write_json_str_set(out, &config.protected_mod_ids);
    out.push_str(",\"strict_vfs_hash_on_soft_degrade\":");
    write_json_bool(out, config.strict_vfs_hash_on_soft_degrade);
    out.push('}');
}

fn write_hazard_json(h: &ModPolicyHazard, out: &mut String) {
    out.push_str("{\"blocking\":");
    write_json_bool(out, h.blocking);
    out.push_str(",\"current_version\":");
    write_json_opt_str(out, h.current_version.as_deref());
    out.push_str(",\"detail\":");
    write_json_str(out, &h.detail);
    out.push_str(",\"kind\":");
    write_json_str(out, h.kind.as_str());
    out.push_str(",\"mod_id\":");
    write_json_opt_str(out, h.mod_id.as_deref());
    out.push_str(",\"saved_version\":");
    write_json_opt_str(out, h.saved_version.as_deref());
    out.push('}');
}

fn write_slot_eval_json(eval: &SlotModPolicyEvaluation, out: &mut String) {
    out.push_str("{\"decision\":");
    write_json_str(out, eval.decision.as_str());
    out.push_str(",\"degraded_missing_mods\":");
    write_json_str_slice(out, &eval.degraded_missing_mods);
    out.push_str(",\"diagnostic_codes\":");
    write_json_str_slice(out, &eval.diagnostic_codes);
    out.push_str(",\"downgraded_mods\":");
    write_json_str_slice(out, &eval.downgraded_mods);
    out.push_str(",\"hash_drifted_mods\":");
    write_json_str_slice(out, &eval.hash_drifted_mods);
    out.push_str(",\"hazards\":[");
    for (idx, h) in eval.hazards.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_hazard_json(h, out);
    }
    out.push_str("],\"legacy_baseline\":");
    write_json_bool(out, eval.legacy_baseline);
    out.push_str(",\"quarantined\":");
    write_json_bool(out, eval.quarantined);
    out.push_str(",\"saved_stack_digest_hex\":");
    write_json_opt_str(out, eval.saved_stack_digest_hex.as_deref());
    out.push_str(",\"slot_name\":");
    write_json_str(out, &eval.slot_name);
    out.push_str(",\"summary\":");
    write_json_str(out, &eval.summary);
    out.push_str(",\"vfs_hash_drifted\":");
    write_json_bool(out, eval.vfs_hash_drifted);
    out.push_str(",\"writable\":");
    write_json_bool(out, eval.writable);
    out.push('}');
}

fn write_quarantine_entry_json(entry: &QuarantineManifestEntry, out: &mut String) {
    out.push_str("{\"decision\":");
    write_json_str(out, entry.decision.as_str());
    out.push_str(",\"downgraded_mods\":");
    write_json_str_slice(out, &entry.downgraded_mods);
    out.push_str(",\"hash_drifted_mods\":");
    write_json_str_slice(out, &entry.hash_drifted_mods);
    out.push_str(",\"missing_mods\":");
    write_json_str_slice(out, &entry.missing_mods);
    out.push_str(",\"read_only_allowed\":");
    write_json_bool(out, entry.read_only_allowed);
    out.push_str(",\"reason_codes\":");
    write_json_str_slice(out, &entry.reason_codes);
    out.push_str(",\"saved_stack_digest_hex\":");
    write_json_opt_str(out, entry.saved_stack_digest_hex.as_deref());
    out.push_str(",\"slot_name\":");
    write_json_str(out, &entry.slot_name);
    out.push_str(",\"summary\":");
    write_json_str(out, &entry.summary);
    out.push_str(",\"vfs_hash_drifted\":");
    write_json_bool(out, entry.vfs_hash_drifted);
    out.push('}');
}

fn serialize_quarantine_manifest_body_for_digest(manifest: &ModQuarantineManifest) -> String {
    let mut out = String::new();
    out.push_str("{\"entries\":{");
    for (idx, (k, entry)) in manifest.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(&mut out, k);
        out.push(':');
        write_quarantine_entry_json(entry, &mut out);
    }
    let _ = write!(
        out,
        "}},\"hard_blocked_count\":{},\"policy_mode\":",
        manifest.hard_blocked_count
    );
    write_json_str(&mut out, manifest.policy_mode.as_str());
    let _ = write!(
        out,
        ",\"read_only_openable_count\":{},\"schema_version\":{},\"target_stack_digest_hex\":",
        manifest.read_only_openable_count, manifest.schema_version
    );
    write_json_opt_str(&mut out, manifest.target_stack_digest_hex.as_deref());
    let _ = write!(
        out,
        ",\"total_quarantined\":{}}}",
        manifest.total_quarantined
    );
    out
}

fn serialize_batch_report_body_for_digest(report: &BatchModSavePolicyReport) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"allow_read_write_count\":{},\"allow_soft_degraded_count\":{},\"blocked_count\":{},\"entries\":{{",
        report.allow_read_write_count, report.allow_soft_degraded_count, report.blocked_count
    );
    for (idx, (k, eval)) in report.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(&mut out, k);
        out.push(':');
        write_slot_eval_json(eval, &mut out);
    }
    out.push_str("},\"policy\":");
    write_policy_config_json(&report.policy, &mut out);
    out.push_str(",\"quarantine_manifest_digest_hex\":");
    write_json_str(&mut out, &report.quarantine_manifest.manifest_digest_hex);
    let _ = write!(
        out,
        ",\"quarantine_read_only_count\":{},\"schema_version\":{},\"target_mods\":",
        report.quarantine_read_only_count, report.schema_version
    );
    write_json_str_slice(&mut out, &report.target_mods);
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(&mut out, report.target_stack_digest_hex.as_deref());
    let _ = write!(out, ",\"total_slots\":{}}}", report.total_slots);
    out
}

/// 将 `ModQuarantineManifest` 序列化为规范化 JSON（LF 换行）。
pub fn serialize_quarantine_manifest_to_canonical_json(manifest: &ModQuarantineManifest) -> String {
    let mut out = String::new();
    out.push_str("{\"entries\":{");
    for (idx, (k, entry)) in manifest.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(&mut out, k);
        out.push(':');
        write_quarantine_entry_json(entry, &mut out);
    }
    let _ = write!(
        out,
        "}},\"hard_blocked_count\":{},\"manifest_digest_hex\":",
        manifest.hard_blocked_count
    );
    write_json_str(&mut out, &manifest.manifest_digest_hex);
    out.push_str(",\"policy_mode\":");
    write_json_str(&mut out, manifest.policy_mode.as_str());
    let _ = write!(
        out,
        ",\"read_only_openable_count\":{},\"schema_version\":{},\"target_stack_digest_hex\":",
        manifest.read_only_openable_count, manifest.schema_version
    );
    write_json_opt_str(&mut out, manifest.target_stack_digest_hex.as_deref());
    let _ = writeln!(
        out,
        ",\"total_quarantined\":{}}}",
        manifest.total_quarantined
    );
    out
}

/// 将 `ModQuarantineManifest` 序列化为规范化 RON（LF 换行）。
pub fn serialize_quarantine_manifest_to_canonical_ron(manifest: &ModQuarantineManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "(");
    let _ = writeln!(out, "    schema_version: {},", manifest.schema_version);
    let _ = writeln!(
        out,
        "    policy_mode: {},",
        manifest.policy_mode.ron_variant()
    );
    out.push_str("    target_stack_digest_hex: ");
    write_ron_opt_str(&mut out, manifest.target_stack_digest_hex.as_deref());
    out.push_str(",\n    entries: {\n");
    for (k, entry) in &manifest.entries {
        out.push_str("        ");
        write_ron_str(&mut out, k);
        out.push_str(": (\n            slot_name: ");
        write_ron_str(&mut out, &entry.slot_name);
        let _ = writeln!(out, ",");
        let _ = writeln!(
            out,
            "            decision: {},",
            entry.decision.ron_variant()
        );
        let _ = writeln!(
            out,
            "            read_only_allowed: {},",
            entry.read_only_allowed
        );
        out.push_str("            saved_stack_digest_hex: ");
        write_ron_opt_str(&mut out, entry.saved_stack_digest_hex.as_deref());
        out.push_str(",\n            reason_codes: ");
        write_ron_str_slice(&mut out, &entry.reason_codes);
        out.push_str(",\n            missing_mods: ");
        write_ron_str_slice(&mut out, &entry.missing_mods);
        out.push_str(",\n            downgraded_mods: ");
        write_ron_str_slice(&mut out, &entry.downgraded_mods);
        out.push_str(",\n            hash_drifted_mods: ");
        write_ron_str_slice(&mut out, &entry.hash_drifted_mods);
        let _ = writeln!(out, ",");
        let _ = writeln!(
            out,
            "            vfs_hash_drifted: {},",
            entry.vfs_hash_drifted
        );
        out.push_str("            summary: ");
        write_ron_str(&mut out, &entry.summary);
        out.push_str(",\n        ),\n");
    }
    out.push_str("    },\n");
    let _ = writeln!(
        out,
        "    total_quarantined: {},",
        manifest.total_quarantined
    );
    let _ = writeln!(
        out,
        "    read_only_openable_count: {},",
        manifest.read_only_openable_count
    );
    let _ = writeln!(
        out,
        "    hard_blocked_count: {},",
        manifest.hard_blocked_count
    );
    out.push_str("    manifest_digest_hex: ");
    write_ron_str(&mut out, &manifest.manifest_digest_hex);
    out.push_str(",\n)\n");
    out
}

/// 将 `BatchModSavePolicyReport` 序列化为规范化 JSON（LF 换行）。
pub fn serialize_batch_report_to_canonical_json(report: &BatchModSavePolicyReport) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"allow_read_write_count\":{},\"allow_soft_degraded_count\":{},\"blocked_count\":{},\"entries\":{{",
        report.allow_read_write_count, report.allow_soft_degraded_count, report.blocked_count
    );
    for (idx, (k, eval)) in report.entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(&mut out, k);
        out.push(':');
        write_slot_eval_json(eval, &mut out);
    }
    out.push_str("},\"policy\":");
    write_policy_config_json(&report.policy, &mut out);
    out.push_str(",\"quarantine_manifest\":");
    let qm_json = serialize_quarantine_manifest_to_canonical_json(&report.quarantine_manifest);
    out.push_str(qm_json.trim_end_matches('\n'));
    let _ = write!(
        out,
        ",\"quarantine_read_only_count\":{},\"report_digest_hex\":",
        report.quarantine_read_only_count
    );
    write_json_str(&mut out, &report.report_digest_hex);
    let _ = write!(
        out,
        ",\"schema_version\":{},\"target_mods\":",
        report.schema_version
    );
    write_json_str_slice(&mut out, &report.target_mods);
    out.push_str(",\"target_stack_digest_hex\":");
    write_json_opt_str(&mut out, report.target_stack_digest_hex.as_deref());
    let _ = writeln!(out, ",\"total_slots\":{}}}", report.total_slots);
    out
}

/// 将 `BatchModSavePolicyReport` 序列化为规范化 RON（LF 换行）。
pub fn serialize_batch_report_to_canonical_ron(report: &BatchModSavePolicyReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "(");
    let _ = writeln!(out, "    schema_version: {},", report.schema_version);
    let _ = writeln!(out, "    policy: (");
    let _ = writeln!(out, "        mode: {},", report.policy.mode.ron_variant());
    let _ = writeln!(
        out,
        "        allow_extra_mods_in_soft_degrade: {},",
        report.policy.allow_extra_mods_in_soft_degrade
    );
    let _ = writeln!(
        out,
        "        allow_version_upgrade_in_soft_degrade: {},",
        report.policy.allow_version_upgrade_in_soft_degrade
    );
    let _ = writeln!(
        out,
        "        strict_vfs_hash_on_soft_degrade: {},",
        report.policy.strict_vfs_hash_on_soft_degrade
    );
    out.push_str("        max_soft_degrade_missing_mods: ");
    write_ron_opt_usize(&mut out, report.policy.max_soft_degrade_missing_mods);
    out.push_str(",\n        protected_mod_ids: ");
    write_ron_str_set(&mut out, &report.policy.protected_mod_ids);
    out.push_str(",\n    ),\n    target_mods: ");
    write_ron_str_slice(&mut out, &report.target_mods);
    out.push_str(",\n    target_stack_digest_hex: ");
    write_ron_opt_str(&mut out, report.target_stack_digest_hex.as_deref());
    out.push_str(",\n    entries: {\n");
    for (k, eval) in &report.entries {
        out.push_str("        ");
        write_ron_str(&mut out, k);
        out.push_str(": (\n            slot_name: ");
        write_ron_str(&mut out, &eval.slot_name);
        let _ = writeln!(out, ",");
        let _ = writeln!(
            out,
            "            decision: {},",
            eval.decision.ron_variant()
        );
        let _ = writeln!(out, "            writable: {},", eval.writable);
        let _ = writeln!(out, "            quarantined: {},", eval.quarantined);
        let _ = writeln!(
            out,
            "            legacy_baseline: {},",
            eval.legacy_baseline
        );
        out.push_str("            saved_stack_digest_hex: ");
        write_ron_opt_str(&mut out, eval.saved_stack_digest_hex.as_deref());
        out.push_str(",\n            degraded_missing_mods: ");
        write_ron_str_slice(&mut out, &eval.degraded_missing_mods);
        out.push_str(",\n            downgraded_mods: ");
        write_ron_str_slice(&mut out, &eval.downgraded_mods);
        out.push_str(",\n            hash_drifted_mods: ");
        write_ron_str_slice(&mut out, &eval.hash_drifted_mods);
        let _ = writeln!(out, ",");
        let _ = writeln!(
            out,
            "            vfs_hash_drifted: {},",
            eval.vfs_hash_drifted
        );
        out.push_str("            diagnostic_codes: ");
        write_ron_str_slice(&mut out, &eval.diagnostic_codes);
        out.push_str(",\n            hazards: [\n");
        for h in &eval.hazards {
            out.push_str("                (\n");
            let _ = writeln!(out, "                    kind: {},", h.kind.ron_variant());
            out.push_str("                    mod_id: ");
            write_ron_opt_str(&mut out, h.mod_id.as_deref());
            out.push_str(",\n                    saved_version: ");
            write_ron_opt_str(&mut out, h.saved_version.as_deref());
            out.push_str(",\n                    current_version: ");
            write_ron_opt_str(&mut out, h.current_version.as_deref());
            let _ = writeln!(out, ",");
            let _ = writeln!(out, "                    blocking: {},", h.blocking);
            out.push_str("                    detail: ");
            write_ron_str(&mut out, &h.detail);
            out.push_str(",\n                ),\n");
        }
        out.push_str("            ],\n            summary: ");
        write_ron_str(&mut out, &eval.summary);
        out.push_str(",\n        ),\n");
    }
    out.push_str("    },\n");
    let _ = writeln!(out, "    total_slots: {},", report.total_slots);
    let _ = writeln!(
        out,
        "    allow_read_write_count: {},",
        report.allow_read_write_count
    );
    let _ = writeln!(
        out,
        "    allow_soft_degraded_count: {},",
        report.allow_soft_degraded_count
    );
    let _ = writeln!(
        out,
        "    quarantine_read_only_count: {},",
        report.quarantine_read_only_count
    );
    let _ = writeln!(out, "    blocked_count: {},", report.blocked_count);
    out.push_str("    report_digest_hex: ");
    write_ron_str(&mut out, &report.report_digest_hex);
    out.push_str(",\n    quarantine_manifest_digest_hex: ");
    write_ron_str(&mut out, &report.quarantine_manifest.manifest_digest_hex);
    out.push_str(",\n)\n");
    out
}

fn format_batch_report_text(report: &BatchModSavePolicyReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Mod Save Policy Evaluation Report");
    let _ = writeln!(out, "  policy_mode: {}", report.policy.mode.as_str());
    let _ = writeln!(
        out,
        "  target_stack_digest: {}",
        report
            .target_stack_digest_hex
            .as_deref()
            .unwrap_or("<none>")
    );
    let _ = writeln!(
        out,
        "  slots: total={} allow_rw={} soft_degraded={} quarantine_ro={} blocked={}",
        report.total_slots,
        report.allow_read_write_count,
        report.allow_soft_degraded_count,
        report.quarantine_read_only_count,
        report.blocked_count
    );
    let _ = writeln!(out, "  report_digest: {}", report.report_digest_hex);
    let _ = writeln!(
        out,
        "  quarantine_manifest_digest: {}",
        report.quarantine_manifest.manifest_digest_hex
    );
    for eval in report.entries.values() {
        let _ = writeln!(
            out,
            "  - [{}] decision={} writable={} quarantined={} codes=[{}]",
            eval.slot_name,
            eval.decision.as_str(),
            eval.writable,
            eval.quarantined,
            eval.diagnostic_codes.join(", ")
        );
        for h in &eval.hazards {
            let _ = writeln!(
                out,
                "      * hazard={} blocking={} {}",
                h.kind.as_str(),
                h.blocking,
                h.detail
            );
        }
    }
    out
}

fn format_quarantine_manifest_text(manifest: &ModQuarantineManifest) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Mod Quarantine Manifest (v{})",
        manifest.schema_version
    );
    let _ = writeln!(out, "  policy_mode: {}", manifest.policy_mode.as_str());
    let _ = writeln!(
        out,
        "  quarantined: total={} read_only_openable={} hard_blocked={}",
        manifest.total_quarantined, manifest.read_only_openable_count, manifest.hard_blocked_count
    );
    let _ = writeln!(out, "  manifest_digest: {}", manifest.manifest_digest_hex);
    for entry in manifest.entries.values() {
        let _ = writeln!(
            out,
            "  - [{}] decision={} read_only_allowed={} reasons=[{}]",
            entry.slot_name,
            entry.decision.as_str(),
            entry.read_only_allowed,
            entry.reason_codes.join(", ")
        );
    }
    out
}

fn format_verify_report(
    report: &ModQuarantineManifestVerifyReport,
    format: ModSavePolicyOutputFormat,
) -> String {
    match format {
        ModSavePolicyOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Mod Quarantine Manifest Verification: {}",
                if report.valid { "VALID" } else { "INVALID" }
            );
            let _ = writeln!(out, "  policy_mode: {}", report.policy_mode.as_str());
            let _ = writeln!(
                out,
                "  counts: total={} read_only={} hard_blocked={}",
                report.total_quarantined,
                report.read_only_openable_count,
                report.hard_blocked_count
            );
            let _ = writeln!(out, "  digest_matches: {}", report.digest_matches);
            let _ = writeln!(
                out,
                "  declared_digest: {}",
                report.declared_manifest_digest_hex
            );
            let _ = writeln!(
                out,
                "  computed_digest: {}",
                report.computed_manifest_digest_hex
            );
            for f in &report.findings {
                let slot = f.slot_name.as_deref().unwrap_or("<manifest>");
                let _ = writeln!(out, "  - [{}] {}: {}", f.code, slot, f.detail);
            }
            out
        }
        ModSavePolicyOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\"computed_manifest_digest_hex\":");
            write_json_str(&mut out, &report.computed_manifest_digest_hex);
            out.push_str(",\"declared_manifest_digest_hex\":");
            write_json_str(&mut out, &report.declared_manifest_digest_hex);
            out.push_str(",\"digest_matches\":");
            write_json_bool(&mut out, report.digest_matches);
            out.push_str(",\"findings\":[");
            for (idx, f) in report.findings.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"code\":");
                write_json_str(&mut out, &f.code);
                out.push_str(",\"detail\":");
                write_json_str(&mut out, &f.detail);
                out.push_str(",\"slot_name\":");
                write_json_opt_str(&mut out, f.slot_name.as_deref());
                out.push('}');
            }
            let _ = write!(
                out,
                "],\"hard_blocked_count\":{},\"policy_mode\":",
                report.hard_blocked_count
            );
            write_json_str(&mut out, report.policy_mode.as_str());
            let _ = write!(
                out,
                ",\"read_only_openable_count\":{},\"schema_version\":{},\"total_quarantined\":{},\"valid\":",
                report.read_only_openable_count, report.schema_version, report.total_quarantined
            );
            write_json_bool(&mut out, report.valid);
            out.push_str("}\n");
            out
        }
        ModSavePolicyOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            let _ = writeln!(out, "    valid: {},", report.valid);
            let _ = writeln!(
                out,
                "    policy_mode: {},",
                report.policy_mode.ron_variant()
            );
            let _ = writeln!(out, "    total_quarantined: {},", report.total_quarantined);
            let _ = writeln!(
                out,
                "    read_only_openable_count: {},",
                report.read_only_openable_count
            );
            let _ = writeln!(
                out,
                "    hard_blocked_count: {},",
                report.hard_blocked_count
            );
            out.push_str("    declared_manifest_digest_hex: ");
            write_ron_str(&mut out, &report.declared_manifest_digest_hex);
            out.push_str(",\n    computed_manifest_digest_hex: ");
            write_ron_str(&mut out, &report.computed_manifest_digest_hex);
            let _ = writeln!(out, ",");
            let _ = writeln!(out, "    digest_matches: {},", report.digest_matches);
            out.push_str("    findings: [\n");
            for f in &report.findings {
                out.push_str("        (\n            code: ");
                write_ron_str(&mut out, &f.code);
                out.push_str(",\n            slot_name: ");
                write_ron_opt_str(&mut out, f.slot_name.as_deref());
                out.push_str(",\n            detail: ");
                write_ron_str(&mut out, &f.detail);
                out.push_str(",\n        ),\n");
            }
            out.push_str("    ],\n)\n");
            out
        }
    }
}

fn format_summary_report(
    summary: &ModSavePolicySummaryReport,
    format: ModSavePolicyOutputFormat,
) -> String {
    match format {
        ModSavePolicyOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "Mod Save Policy Summary");
            let _ = writeln!(out, "  policy_mode: {}", summary.policy_mode.as_str());
            let _ = writeln!(
                out,
                "  slots: total={} allow_rw={} soft_degraded={} quarantine_ro={} blocked={} quarantined={}",
                summary.total_slots,
                summary.allow_read_write_count,
                summary.allow_soft_degraded_count,
                summary.quarantine_read_only_count,
                summary.blocked_count,
                summary.total_quarantined
            );
            let _ = writeln!(
                out,
                "  hazards: total={} blocking={}",
                summary.total_hazards, summary.blocking_hazards
            );
            let _ = writeln!(out, "  report_digest: {}", summary.report_digest_hex);
            let _ = writeln!(out, "  manifest_digest: {}", summary.manifest_digest_hex);
            if !summary.blocked_slots.is_empty() {
                let _ = writeln!(out, "  blocked_slots: {}", summary.blocked_slots.join(", "));
            }
            if !summary.quarantine_read_only_slots.is_empty() {
                let _ = writeln!(
                    out,
                    "  quarantine_read_only_slots: {}",
                    summary.quarantine_read_only_slots.join(", ")
                );
            }
            if !summary.soft_degraded_slots.is_empty() {
                let _ = writeln!(
                    out,
                    "  soft_degraded_slots: {}",
                    summary.soft_degraded_slots.join(", ")
                );
            }
            out
        }
        ModSavePolicyOutputFormat::Json => {
            let mut out = String::new();
            let _ = write!(
                out,
                "{{\"allow_read_write_count\":{},\"allow_soft_degraded_count\":{},\"blocked_count\":{},\"blocked_slots\":",
                summary.allow_read_write_count,
                summary.allow_soft_degraded_count,
                summary.blocked_count
            );
            write_json_str_slice(&mut out, &summary.blocked_slots);
            let _ = write!(
                out,
                ",\"blocking_hazards\":{},\"diagnostic_code_counts\":",
                summary.blocking_hazards
            );
            write_json_usize_map(&mut out, &summary.diagnostic_code_counts);
            out.push_str(",\"downgraded_mod_slot_counts\":");
            write_json_usize_map(&mut out, &summary.downgraded_mod_slot_counts);
            out.push_str(",\"hash_drifted_mod_slot_counts\":");
            write_json_usize_map(&mut out, &summary.hash_drifted_mod_slot_counts);
            out.push_str(",\"hazard_kind_counts\":");
            write_json_usize_map(&mut out, &summary.hazard_kind_counts);
            out.push_str(",\"manifest_digest_hex\":");
            write_json_str(&mut out, &summary.manifest_digest_hex);
            out.push_str(",\"missing_mod_slot_counts\":");
            write_json_usize_map(&mut out, &summary.missing_mod_slot_counts);
            out.push_str(",\"policy_mode\":");
            write_json_str(&mut out, summary.policy_mode.as_str());
            let _ = write!(
                out,
                ",\"quarantine_read_only_count\":{},\"quarantine_read_only_slots\":",
                summary.quarantine_read_only_count
            );
            write_json_str_slice(&mut out, &summary.quarantine_read_only_slots);
            out.push_str(",\"report_digest_hex\":");
            write_json_str(&mut out, &summary.report_digest_hex);
            let _ = write!(
                out,
                ",\"schema_version\":{},\"soft_degraded_slots\":",
                summary.schema_version
            );
            write_json_str_slice(&mut out, &summary.soft_degraded_slots);
            out.push_str(",\"target_stack_digest_hex\":");
            write_json_opt_str(&mut out, summary.target_stack_digest_hex.as_deref());
            let _ = writeln!(
                out,
                ",\"total_hazards\":{},\"total_quarantined\":{},\"total_slots\":{}}}",
                summary.total_hazards, summary.total_quarantined, summary.total_slots
            );
            out
        }
        ModSavePolicyOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "    schema_version: {},", summary.schema_version);
            let _ = writeln!(
                out,
                "    policy_mode: {},",
                summary.policy_mode.ron_variant()
            );
            out.push_str("    target_stack_digest_hex: ");
            write_ron_opt_str(&mut out, summary.target_stack_digest_hex.as_deref());
            let _ = writeln!(out, ",");
            let _ = writeln!(out, "    total_slots: {},", summary.total_slots);
            let _ = writeln!(
                out,
                "    allow_read_write_count: {},",
                summary.allow_read_write_count
            );
            let _ = writeln!(
                out,
                "    allow_soft_degraded_count: {},",
                summary.allow_soft_degraded_count
            );
            let _ = writeln!(
                out,
                "    quarantine_read_only_count: {},",
                summary.quarantine_read_only_count
            );
            let _ = writeln!(out, "    blocked_count: {},", summary.blocked_count);
            let _ = writeln!(out, "    total_quarantined: {},", summary.total_quarantined);
            let _ = writeln!(out, "    total_hazards: {},", summary.total_hazards);
            let _ = writeln!(out, "    blocking_hazards: {},", summary.blocking_hazards);
            out.push_str("    blocked_slots: ");
            write_ron_str_slice(&mut out, &summary.blocked_slots);
            out.push_str(",\n    quarantine_read_only_slots: ");
            write_ron_str_slice(&mut out, &summary.quarantine_read_only_slots);
            out.push_str(",\n    soft_degraded_slots: ");
            write_ron_str_slice(&mut out, &summary.soft_degraded_slots);
            out.push_str(",\n    report_digest_hex: ");
            write_ron_str(&mut out, &summary.report_digest_hex);
            out.push_str(",\n    manifest_digest_hex: ");
            write_ron_str(&mut out, &summary.manifest_digest_hex);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn format_batch_report(
    report: &BatchModSavePolicyReport,
    format: ModSavePolicyOutputFormat,
) -> String {
    match format {
        ModSavePolicyOutputFormat::Text => format_batch_report_text(report),
        ModSavePolicyOutputFormat::Json => serialize_batch_report_to_canonical_json(report),
        ModSavePolicyOutputFormat::Ron => serialize_batch_report_to_canonical_ron(report),
    }
}

fn format_quarantine_manifest(
    manifest: &ModQuarantineManifest,
    format: ModSavePolicyOutputFormat,
) -> String {
    match format {
        ModSavePolicyOutputFormat::Text => format_quarantine_manifest_text(manifest),
        ModSavePolicyOutputFormat::Json => {
            serialize_quarantine_manifest_to_canonical_json(manifest)
        }
        ModSavePolicyOutputFormat::Ron => serialize_quarantine_manifest_to_canonical_ron(manifest),
    }
}

// ============================================================================
// Atomic File Writer (normalized LF)
// ============================================================================

fn normalize_lf(content: &str) -> String {
    content.replace("\r\n", "\n").replace('\r', "\n")
}

/// 原子写入文本文件（临时文件 + `sync_all` + `rename`），强制规范化 LF 换行。
pub fn write_mod_save_policy_atomic_lf(path: &Path, content: &str) -> Result<(), String> {
    let normalized = normalize_lf(content);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create directory '{}': {err}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(normalized.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to write temporary file '{}': {err}",
            tmp_path.display()
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically replace '{}': {err}",
            path.display()
        ));
    }
    Ok(())
}

// ============================================================================
// CLI Argument Parsing & Dispatch
// ============================================================================

/// 返回 `mod-save-policy` 子命令帮助文案。
pub fn mod_save_policy_usage_text() -> String {
    [
        "Usage:",
        "  unbound-engine-hub mod-save-policy evaluate-slot --slot <name> (--saved <path> | --legacy-baseline | --corrupted <reason>) [--target <path>] [POLICY_OPTS] [OUTPUT_OPTS]",
        "  unbound-engine-hub mod-save-policy evaluate-dir (<slots_dir> | --slots-dir <dir>) [--target <path>] [--quarantine-out <path>] [POLICY_OPTS] [OUTPUT_OPTS]",
        "  unbound-engine-hub mod-save-policy evaluate-audit (<audit.json|ron> | --audit <path>) [--target <path>] [--quarantine-out <path>] [POLICY_OPTS] [OUTPUT_OPTS]",
        "  unbound-engine-hub mod-save-policy quarantine-generate (--slots-dir <dir> | --audit <path>) [--target <path>] [POLICY_OPTS] [OUTPUT_OPTS]",
        "  unbound-engine-hub mod-save-policy quarantine-verify (<manifest.json|ron> | --manifest <path>) [OUTPUT_OPTS]",
        "  unbound-engine-hub mod-save-policy summary (--slots-dir <dir> | --audit <path>) [--target <path>] [POLICY_OPTS] [OUTPUT_OPTS]",
        "",
        "Policy Options:",
        "  --policy <strict|soft-degrade|quarantine-read-only>   Policy mode (default: strict)",
        "  --protected-mod <mod_id[,mod_id...]>                  Protected mod IDs (repeatable)",
        "  --allow-extra-mods                                    Allow extra mods in soft-degrade",
        "  --allow-version-upgrade                               Allow version upgrades in soft-degrade",
        "  --strict-vfs-hash / --no-strict-vfs-hash              Control VFS hash check in soft-degrade",
        "  --max-soft-degrade-missing <usize>                    Max missing mods allowed in soft-degrade",
        "",
        "Output Options:",
        "  --format <text|json|ron>                              Output format (default: text)",
        "  --json / --ron                                        Shorthand for JSON / RON output",
        "  --out <path>                                          Atomic LF-normalized file output",
        "",
        "Exit Codes:",
        "  0   All evaluated slots allow read-write / quarantine manifest verified cleanly",
        "  150 Policy blocked / severe hazard (block_and_quarantine)",
        "  151 Soft-degraded / quarantine read-only warning, or quarantine manifest verification failed",
        "  152 Input / IO / parse / argument error",
    ]
    .join("\n")
}

#[derive(Debug, Default)]
struct CommonCliFlags {
    policy_mode: Option<ModSavePolicyMode>,
    protected_mods: BTreeSet<String>,
    allow_extra_mods: bool,
    allow_version_upgrade: bool,
    strict_vfs_hash: Option<bool>,
    max_soft_degrade_missing: Option<usize>,
    format: ModSavePolicyOutputFormat,
    out_path: Option<PathBuf>,
    quarantine_out_path: Option<PathBuf>,
    target_path: Option<PathBuf>,
    slots_dir: Option<PathBuf>,
    audit_path: Option<PathBuf>,
    manifest_path: Option<PathBuf>,
    slot_name: Option<String>,
    saved_path: Option<PathBuf>,
    legacy_baseline: bool,
    corrupted_reason: Option<String>,
    positional: Vec<String>,
}

impl CommonCliFlags {
    fn build_policy_config(&self) -> Result<ModSavePolicyConfig, String> {
        let mode = self.policy_mode.unwrap_or(ModSavePolicyMode::StrictBlock);
        let mut config = match mode {
            ModSavePolicyMode::StrictBlock => ModSavePolicyConfig::strict(),
            ModSavePolicyMode::SoftDegradeMissing => ModSavePolicyConfig::soft_degrade_missing(),
            ModSavePolicyMode::QuarantineReadOnly => ModSavePolicyConfig::quarantine_read_only(),
        };
        config.allow_extra_mods_in_soft_degrade = self.allow_extra_mods;
        config.allow_version_upgrade_in_soft_degrade = self.allow_version_upgrade;
        if let Some(strict_vfs) = self.strict_vfs_hash {
            config.strict_vfs_hash_on_soft_degrade = strict_vfs;
        }
        config.max_soft_degrade_missing_mods = self.max_soft_degrade_missing;
        config.protected_mod_ids = self.protected_mods.clone();
        config.validate()?;
        Ok(config)
    }
}

fn parse_common_flags(args: &[String]) -> Result<CommonCliFlags, String> {
    let mut flags = CommonCliFlags::default();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--policy" | "--mode" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.policy_mode = Some(ModSavePolicyMode::parse(val)?);
            }
            "--protected-mod" => {
                let val = next_flag_val(args, &mut i, arg)?;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "--protected-mod value must not contain empty mod id".to_owned()
                        );
                    }
                    validate_mod_save_policy_mod_id(trimmed)?;
                    flags.protected_mods.insert(trimmed.to_owned());
                }
            }
            "--allow-extra-mods" => {
                flags.allow_extra_mods = true;
            }
            "--allow-version-upgrade" => {
                flags.allow_version_upgrade = true;
            }
            "--strict-vfs-hash" => {
                flags.strict_vfs_hash = Some(true);
            }
            "--no-strict-vfs-hash" => {
                flags.strict_vfs_hash = Some(false);
            }
            "--max-soft-degrade-missing" => {
                let val = next_flag_val(args, &mut i, arg)?;
                let parsed = val.parse::<usize>().map_err(|_| {
                    format!("invalid usize for --max-soft-degrade-missing: '{val}'")
                })?;
                flags.max_soft_degrade_missing = Some(parsed);
            }
            "--format" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.format = ModSavePolicyOutputFormat::parse(val)?;
            }
            "--json" => {
                flags.format = ModSavePolicyOutputFormat::Json;
            }
            "--ron" => {
                flags.format = ModSavePolicyOutputFormat::Ron;
            }
            "--out" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.out_path = Some(PathBuf::from(val));
            }
            "--quarantine-out" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.quarantine_out_path = Some(PathBuf::from(val));
            }
            "--target" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.target_path = Some(PathBuf::from(val));
            }
            "--slots-dir" | "--dir" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.slots_dir = Some(PathBuf::from(val));
            }
            "--audit" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.audit_path = Some(PathBuf::from(val));
            }
            "--manifest" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.manifest_path = Some(PathBuf::from(val));
            }
            "--slot" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.slot_name = Some(val.to_owned());
            }
            "--saved" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.saved_path = Some(PathBuf::from(val));
            }
            "--legacy-baseline" => {
                flags.legacy_baseline = true;
            }
            "--corrupted" => {
                let val = next_flag_val(args, &mut i, arg)?;
                flags.corrupted_reason = Some(val.to_owned());
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option '{other}'"));
            }
            other => {
                flags.positional.push(other.to_owned());
            }
        }
        i += 1;
    }
    Ok(flags)
}

fn next_flag_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for option '{flag}'"))
}

fn format_io_error_payload(code: &str, message: &str, format: ModSavePolicyOutputFormat) -> String {
    match format {
        ModSavePolicyOutputFormat::Text => format!("mod-save-policy error [{code}]: {message}"),
        ModSavePolicyOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\"code\":");
            write_json_str(&mut out, code);
            out.push_str(",\"error\":");
            write_json_str(&mut out, message);
            let _ = writeln!(
                out,
                ",\"ok\":false,\"schema_version\":{MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION}}}"
            );
            out
        }
        ModSavePolicyOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SAVE_POLICY_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    ok: false,");
            out.push_str("    code: ");
            write_ron_str(&mut out, code);
            out.push_str(",\n    error: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n)\n");
            out
        }
    }
}

fn io_err(code: &'static str, message: String, format: ModSavePolicyOutputFormat) -> HubError {
    HubError::ModSavePolicyIoOrFormatError {
        code,
        report: format_io_error_payload(code, &message, format),
    }
}

fn read_target_fingerprint(
    path: Option<&Path>,
    format: ModSavePolicyOutputFormat,
) -> Result<Option<ModStackFingerprintRecord>, HubError> {
    let Some(p) = path else {
        return Ok(None);
    };
    let raw = fs::read_to_string(p).map_err(|err| {
        io_err(
            "MOD_SAVE_POLICY_IO_ERROR",
            format!("failed to read target fingerprint '{}': {err}", p.display()),
            format,
        )
    })?;
    let fp = parse_mod_stack_fingerprint_auto_str(&raw).map_err(|err| {
        io_err(
            "MOD_SAVE_POLICY_PARSE_ERROR",
            format!(
                "failed to parse target fingerprint '{}': {err}",
                p.display()
            ),
            format,
        )
    })?;
    Ok(Some(fp))
}

fn finalize_batch_outcome(
    report: &BatchModSavePolicyReport,
    rendered: String,
    flags: &CommonCliFlags,
) -> Result<String, HubError> {
    if let Some(ref out_path) = flags.out_path {
        write_mod_save_policy_atomic_lf(out_path, &rendered)
            .map_err(|err| io_err("MOD_SAVE_POLICY_IO_ERROR", err, flags.format))?;
    }
    if let Some(ref qm_out) = flags.quarantine_out_path {
        let qm_rendered = format_quarantine_manifest(&report.quarantine_manifest, flags.format);
        write_mod_save_policy_atomic_lf(qm_out, &qm_rendered)
            .map_err(|err| io_err("MOD_SAVE_POLICY_IO_ERROR", err, flags.format))?;
    }

    if report.blocked_count > 0 {
        return Err(HubError::ModSavePolicyBlocked {
            code: POLICY_DIAG_STRICT_BLOCKED,
            report: rendered,
        });
    }
    if report.allow_soft_degraded_count > 0 || report.quarantine_read_only_count > 0 {
        let code = if report.quarantine_read_only_count > 0 {
            POLICY_DIAG_QUARANTINE_READ_ONLY
        } else {
            POLICY_DIAG_SOFT_DEGRADE_MISSING
        };
        return Err(HubError::ModSavePolicyDegradedOrInvalid {
            code,
            report: rendered,
        });
    }
    Ok(rendered)
}

fn evaluate_from_dir_or_audit(
    flags: &CommonCliFlags,
) -> Result<BatchModSavePolicyReport, HubError> {
    let config = flags
        .build_policy_config()
        .map_err(|err| io_err("MOD_SAVE_POLICY_INVALID_ARGS", err, flags.format))?;
    let target = read_target_fingerprint(flags.target_path.as_deref(), flags.format)?;

    if let Some(ref audit_path) = flags.audit_path {
        let raw = fs::read_to_string(audit_path).map_err(|err| {
            io_err(
                "MOD_SAVE_POLICY_IO_ERROR",
                format!(
                    "failed to read migration audit report '{}': {err}",
                    audit_path.display()
                ),
                flags.format,
            )
        })?;
        let audit = parse_migration_audit_report_auto_str(&raw).map_err(|err| {
            io_err(
                "MOD_SAVE_POLICY_PARSE_ERROR",
                format!(
                    "failed to parse migration audit report '{}': {err}",
                    audit_path.display()
                ),
                flags.format,
            )
        })?;
        return evaluate_migration_audit_mod_policy(&audit, target.as_ref(), &config)
            .map_err(|err| io_err("MOD_SAVE_POLICY_EVAL_ERROR", err, flags.format));
    }

    let dir = flags.slots_dir.as_deref().ok_or_else(|| {
        io_err(
            "MOD_SAVE_POLICY_INVALID_ARGS",
            "expected --slots-dir <dir> or --audit <path>".to_owned(),
            flags.format,
        )
    })?;
    let slots = load_slots_from_directory(dir)
        .map_err(|err| io_err("MOD_SAVE_POLICY_IO_ERROR", err, flags.format))?;
    evaluate_slots_mod_policy(&slots, target.as_ref(), &config)
        .map_err(|err| io_err("MOD_SAVE_POLICY_EVAL_ERROR", err, flags.format))
}

/// 运行 `unbound-engine-hub mod-save-policy ...` 子命令。
pub fn run_mod_save_policy_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Ok(mod_save_policy_usage_text());
    };
    if matches!(subcommand, "help" | "--help" | "-h") {
        return Ok(mod_save_policy_usage_text());
    }

    let rest = &args[1..];
    let mut flags = parse_common_flags(rest).map_err(|err| {
        let fmt = if rest.iter().any(|a| a == "--json") {
            ModSavePolicyOutputFormat::Json
        } else if rest.iter().any(|a| a == "--ron") {
            ModSavePolicyOutputFormat::Ron
        } else {
            ModSavePolicyOutputFormat::Text
        };
        io_err("MOD_SAVE_POLICY_INVALID_ARGS", err, fmt)
    })?;

    match subcommand {
        "evaluate-slot" => {
            let slot_name = flags
                .slot_name
                .clone()
                .or_else(|| flags.positional.first().cloned())
                .ok_or_else(|| {
                    io_err(
                        "MOD_SAVE_POLICY_INVALID_ARGS",
                        "evaluate-slot requires --slot <name>".to_owned(),
                        flags.format,
                    )
                })?;
            validate_mod_save_policy_slot_name(&slot_name)
                .map_err(|err| io_err("MOD_SAVE_POLICY_INVALID_ARGS", err, flags.format))?;
            let config = flags
                .build_policy_config()
                .map_err(|err| io_err("MOD_SAVE_POLICY_INVALID_ARGS", err, flags.format))?;
            let target = read_target_fingerprint(flags.target_path.as_deref(), flags.format)?;

            let source = if let Some(ref reason) = flags.corrupted_reason {
                SlotFingerprintSource::Corrupted {
                    kind: ModHazardKind::CorruptedEnvelope,
                    reason: reason.clone(),
                }
            } else if flags.legacy_baseline {
                SlotFingerprintSource::Valid(None)
            } else if let Some(ref saved_path) = flags.saved_path {
                let raw = fs::read_to_string(saved_path).map_err(|err| {
                    io_err(
                        "MOD_SAVE_POLICY_IO_ERROR",
                        format!(
                            "failed to read saved fingerprint '{}': {err}",
                            saved_path.display()
                        ),
                        flags.format,
                    )
                })?;
                let fp = parse_mod_stack_fingerprint_auto_str(&raw).map_err(|err| {
                    io_err(
                        "MOD_SAVE_POLICY_PARSE_ERROR",
                        format!(
                            "failed to parse saved fingerprint '{}': {err}",
                            saved_path.display()
                        ),
                        flags.format,
                    )
                })?;
                SlotFingerprintSource::Valid(Some(fp))
            } else {
                return Err(io_err(
                    "MOD_SAVE_POLICY_INVALID_ARGS",
                    "evaluate-slot requires --saved <path>, --legacy-baseline, or --corrupted <reason>"
                        .to_owned(),
                    flags.format,
                ));
            };

            let mut slots = BTreeMap::new();
            slots.insert(slot_name, source);
            let report = evaluate_slots_mod_policy(&slots, target.as_ref(), &config)
                .map_err(|err| io_err("MOD_SAVE_POLICY_EVAL_ERROR", err, flags.format))?;
            let rendered = format_batch_report(&report, flags.format);
            finalize_batch_outcome(&report, rendered, &flags)
        }
        "evaluate-dir" => {
            if flags.slots_dir.is_none()
                && let Some(pos) = flags.positional.first()
            {
                flags.slots_dir = Some(PathBuf::from(pos));
            }
            let report = evaluate_from_dir_or_audit(&flags)?;
            let rendered = format_batch_report(&report, flags.format);
            finalize_batch_outcome(&report, rendered, &flags)
        }
        "evaluate-audit" => {
            if flags.audit_path.is_none()
                && let Some(pos) = flags.positional.first()
            {
                flags.audit_path = Some(PathBuf::from(pos));
            }
            if flags.audit_path.is_none() {
                return Err(io_err(
                    "MOD_SAVE_POLICY_INVALID_ARGS",
                    "evaluate-audit requires <audit.json|ron> or --audit <path>".to_owned(),
                    flags.format,
                ));
            }
            let report = evaluate_from_dir_or_audit(&flags)?;
            let rendered = format_batch_report(&report, flags.format);
            finalize_batch_outcome(&report, rendered, &flags)
        }
        "quarantine-generate" | "quarantine-manifest" => {
            if flags.slots_dir.is_none()
                && flags.audit_path.is_none()
                && let Some(pos) = flags.positional.first()
            {
                let p = PathBuf::from(pos);
                if p.is_dir() {
                    flags.slots_dir = Some(p);
                } else {
                    flags.audit_path = Some(p);
                }
            }
            let report = evaluate_from_dir_or_audit(&flags)?;
            let rendered = format_quarantine_manifest(&report.quarantine_manifest, flags.format);
            finalize_batch_outcome(&report, rendered, &flags)
        }
        "quarantine-verify" => {
            if flags.manifest_path.is_none()
                && let Some(pos) = flags.positional.first()
            {
                flags.manifest_path = Some(PathBuf::from(pos));
            }
            let manifest_path = flags.manifest_path.as_deref().ok_or_else(|| {
                io_err(
                    "MOD_SAVE_POLICY_INVALID_ARGS",
                    "quarantine-verify requires <manifest.json|ron> or --manifest <path>"
                        .to_owned(),
                    flags.format,
                )
            })?;
            let raw = fs::read_to_string(manifest_path).map_err(|err| {
                io_err(
                    "MOD_SAVE_POLICY_IO_ERROR",
                    format!(
                        "failed to read quarantine manifest '{}': {err}",
                        manifest_path.display()
                    ),
                    flags.format,
                )
            })?;
            let manifest = parse_quarantine_manifest_auto_str(&raw).map_err(|err| {
                io_err(
                    "MOD_SAVE_POLICY_PARSE_ERROR",
                    format!(
                        "failed to parse quarantine manifest '{}': {err}",
                        manifest_path.display()
                    ),
                    flags.format,
                )
            })?;
            let verify_report = verify_quarantine_manifest(&manifest);
            let rendered = format_verify_report(&verify_report, flags.format);
            if let Some(ref out_path) = flags.out_path {
                write_mod_save_policy_atomic_lf(out_path, &rendered)
                    .map_err(|err| io_err("MOD_SAVE_POLICY_IO_ERROR", err, flags.format))?;
            }
            if !verify_report.valid {
                return Err(HubError::ModSavePolicyDegradedOrInvalid {
                    code: POLICY_DIAG_QUARANTINE_MANIFEST_INVALID,
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "summary" => {
            if flags.slots_dir.is_none()
                && flags.audit_path.is_none()
                && let Some(pos) = flags.positional.first()
            {
                let p = PathBuf::from(pos);
                if p.is_dir() {
                    flags.slots_dir = Some(p);
                } else {
                    flags.audit_path = Some(p);
                }
            }
            let report = evaluate_from_dir_or_audit(&flags)?;
            let summary = summarize_batch_policy_report(&report);
            let rendered = format_summary_report(&summary, flags.format);
            finalize_batch_outcome(&report, rendered, &flags)
        }
        other => Err(io_err(
            "MOD_SAVE_POLICY_UNKNOWN_SUBCOMMAND",
            format!("unknown mod-save-policy subcommand '{other}'"),
            flags.format,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mod(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
        ModFingerprintEntry {
            id: id.to_owned(),
            version: version.to_owned(),
            manifest_sha256: [seed; 32],
        }
    }

    fn sample_fp(mods: Vec<ModFingerprintEntry>, vfs_seed: u8) -> ModStackFingerprintRecord {
        ModStackFingerprintRecord {
            schema_version: MOD_FINGERPRINT_SCHEMA_VERSION,
            active_mods: mods,
            vfs_snapshot_blake3: [vfs_seed; 32],
        }
    }

    #[test]
    fn semver_relation_covers_upgrade_downgrade_prerelease_and_build_meta() {
        assert_eq!(
            classify_mod_version_relation("1.0.0", "1.0.0").unwrap(),
            ModVersionRelation::Equal
        );
        assert_eq!(
            classify_mod_version_relation("1.0.0", "1.1.0").unwrap(),
            ModVersionRelation::Upgraded
        );
        assert_eq!(
            classify_mod_version_relation("2.0.0", "1.9.9").unwrap(),
            ModVersionRelation::Downgraded
        );
        assert_eq!(
            classify_mod_version_relation("1.0.0-alpha.1", "1.0.0-alpha.2").unwrap(),
            ModVersionRelation::Upgraded
        );
        assert_eq!(
            classify_mod_version_relation("1.0.0", "1.0.0-rc.1").unwrap(),
            ModVersionRelation::Downgraded
        );
        assert_eq!(
            classify_mod_version_relation("1.0.0+build.1", "1.0.0+build.2").unwrap(),
            ModVersionRelation::BuildMetadataOnly
        );
    }

    #[test]
    fn exact_match_allows_read_write_in_all_modes() {
        let fp = sample_fp(vec![sample_mod("core.a", "1.0.0", 0x11)], 0xAA);
        for mode in [
            ModSavePolicyMode::StrictBlock,
            ModSavePolicyMode::SoftDegradeMissing,
            ModSavePolicyMode::QuarantineReadOnly,
        ] {
            let mut cfg = ModSavePolicyConfig::strict();
            cfg.mode = mode;
            let eval = evaluate_slot_mod_policy("slot_01", Some(&fp), Some(&fp), &cfg).unwrap();
            assert_eq!(eval.decision, ModSaveOpenDecision::AllowReadWrite);
            assert!(eval.writable);
            assert!(!eval.quarantined);
            assert!(eval.hazards.is_empty());
        }
    }

    #[test]
    fn strict_mode_blocks_missing_mod() {
        let saved = sample_fp(
            vec![
                sample_mod("core.a", "1.0.0", 0x11),
                sample_mod("extra.b", "1.0.0", 0x22),
            ],
            0xAA,
        );
        let target = sample_fp(vec![sample_mod("core.a", "1.0.0", 0x11)], 0xBB);
        let eval = evaluate_slot_mod_policy(
            "slot_01",
            Some(&saved),
            Some(&target),
            &ModSavePolicyConfig::strict(),
        )
        .unwrap();
        assert_eq!(eval.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert!(!eval.writable);
        assert!(eval.quarantined);
        assert!(
            eval.diagnostic_codes
                .contains(&POLICY_DIAG_STRICT_BLOCKED.to_owned())
        );
    }

    #[test]
    fn soft_degrade_allows_unprotected_missing_mod_and_blocks_protected_or_downgrade() {
        let saved = sample_fp(
            vec![
                sample_mod("core.a", "1.0.0", 0x11),
                sample_mod("opt.b", "1.0.0", 0x22),
            ],
            0xAA,
        );
        let target = sample_fp(vec![sample_mod("core.a", "1.0.0", 0x11)], 0xBB);

        let cfg = ModSavePolicyConfig::soft_degrade_missing();
        let eval = evaluate_slot_mod_policy("slot_01", Some(&saved), Some(&target), &cfg).unwrap();
        assert_eq!(eval.decision, ModSaveOpenDecision::AllowSoftDegraded);
        assert!(eval.writable);
        assert!(!eval.quarantined);
        assert_eq!(eval.degraded_missing_mods, vec!["opt.b".to_owned()]);

        let mut protected_cfg = ModSavePolicyConfig::soft_degrade_missing();
        protected_cfg.protected_mod_ids.insert("opt.b".to_owned());
        let blocked =
            evaluate_slot_mod_policy("slot_01", Some(&saved), Some(&target), &protected_cfg)
                .unwrap();
        assert_eq!(blocked.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert!(
            blocked
                .diagnostic_codes
                .contains(&POLICY_DIAG_PROTECTED_MOD_MISSING.to_owned())
        );

        let mut capped_cfg = ModSavePolicyConfig::soft_degrade_missing();
        capped_cfg.max_soft_degrade_missing_mods = Some(0);
        let capped =
            evaluate_slot_mod_policy("slot_01", Some(&saved), Some(&target), &capped_cfg).unwrap();
        assert_eq!(capped.decision, ModSaveOpenDecision::BlockAndQuarantine);
        assert!(
            capped
                .diagnostic_codes
                .contains(&POLICY_DIAG_SOFT_DEGRADE_LIMIT_EXCEEDED.to_owned())
        );
    }

    #[test]
    fn quarantine_read_only_mode_marks_entries_read_only_and_verifies_roundtrip() {
        let saved = sample_fp(vec![sample_mod("core.a", "2.0.0", 0x11)], 0xAA);
        let target = sample_fp(vec![sample_mod("core.a", "1.0.0", 0x11)], 0xBB);
        let mut slots = BTreeMap::new();
        slots.insert(
            "slot_ro".to_owned(),
            SlotFingerprintSource::Valid(Some(saved)),
        );
        let report = evaluate_slots_mod_policy(
            &slots,
            Some(&target),
            &ModSavePolicyConfig::quarantine_read_only(),
        )
        .unwrap();
        assert_eq!(report.quarantine_read_only_count, 1);
        assert_eq!(report.blocked_count, 0);
        assert_eq!(report.quarantine_manifest.total_quarantined, 1);
        assert_eq!(report.quarantine_manifest.read_only_openable_count, 1);

        // JSON roundtrip & verify
        let json_str = serialize_quarantine_manifest_to_canonical_json(&report.quarantine_manifest);
        let parsed_json = parse_quarantine_manifest_auto_str(&json_str).unwrap();
        let verify_json = verify_quarantine_manifest(&parsed_json);
        assert!(verify_json.valid, "findings: {:?}", verify_json.findings);

        // RON roundtrip & verify
        let ron_str = serialize_quarantine_manifest_to_canonical_ron(&report.quarantine_manifest);
        let parsed_ron = parse_quarantine_manifest_auto_str(&ron_str).unwrap();
        let verify_ron = verify_quarantine_manifest(&parsed_ron);
        assert!(verify_ron.valid, "findings: {:?}", verify_ron.findings);

        // Tamper detection
        let mut tampered = parsed_ron;
        tampered.hard_blocked_count = 99;
        let verify_tampered = verify_quarantine_manifest(&tampered);
        assert!(!verify_tampered.valid);
        assert!(!verify_tampered.digest_matches);
    }

    #[test]
    fn parse_fingerprint_json_and_ron_auto_matches_stack_digest() {
        let sha_hex = hash_to_hex(&[0x33; 32]);
        let vfs_hex = hash_to_hex(&[0x77; 32]);
        let json_doc = format!(
            "{{\"schema_version\":1,\"active_mods\":[{{\"id\":\"mod.alpha\",\"version\":\"1.2.3\",\"manifest_sha256\":\"{sha_hex}\"}}],\"vfs_snapshot_blake3\":\"{vfs_hex}\"}}"
        );
        let ron_doc = format!(
            "(\n    schema_version: 1,\n    active_mods: [\n        (id: \"mod.alpha\", version: \"1.2.3\", manifest_sha256: \"{sha_hex}\"),\n    ],\n    vfs_snapshot_blake3: \"{vfs_hex}\",\n)\n"
        );
        let fp_json = parse_mod_stack_fingerprint_auto_str(&json_doc).unwrap();
        let fp_ron = parse_mod_stack_fingerprint_auto_str(&ron_doc).unwrap();
        assert_eq!(fp_json, fp_ron);
        assert_eq!(
            fp_json.compute_stack_digest_hex().unwrap(),
            fp_ron.compute_stack_digest_hex().unwrap()
        );
    }
}

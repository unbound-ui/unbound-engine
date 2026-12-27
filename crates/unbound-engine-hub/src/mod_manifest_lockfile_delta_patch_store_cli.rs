//! Mod 清单锁文件增量补丁存储（`ModManifestLockfileDeltaPatchStore`）离线校验、差异比对、合规审计与安全清理 CLI（Spec #293）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与规范序列化；
//! - 与 Persist 层 `mod_manifest_lockfile_delta_patch_store.rs`（PR #599）的数据契约、域分离双层 BLAKE3 摘要、
//!   受保护/固定锁条目（`Protected`/`Pinned`）与 `protected_mod_ids` 预检审计不变量、历史文件命名与差异摘要算法逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap`/`BTreeSet` 字典序输出；
//! - 支持 `inspect` / `verify` / `diff` / `audit` / `prune` 子命令、`text|json|ron` 输出格式与 `--out` 原子落盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::HubError;
use crate::json::ParsedJson;

/// Hub 离线 Mod 清单锁文件增量补丁存储 CLI JSON 输出协议版本。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Mod 清单锁文件增量补丁快照 Schema 版本（与 Persist PR #599 对齐）。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_DIR_NAME: &str =
    "mod_manifest_lockfile_delta_patches";

/// 活跃快照文件名。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_manifest_lockfile_delta_patch.ron";

/// 历史快照子目录名。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏文件隔离区子目录名。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 补丁快照文件扩展名。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";

/// 原子写临时文件后缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 原子替换备份文件后缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 损坏隔离文件后缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认保留历史快照上限。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;

/// 最大允许历史快照保留数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;

/// 默认保留损坏隔离文件上限。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 最大允许损坏隔离文件保留数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单文件最大允许载荷字节数（4 MiB）。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// 单基线最大锁条目数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ENTRIES: usize = 512;

/// 单 Mod 条目最大资产校验条目数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD: usize = 4096;

/// 单 Mod 条目最大依赖声明数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD: usize = 128;

/// 单补丁最大变更条目总数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS: usize = 2048;

/// 单补丁预检审计最大发现条目数。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;

/// 标识最短长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN: usize = 3;

/// 标识最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN: usize = 64;

/// 工作区标识最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;

/// 文本说明最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;

/// 操作人标识最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;

/// 来源 URI 最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN: usize = 512;

/// 审批令牌最短长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;

/// 审批令牌最长长度。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

/// 基线快照域分离 BLAKE3 摘要前缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_baseline.v1\0";

/// 补丁载荷域分离 BLAKE3 摘要前缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.payload.v1\0";

/// 完整补丁快照域分离 BLAKE3 摘要前缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.snapshot.v1\0";

/// 补丁差异域分离 BLAKE3 摘要前缀。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.diff.v1\0";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_ASSET_PATH_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_OUT_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 领域枚举与数据结构（与 Persist PR #599 逐字段对齐）
// ============================================================================

/// Mod 锁文件条目保护级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaLockLevel {
    Advisory,
    Standard,
    Pinned,
    Protected,
}

impl ModManifestLockfileDeltaLockLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "Advisory",
            Self::Standard => "Standard",
            Self::Pinned => "Pinned",
            Self::Protected => "Protected",
        }
    }

    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Advisory => 1,
            Self::Standard => 2,
            Self::Pinned => 3,
            Self::Protected => 4,
        }
    }

    #[must_use]
    pub const fn is_protected_or_pinned(self) -> bool {
        matches!(self, Self::Pinned | Self::Protected)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Advisory" => Ok(Self::Advisory),
            "Standard" => Ok(Self::Standard),
            "Pinned" => Ok(Self::Pinned),
            "Protected" => Ok(Self::Protected),
            other => Err(format!("invalid lock_level: {other:?}")),
        }
    }
}

/// Mod 来源渠道分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaSourceKind {
    OfficialRegistry,
    SignedArchive,
    LocalWorkspace,
    MirrorRegistry,
}

impl ModManifestLockfileDeltaSourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialRegistry => "OfficialRegistry",
            Self::SignedArchive => "SignedArchive",
            Self::LocalWorkspace => "LocalWorkspace",
            Self::MirrorRegistry => "MirrorRegistry",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "OfficialRegistry" => Ok(Self::OfficialRegistry),
            "SignedArchive" => Ok(Self::SignedArchive),
            "LocalWorkspace" => Ok(Self::LocalWorkspace),
            "MirrorRegistry" => Ok(Self::MirrorRegistry),
            other => Err(format!("invalid source_kind: {other:?}")),
        }
    }
}

/// Mod 来源签名状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaSignatureStatus {
    Unsigned,
    TrustedSignature,
    PinnedKeySignature,
    Revoked,
}

impl ModManifestLockfileDeltaSignatureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "Unsigned",
            Self::TrustedSignature => "TrustedSignature",
            Self::PinnedKeySignature => "PinnedKeySignature",
            Self::Revoked => "Revoked",
        }
    }

    #[must_use]
    pub const fn requires_signature_material(self) -> bool {
        matches!(self, Self::TrustedSignature | Self::PinnedKeySignature)
    }

    #[must_use]
    pub const fn is_unsigned_or_revoked(self) -> bool {
        matches!(self, Self::Unsigned | Self::Revoked)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Unsigned" => Ok(Self::Unsigned),
            "TrustedSignature" => Ok(Self::TrustedSignature),
            "PinnedKeySignature" => Ok(Self::PinnedKeySignature),
            "Revoked" => Ok(Self::Revoked),
            other => Err(format!("invalid signature_status: {other:?}")),
        }
    }
}

/// 锁条目增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModManifestLockfileDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("invalid delta op kind: {other:?}")),
        }
    }
}

/// `protected_mod_ids` 集合增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaProtectedModOpKind {
    Add,
    Remove,
}

impl ModManifestLockfileDeltaProtectedModOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("invalid protected_mod op kind: {other:?}")),
        }
    }
}

/// 补丁预检审计结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModManifestLockfileDeltaPreflightVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("invalid preflight verdict: {other:?}")),
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModManifestLockfileDeltaAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("invalid audit severity: {other:?}")),
        }
    }
}

/// 差异条目变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModManifestLockfileDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModManifestLockfileDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// Mod 单个资产校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaAssetChecksum {
    pub byte_len: u64,
    pub content_blake3_hex: String,
}

impl ModManifestLockfileDeltaAssetChecksum {
    pub fn validate(&self) -> Result<(), String> {
        validate_digest_hex("entry.assets.content_blake3_hex", &self.content_blake3_hex)
    }
}

/// Mod 来源与签名证明记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaSourceRecord {
    pub source_kind: ModManifestLockfileDeltaSourceKind,
    pub source_uri: String,
    pub signature_status: ModManifestLockfileDeltaSignatureStatus,
    pub signer_fingerprint_hex: Option<String>,
    pub signature_blake3_hex: Option<String>,
}

impl ModManifestLockfileDeltaSourceRecord {
    pub fn validate(&self) -> Result<(), String> {
        validate_source_uri(&self.source_uri)?;
        if let Some(fp) = &self.signer_fingerprint_hex {
            validate_digest_hex("entry.source.signer_fingerprint_hex", fp)?;
        }
        if let Some(sig) = &self.signature_blake3_hex {
            validate_digest_hex("entry.source.signature_blake3_hex", sig)?;
        }
        if self.signature_status.requires_signature_material()
            && (self.signer_fingerprint_hex.is_none() || self.signature_blake3_hex.is_none())
        {
            return Err(format!(
                "signature_status={} requires both signer_fingerprint_hex and signature_blake3_hex",
                self.signature_status.as_str()
            ));
        }
        Ok(())
    }
}

/// 引擎兼容性约束。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaCompatConstraint {
    pub min_engine_version: String,
    pub max_engine_version: Option<String>,
}

impl ModManifestLockfileDeltaCompatConstraint {
    pub fn validate(&self) -> Result<(), String> {
        let min_v =
            parse_semver_triple("entry.compat.min_engine_version", &self.min_engine_version)?;
        if let Some(max_raw) = &self.max_engine_version {
            let max_v = parse_semver_triple("entry.compat.max_engine_version", max_raw)?;
            if min_v > max_v {
                return Err(format!(
                    "min_engine_version {:?} > max_engine_version {max_raw:?}",
                    self.min_engine_version
                ));
            }
        }
        Ok(())
    }
}

/// Mod 依赖引用记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaDependencyRef {
    pub mod_id: String,
    pub min_version: String,
    pub optional: bool,
}

impl ModManifestLockfileDeltaDependencyRef {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        parse_semver_triple("entry.dependencies.min_version", &self.min_version)?;
        Ok(())
    }
}

/// Mod 锁文件单个条目记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaEntryRecord {
    pub mod_id: String,
    pub version: String,
    pub load_order: u32,
    pub lock_level: ModManifestLockfileDeltaLockLevel,
    pub manifest_blake3_hex: String,
    pub content_blake3_hex: String,
    pub assets: BTreeMap<String, ModManifestLockfileDeltaAssetChecksum>,
    pub source: ModManifestLockfileDeltaSourceRecord,
    pub compat: ModManifestLockfileDeltaCompatConstraint,
    pub dependencies: Vec<ModManifestLockfileDeltaDependencyRef>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModManifestLockfileDeltaEntryRecord {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        parse_semver_triple("entry.version", &self.version)?;
        validate_digest_hex("entry.manifest_blake3_hex", &self.manifest_blake3_hex)?;
        validate_digest_hex("entry.content_blake3_hex", &self.content_blake3_hex)?;
        if self.assets.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD {
            return Err(format!(
                "entry.assets count {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD}",
                self.assets.len()
            ));
        }
        for (asset_path, checksum) in &self.assets {
            validate_asset_virtual_path(asset_path)?;
            checksum.validate()?;
        }
        self.source.validate()?;
        self.compat.validate()?;
        if self.dependencies.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD {
            return Err(format!(
                "entry.dependencies count {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD}",
                self.dependencies.len()
            ));
        }
        let mut seen_deps = BTreeSet::new();
        for dep in &self.dependencies {
            dep.validate()?;
            if dep.mod_id == self.mod_id {
                return Err(format!("entry {:?} cannot depend on itself", self.mod_id));
            }
            if !seen_deps.insert(dep.mod_id.as_str()) {
                return Err(format!(
                    "entry {:?} declares duplicate dependency {:?}",
                    self.mod_id, dep.mod_id
                ));
            }
        }
        validate_tags("entry.tags", &self.tags)?;
        validate_metadata_map("entry.metadata", &self.metadata)?;
        Ok(())
    }
}

/// 引擎版本变更记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaEngineVersionChange {
    pub before: String,
    pub after: String,
}

impl ModManifestLockfileDeltaEngineVersionChange {
    pub fn validate(&self) -> Result<(), String> {
        parse_semver_triple("engine_version_delta.before", &self.before)?;
        parse_semver_triple("engine_version_delta.after", &self.after)?;
        if self.before == self.after {
            return Err(format!(
                "engine_version_delta.before and after must differ (both {:?})",
                self.before
            ));
        }
        Ok(())
    }
}

/// 单个 Mod 锁条目增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaEntryChange {
    pub mod_id: String,
    pub kind: ModManifestLockfileDeltaOpKind,
    pub before: Option<ModManifestLockfileDeltaEntryRecord>,
    pub after: Option<ModManifestLockfileDeltaEntryRecord>,
}

impl ModManifestLockfileDeltaEntryChange {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        match self.kind {
            ModManifestLockfileDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(format!(
                        "entry_deltas {:?}: Add must have before=None",
                        self.mod_id
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(format!(
                        "entry_deltas {:?}: Add must have after=Some",
                        self.mod_id
                    ));
                };
                if after.mod_id != self.mod_id {
                    return Err(format!(
                        "entry_deltas {:?}: after.mod_id {:?} mismatch",
                        self.mod_id, after.mod_id
                    ));
                }
                after.validate()?;
            }
            ModManifestLockfileDeltaOpKind::Update => {
                let (Some(before), Some(after)) = (&self.before, &self.after) else {
                    return Err(format!(
                        "entry_deltas {:?}: Update must have both before and after",
                        self.mod_id
                    ));
                };
                if before.mod_id != self.mod_id || after.mod_id != self.mod_id {
                    return Err(format!(
                        "entry_deltas {:?}: before/after mod_id mismatch",
                        self.mod_id
                    ));
                }
                before.validate()?;
                after.validate()?;
                if before == after {
                    return Err(format!(
                        "entry_deltas {:?}: Update before and after must differ",
                        self.mod_id
                    ));
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                if self.after.is_some() {
                    return Err(format!(
                        "entry_deltas {:?}: Remove must have after=None",
                        self.mod_id
                    ));
                }
                let Some(before) = &self.before else {
                    return Err(format!(
                        "entry_deltas {:?}: Remove must have before=Some",
                        self.mod_id
                    ));
                };
                if before.mod_id != self.mod_id {
                    return Err(format!(
                        "entry_deltas {:?}: before.mod_id {:?} mismatch",
                        self.mod_id, before.mod_id
                    ));
                }
                before.validate()?;
            }
        }
        Ok(())
    }
}

/// 受保护 Mod 集合（`protected_mod_ids`）增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaProtectedModChange {
    pub mod_id: String,
    pub kind: ModManifestLockfileDeltaProtectedModOpKind,
}

impl ModManifestLockfileDeltaProtectedModChange {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)
    }
}

/// 预检审计发现条目（字段顺序与 Persist PR #599 的 `Ord` 派生一致）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModManifestLockfileDeltaAuditFinding {
    pub code: String,
    pub severity: ModManifestLockfileDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModManifestLockfileDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), String> {
        validate_required_text("preflight_audit.finding.code", &self.code, MAX_KV_KEY_LEN)?;
        validate_required_text(
            "preflight_audit.finding.target",
            &self.target,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "preflight_audit.finding.message",
            &self.message,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

/// 补丁预检审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPreflightAudit {
    pub verdict: ModManifestLockfileDeltaPreflightVerdict,
    pub findings: Vec<ModManifestLockfileDeltaAuditFinding>,
}

impl ModManifestLockfileDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.findings.len()
            ));
        }
        for f in &self.findings {
            f.validate()?;
        }
        Ok(())
    }
}

/// 补丁变更统计摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStats {
    pub engine_version_changed: bool,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub total_changes: usize,
}

/// 构建增量补丁快照的参数。
#[derive(Debug, Clone)]
pub struct ModManifestLockfileDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_delta: Option<ModManifestLockfileDeltaEngineVersionChange>,
    pub entry_deltas: BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    pub protected_mod_deltas: BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    pub approval_notes: BTreeMap<String, String>,
}

/// 完整 Mod 清单锁文件增量补丁快照（与 Persist PR #599 逐字节对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_delta: Option<ModManifestLockfileDeltaEngineVersionChange>,
    pub entry_deltas: BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    pub protected_mod_deltas: BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModManifestLockfileDeltaPatchStats,
    pub preflight_audit: ModManifestLockfileDeltaPreflightAudit,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModManifestLockfileDeltaPatchSnapshot {
    /// 根据构建参数组装并计算双层域分离 BLAKE3 摘要。
    pub fn build(params: ModManifestLockfileDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_mod_manifest_lockfile_patch_stats(
            params.engine_version_delta.as_ref(),
            &params.entry_deltas,
            &params.protected_mod_deltas,
        );
        let preflight_audit = compute_mod_manifest_lockfile_preflight_audit(
            params.engine_version_delta.as_ref(),
            &params.entry_deltas,
            &params.protected_mod_deltas,
        );
        let mut snap = Self {
            schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex,
            author: params.author,
            reason: params.reason,
            engine_version_delta: params.engine_version_delta,
            entry_deltas: params.entry_deltas,
            protected_mod_deltas: params.protected_mod_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snap.validate_fields()?;
        let payload_ron = serialize_payload_digest_view_ron(&snap);
        snap.payload_blake3_hex = compute_domain_digest_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            payload_ron.as_bytes(),
        );
        let snapshot_ron = serialize_snapshot_digest_view_ron(&snap);
        snap.content_blake3_hex = compute_domain_digest_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            snapshot_ron.as_bytes(),
        );
        snap.validate()?;
        Ok(snap)
    }

    /// 完整字段、统计、预检与双层 BLAKE3 摘要校验。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_stats = compute_mod_manifest_lockfile_patch_stats(
            self.engine_version_delta.as_ref(),
            &self.entry_deltas,
            &self.protected_mod_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: expected {:?}, got {:?}",
                expected_stats, self.stats
            ));
        }

        let expected_audit = compute_mod_manifest_lockfile_preflight_audit(
            self.engine_version_delta.as_ref(),
            &self.entry_deltas,
            &self.protected_mod_deltas,
        );
        if self.preflight_audit != expected_audit {
            return Err(format!(
                "preflight_audit mismatch: expected verdict={}, findings={}; got verdict={}, findings={}",
                expected_audit.verdict.as_str(),
                expected_audit.findings.len(),
                self.preflight_audit.verdict.as_str(),
                self.preflight_audit.findings.len()
            ));
        }

        let payload_ron = serialize_payload_digest_view_ron(self);
        let expected_payload = compute_domain_digest_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            payload_ron.as_bytes(),
        );
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: expected {expected_payload}, actual {}",
                self.payload_blake3_hex
            ));
        }

        let snapshot_ron = serialize_snapshot_digest_view_ron(self);
        let expected_content = compute_domain_digest_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            snapshot_ron.as_bytes(),
        );
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: expected {expected_content}, actual {}",
                self.content_blake3_hex
            ));
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(String::from("base_revision must be >= 1"));
        }
        if self.target_revision == 0 {
            return Err(String::from("target_revision must be >= 1"));
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_digest_hex("previous_snapshot_blake3_hex", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if let Some(ev) = &self.engine_version_delta {
            ev.validate()?;
        }
        let total_deltas = self.entry_deltas.len()
            + self.protected_mod_deltas.len()
            + usize::from(self.engine_version_delta.is_some());
        if total_deltas > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total_deltas {total_deltas} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        for (key, change) in &self.entry_deltas {
            if key != &change.mod_id {
                return Err(format!(
                    "entry_deltas map key '{key}' does not match change.mod_id '{}'",
                    change.mod_id
                ));
            }
            change.validate()?;
        }
        for (key, change) in &self.protected_mod_deltas {
            if key != &change.mod_id {
                return Err(format!(
                    "protected_mod_deltas map key '{key}' does not match change.mod_id '{}'",
                    change.mod_id
                ));
            }
            change.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    #[must_use]
    pub fn summary(&self) -> ModManifestLockfileDeltaPatchSummary {
        ModManifestLockfileDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            engine_version_changed: self.stats.engine_version_changed,
            total_changes: self.stats.total_changes,
            verdict: self.preflight_audit.verdict,
            finding_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            previous_snapshot_blake3_hex: self.previous_snapshot_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub engine_version_changed: bool,
    pub total_changes: usize,
    pub verdict: ModManifestLockfileDeltaPreflightVerdict,
    pub finding_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
}

/// 补丁差异条目（与 Persist PR #599 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModManifestLockfileDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModManifestLockfileDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

/// 两个增量补丁快照之间的结构化差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModManifestLockfileDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

// ============================================================================
// CLI 选项与报告结构
// ============================================================================

/// 存储文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModManifestLockfileDeltaPatchStoreIntegrityStatus {
    Valid,
    Missing,
    Corrupt,
}

impl ModManifestLockfileDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
        }
    }
}

/// CLI 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModManifestLockfileDeltaPatchStoreOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModManifestLockfileDeltaPatchStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModManifestLockfileDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `inspect` 历史项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreHistoryItem {
    pub sequence: u64,
    pub file_name: String,
    pub status: ModManifestLockfileDeltaPatchStoreIntegrityStatus,
    pub summary: Option<ModManifestLockfileDeltaPatchSummary>,
    pub error: Option<String>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreInspectReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub active_status: ModManifestLockfileDeltaPatchStoreIntegrityStatus,
    pub active_summary: Option<ModManifestLockfileDeltaPatchSummary>,
    pub active_error: Option<String>,
    pub history_items: Vec<ModManifestLockfileDeltaPatchStoreHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub backup_files: Vec<String>,
    pub unexpected_files: Vec<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub require_active: bool,
    pub require_contiguous_sequence: bool,
    pub require_chain: bool,
    pub format: ModManifestLockfileDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `verify` 单文件检查记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreFileCheck {
    pub role: String,
    pub file_name: String,
    pub sequence: Option<u64>,
    pub status: ModManifestLockfileDeltaPatchStoreIntegrityStatus,
    pub patch_id: Option<String>,
    pub payload_blake3_hex: Option<String>,
    pub content_blake3_hex: Option<String>,
    pub error: Option<String>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreVerifyReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub ok: bool,
    pub strict: bool,
    pub require_active: bool,
    pub require_contiguous_sequence: bool,
    pub require_chain: bool,
    pub active_status: ModManifestLockfileDeltaPatchStoreIntegrityStatus,
    pub history_checked: usize,
    pub history_valid: usize,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub backup_files: Vec<String>,
    pub unexpected_files: Vec<String>,
    pub file_checks: Vec<ModManifestLockfileDeltaPatchStoreFileCheck>,
    pub failures: Vec<String>,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from: String,
    pub to: String,
    pub fail_on_change: bool,
    pub fail_on_engine_version_change: bool,
    pub fail_on_protected_entry_downgrade: bool,
    pub fail_on_protected_entry_removal: bool,
    pub fail_on_protected_mod_set_removal: bool,
    pub fail_on_unsigned_or_revoked: bool,
    pub fail_on_blocked: bool,
    pub max_deltas: Option<usize>,
    pub max_findings: Option<usize>,
    pub format: ModManifestLockfileDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreDiffReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub from_spec: String,
    pub to_spec: String,
    pub changed: bool,
    pub policy_ok: bool,
    pub from_summary: ModManifestLockfileDeltaPatchSummary,
    pub to_summary: ModManifestLockfileDeltaPatchSummary,
    pub diff: ModManifestLockfileDeltaPatchDiff,
    pub policy_violations: Vec<String>,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub allow_warning: bool,
    pub allow_blocked: bool,
    pub allow_engine_version_change: bool,
    pub allow_protected_entry_downgrade: bool,
    pub allow_protected_entry_removal: bool,
    pub allow_protected_mod_set_removal: bool,
    pub allow_unsigned_or_revoked: bool,
    pub require_approval_notes: bool,
    pub max_deltas: Option<usize>,
    pub max_findings: Option<usize>,
    pub format: ModManifestLockfileDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `audit` 单快照审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreAuditItem {
    pub role: String,
    pub file_name: String,
    pub sequence: u64,
    pub patch_id: String,
    pub verdict: ModManifestLockfileDeltaPreflightVerdict,
    pub total_changes: usize,
    pub finding_count: usize,
    pub has_engine_version_change: bool,
    pub has_protected_entry_downgrade: bool,
    pub has_protected_entry_removal: bool,
    pub has_protected_mod_set_removal: bool,
    pub has_unsigned_or_revoked: bool,
    pub approval_notes_count: usize,
    pub ok: bool,
    pub violations: Vec<String>,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreAuditReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub ok: bool,
    pub strict: bool,
    pub audited_count: usize,
    pub violation_count: usize,
    pub items: Vec<ModManifestLockfileDeltaPatchStoreAuditItem>,
    pub violations: Vec<String>,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub keep_history: usize,
    pub keep_quarantine: usize,
    pub remove_temp: bool,
    pub remove_backup: bool,
    pub dry_run: bool,
    pub format: ModManifestLockfileDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `prune` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStorePruneReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub dry_run: bool,
    pub keep_history: usize,
    pub keep_quarantine: usize,
    pub active_sequence: Option<u64>,
    pub candidate_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub kept_history_sequences: Vec<u64>,
    pub kept_quarantine_files: Vec<String>,
}

// ============================================================================
// 核心算法与校验工具（与 Persist PR #599 逐字节对齐）
// ============================================================================

/// 格式化历史快照文件名（`seq_00000000000000000001.ron`）。
#[must_use]
pub fn mod_manifest_lockfile_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION}")
}

/// 解析历史快照文件名中的序列号。
#[must_use]
pub fn parse_mod_manifest_lockfile_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let body = file_name.strip_prefix("seq_")?.strip_suffix(".ron")?;
    if body.len() != 20 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = body.parse::<u64>().ok()?;
    (seq > 0).then_some(seq)
}

/// 计算域分离 BLAKE3 摘要（`domain || (len as u64).to_le_bytes() || canonical_bytes`）。
#[must_use]
pub fn compute_mod_manifest_lockfile_domain_digest_hex(
    domain: &[u8],
    canonical_bytes: &[u8],
) -> String {
    compute_domain_digest_hex(domain, canonical_bytes)
}

fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

/// 计算补丁统计摘要（与 Persist PR #599 逐项对齐）。
#[must_use]
pub fn compute_mod_manifest_lockfile_patch_stats(
    engine_version_delta: Option<&ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
) -> ModManifestLockfileDeltaPatchStats {
    let mut entries_added = 0usize;
    let mut entries_updated = 0usize;
    let mut entries_removed = 0usize;
    for change in entry_deltas.values() {
        match change.kind {
            ModManifestLockfileDeltaOpKind::Add => entries_added += 1,
            ModManifestLockfileDeltaOpKind::Update => entries_updated += 1,
            ModManifestLockfileDeltaOpKind::Remove => entries_removed += 1,
        }
    }

    let mut protected_mods_added = 0usize;
    let mut protected_mods_removed = 0usize;
    for change in protected_mod_deltas.values() {
        match change.kind {
            ModManifestLockfileDeltaProtectedModOpKind::Add => protected_mods_added += 1,
            ModManifestLockfileDeltaProtectedModOpKind::Remove => protected_mods_removed += 1,
        }
    }

    let engine_version_changed = engine_version_delta.is_some();
    let total_changes = entries_added
        + entries_updated
        + entries_removed
        + protected_mods_added
        + protected_mods_removed
        + usize::from(engine_version_changed);

    ModManifestLockfileDeltaPatchStats {
        engine_version_changed,
        entries_added,
        entries_updated,
        entries_removed,
        protected_mods_added,
        protected_mods_removed,
        total_changes,
    }
}

/// 计算补丁预检审计结论（与 Persist PR #599 逐条规则对齐）。
#[must_use]
pub fn compute_mod_manifest_lockfile_preflight_audit(
    engine_version_delta: Option<&ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
) -> ModManifestLockfileDeltaPreflightAudit {
    let mut findings = Vec::new();

    if let Some(ev) = engine_version_delta {
        findings.push(ModManifestLockfileDeltaAuditFinding {
            code: String::from("ENGINE_VERSION_CHANGED"),
            severity: ModManifestLockfileDeltaAuditSeverity::Warning,
            target: String::from("engine_version"),
            message: format!("engine_version changed from {} to {}", ev.before, ev.after),
        });
    }

    for (mod_id, change) in entry_deltas {
        match change.kind {
            ModManifestLockfileDeltaOpKind::Update => {
                if let (Some(before), Some(after)) = (&change.before, &change.after)
                    && before.lock_level.is_protected_or_pinned()
                    && after.lock_level.security_rank() < before.lock_level.security_rank()
                {
                    findings.push(ModManifestLockfileDeltaAuditFinding {
                        code: String::from("PROTECTED_ENTRY_DOWNGRADE"),
                        severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                        target: mod_id.clone(),
                        message: format!(
                            "Update downgrades protected/pinned mod {mod_id:?} lock_level ({} -> {})",
                            before.lock_level.as_str(),
                            after.lock_level.as_str()
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                if let Some(before) = &change.before
                    && before.lock_level.is_protected_or_pinned()
                {
                    findings.push(ModManifestLockfileDeltaAuditFinding {
                        code: String::from("PROTECTED_ENTRY_REMOVAL"),
                        severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                        target: mod_id.clone(),
                        message: format!(
                            "Remove targets protected/pinned mod {mod_id:?} (lock_level={})",
                            before.lock_level.as_str()
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Add => {}
        }
    }

    for (mod_id, change) in protected_mod_deltas {
        if change.kind == ModManifestLockfileDeltaProtectedModOpKind::Remove {
            findings.push(ModManifestLockfileDeltaAuditFinding {
                code: String::from("PROTECTED_MOD_SET_REMOVAL"),
                severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                target: mod_id.clone(),
                message: format!("Remove protected_mod_ids entry for {mod_id:?}"),
            });
        }
    }

    findings.sort();
    if findings.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
        findings.truncate(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    }

    let verdict = if findings
        .iter()
        .any(|f| f.severity == ModManifestLockfileDeltaAuditSeverity::Blocked)
    {
        ModManifestLockfileDeltaPreflightVerdict::Blocked
    } else if findings
        .iter()
        .any(|f| f.severity == ModManifestLockfileDeltaAuditSeverity::Warning)
    {
        ModManifestLockfileDeltaPreflightVerdict::Warning
    } else {
        ModManifestLockfileDeltaPreflightVerdict::Approved
    };

    ModManifestLockfileDeltaPreflightAudit { verdict, findings }
}

/// 计算两个补丁快照之间的确定性结构化差异与域分离摘要（与 Persist PR #599 对齐）。
#[must_use]
pub fn compute_mod_manifest_lockfile_delta_patch_diff(
    from: &ModManifestLockfileDeltaPatchSnapshot,
    to: &ModManifestLockfileDeltaPatchSnapshot,
) -> ModManifestLockfileDeltaPatchDiff {
    let mut entries = Vec::new();

    if from.engine_version_delta != to.engine_version_delta {
        let from_summary = from
            .engine_version_delta
            .as_ref()
            .map(|ev| format!("{}->{}", ev.before, ev.after));
        let to_summary = to
            .engine_version_delta
            .as_ref()
            .map(|ev| format!("{}->{}", ev.before, ev.after));
        let kind = match (&from_summary, &to_summary) {
            (None, Some(_)) => ModManifestLockfileDeltaPatchDiffKind::Added,
            (Some(_), None) => ModManifestLockfileDeltaPatchDiffKind::Removed,
            _ => ModManifestLockfileDeltaPatchDiffKind::Modified,
        };
        entries.push(ModManifestLockfileDeltaPatchDiffEntry {
            scope: String::from("engine_version_delta"),
            key: String::from("engine_version"),
            kind,
            from_summary,
            to_summary,
        });
    }

    let mut all_entries = BTreeSet::new();
    for k in from.entry_deltas.keys() {
        all_entries.insert(k.clone());
    }
    for k in to.entry_deltas.keys() {
        all_entries.insert(k.clone());
    }
    for key in all_entries {
        match (from.entry_deltas.get(&key), to.entry_deltas.get(&key)) {
            (None, Some(after)) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("entry_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("entry_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                    scope: String::from("entry_delta"),
                    key,
                    kind: ModManifestLockfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_protected = BTreeSet::new();
    for k in from.protected_mod_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for k in to.protected_mod_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for key in all_protected {
        match (
            from.protected_mod_deltas.get(&key),
            to.protected_mod_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                    scope: String::from("protected_mod_delta"),
                    key,
                    kind: ModManifestLockfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    let encoded = serialize_diff_hash_view_ron(
        from.sequence,
        to.sequence,
        &from.patch_id,
        &to.patch_id,
        &entries,
    );
    let diff_blake3_hex = compute_domain_digest_hex(
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    ModManifestLockfileDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex,
    }
}

/// 将已校验快照以规范 LF RON 格式原子写入存储目录（同时写入 `active` 与 `history/seq_...ron`）。
pub fn save_mod_manifest_lockfile_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModManifestLockfileDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let encoded = serialize_mod_manifest_lockfile_snapshot_to_canonical_ron(snapshot);
    if encoded.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "encoded snapshot size {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            encoded.len()
        ));
    }
    let history_dir = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|err| format!("create store history dir failed: {err}"))?;
    let active_path = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let history_path = history_dir.join(mod_manifest_lockfile_delta_patch_history_file_name(
        snapshot.sequence,
    ));
    atomic_write_text(&history_path, &encoded)?;
    atomic_write_text(&active_path, &encoded)?;
    Ok(())
}

// ============================================================================
// 基础字段校验
// ============================================================================

fn validate_patch_id(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "patch_id length {} must be within {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN}..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN}",
            bytes.len()
        ));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(String::from(
            "patch_id must start with an ASCII alphanumeric character",
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(String::from(
            "patch_id may only contain ASCII [A-Za-z0-9-_.]",
        ));
    }
    Ok(())
}

fn validate_workspace_id(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN {
        return Err(format!(
            "workspace_id length {} must be within 1..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}",
            bytes.len()
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(String::from("workspace_id contains disallowed characters"));
    }
    if value.contains("..") || value.starts_with('/') || value.ends_with('/') {
        return Err(String::from(
            "workspace_id must not contain '..' or leading/trailing '/'",
        ));
    }
    Ok(())
}

fn validate_mod_id(id: &str) -> Result<(), String> {
    if id.len() < 3 || id.len() > 64 {
        return Err(format!("invalid mod_id {id:?}: length must be 3..=64"));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(format!(
            "invalid mod_id {id:?}: must start with lowercase ASCII letter"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid mod_id {id:?}: contains disallowed characters"
        ));
    }
    if id.contains("..") || id.ends_with('.') || id.ends_with('-') || id.ends_with('_') {
        return Err(format!(
            "invalid mod_id {id:?}: disallowed trailing separator or '..'"
        ));
    }
    Ok(())
}

fn validate_mod_version(version: &str) -> Result<(), String> {
    if version.is_empty() || version.len() > 64 {
        return Err(format!(
            "invalid version {version:?}: length must be 1..=64"
        ));
    }
    let (without_build, build) = match version.split_once('+') {
        Some((l, r)) => (l, Some(r)),
        None => (version, None),
    };
    let (core, pre) = match without_build.split_once('-') {
        Some((l, r)) => (l, Some(r)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return Err(format!("invalid version {version:?}: missing major"));
    };
    let Some(minor) = parts.next() else {
        return Err(format!("invalid version {version:?}: missing minor"));
    };
    let Some(patch) = parts.next() else {
        return Err(format!("invalid version {version:?}: missing patch"));
    };
    if parts.next().is_some() {
        return Err(format!(
            "invalid version {version:?}: extra numeric segment"
        ));
    }
    for seg in [major, minor, patch] {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid version {version:?}: non-numeric core"));
        }
        if seg.len() > 1 && seg.starts_with('0') {
            return Err(format!("invalid version {version:?}: leading zero"));
        }
        if seg.parse::<u32>().is_err() {
            return Err(format!("invalid version {version:?}: integer overflow"));
        }
    }
    if let Some(p) = pre {
        validate_semver_suffix(version, p, "pre-release")?;
    }
    if let Some(b) = build {
        validate_semver_suffix(version, b, "build metadata")?;
    }
    Ok(())
}

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> Result<(), String> {
    if suffix.is_empty() {
        return Err(format!("invalid version {version:?}: empty {label}"));
    }
    for seg in suffix.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!("invalid version {version:?}: bad {label} segment"));
        }
    }
    Ok(())
}

fn parse_semver_triple(field: &str, raw: &str) -> Result<(u32, u32, u32), String> {
    validate_mod_version(raw).map_err(|err| format!("{field}: {err}"))?;
    let core = raw.split(['-', '+']).next().unwrap_or(raw);
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("{field}: invalid major in {raw:?}"))?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("{field}: invalid minor in {raw:?}"))?;
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or_else(|| format!("{field}: invalid patch in {raw:?}"))?;
    Ok((major, minor, patch))
}

fn validate_asset_virtual_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_ASSET_PATH_LEN {
        return Err(format!(
            "entry.assets path {path:?} length must be within 1..={MAX_ASSET_PATH_LEN}"
        ));
    }
    if path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.contains('\0')
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!(
            "entry.assets path {path:?} is not a clean relative path"
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "entry.assets path {path:?} contains invalid segment {seg:?}"
            ));
        }
    }
    Ok(())
}

fn validate_source_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty()
        || uri.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN
        || uri.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(format!(
            "entry.source.source_uri must be 1..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN} non-whitespace, non-control characters"
        ));
    }
    Ok(())
}

fn validate_required_text(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field}: must not be empty"));
    }
    if value.len() > max_len {
        return Err(format!(
            "{field}: length {} exceeds max {max_len}",
            value.len()
        ));
    }
    if value.trim() != value || value.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "{field}: must not have leading/trailing whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_tags(field: &str, tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field}: count {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || tag.trim() != tag
            || tag.bytes().any(|b| b.is_ascii_control())
        {
            return Err(format!("{field}: invalid tag {tag:?}"));
        }
    }
    Ok(())
}

fn validate_metadata_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field}: count {} exceeds max {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.bytes().any(|b| b.is_ascii_control())
        {
            return Err(format!("{field}: invalid key {key:?}"));
        }
        if value.len() > MAX_KV_VALUE_LEN || value.bytes().any(|b| b.is_ascii_control()) {
            return Err(format!("{field}: invalid value for key {key:?}"));
        }
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{field}: must be {DIGEST_HEX_LEN} lowercase hex chars, got {value:?}"
        ))
    }
}

// ============================================================================
// 规范 LF RON 序列化（与 Persist PR #599 `canonical_pretty_config()` 逐字节对齐）
// ============================================================================

/// 将补丁快照序列化为规范 LF RON 文本（含末尾 `\n`）。
#[must_use]
pub fn serialize_mod_manifest_lockfile_snapshot_to_canonical_ron(
    snap: &ModManifestLockfileDeltaPatchSnapshot,
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("(\n");
    write_snapshot_digest_view_fields(&mut out, snap);
    let _ = writeln!(
        out,
        "    content_blake3_hex: {},",
        escape_ron_str(&snap.content_blake3_hex)
    );
    out.push_str(")\n");
    out
}

fn serialize_payload_digest_view_ron(snap: &ModManifestLockfileDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(
        out,
        "    workspace_id: {},",
        escape_ron_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: {},",
        escape_ron_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: {},",
        escape_ron_str(&snap.target_snapshot_blake3_hex)
    );
    write_ron_opt_engine_version_delta_field(&mut out, 1, snap.engine_version_delta.as_ref());
    write_ron_entry_deltas_field(&mut out, 1, &snap.entry_deltas);
    write_ron_protected_mod_deltas_field(&mut out, 1, &snap.protected_mod_deltas);
    out.push(')');
    out
}

fn serialize_snapshot_digest_view_ron(snap: &ModManifestLockfileDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("(\n");
    write_snapshot_digest_view_fields(&mut out, snap);
    out.push(')');
    out
}

fn write_snapshot_digest_view_fields(
    out: &mut String,
    snap: &ModManifestLockfileDeltaPatchSnapshot,
) {
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: {},", escape_ron_str(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(
        out,
        "    workspace_id: {},",
        escape_ron_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: {},",
        escape_ron_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: {},",
        escape_ron_str(&snap.target_snapshot_blake3_hex)
    );
    write_ron_opt_str_field(
        out,
        1,
        "previous_snapshot_blake3_hex",
        snap.previous_snapshot_blake3_hex.as_deref(),
    );
    let _ = writeln!(out, "    author: {},", escape_ron_str(&snap.author));
    let _ = writeln!(out, "    reason: {},", escape_ron_str(&snap.reason));
    write_ron_opt_engine_version_delta_field(out, 1, snap.engine_version_delta.as_ref());
    write_ron_entry_deltas_field(out, 1, &snap.entry_deltas);
    write_ron_protected_mod_deltas_field(out, 1, &snap.protected_mod_deltas);
    write_ron_string_map_field(out, 1, "approval_notes", &snap.approval_notes);
    write_ron_stats_field(out, 1, &snap.stats);
    write_ron_preflight_audit_field(out, 1, &snap.preflight_audit);
    let _ = writeln!(
        out,
        "    payload_blake3_hex: {},",
        escape_ron_str(&snap.payload_blake3_hex)
    );
}

fn serialize_diff_hash_view_ron(
    from_sequence: u64,
    to_sequence: u64,
    from_patch_id: &str,
    to_patch_id: &str,
    entries: &[ModManifestLockfileDeltaPatchDiffEntry],
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("(\n");
    let _ = writeln!(out, "    from_sequence: {from_sequence},");
    let _ = writeln!(out, "    to_sequence: {to_sequence},");
    let _ = writeln!(out, "    from_patch_id: {},", escape_ron_str(from_patch_id));
    let _ = writeln!(out, "    to_patch_id: {},", escape_ron_str(to_patch_id));
    if entries.is_empty() {
        out.push_str("    entries: [],\n");
    } else {
        out.push_str("    entries: [\n");
        for entry in entries {
            out.push_str("        (\n");
            let _ = writeln!(out, "            scope: {},", escape_ron_str(&entry.scope));
            let _ = writeln!(out, "            key: {},", escape_ron_str(&entry.key));
            let _ = writeln!(out, "            kind: {},", entry.kind.as_str());
            write_ron_opt_str_field(&mut out, 3, "from_summary", entry.from_summary.as_deref());
            write_ron_opt_str_field(&mut out, 3, "to_summary", entry.to_summary.as_deref());
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }
    out.push(')');
    out
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn write_ron_opt_str_field(out: &mut String, indent: usize, field: &str, value: Option<&str>) {
    push_indent(out, indent);
    match value {
        Some(v) => {
            let _ = writeln!(out, "{field}: Some({}),", escape_ron_str(v));
        }
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
    }
}

fn write_ron_opt_engine_version_delta_field(
    out: &mut String,
    indent: usize,
    value: Option<&ModManifestLockfileDeltaEngineVersionChange>,
) {
    push_indent(out, indent);
    match value {
        None => out.push_str("engine_version_delta: None,\n"),
        Some(ev) => {
            out.push_str("engine_version_delta: Some((\n");
            push_indent(out, indent + 1);
            let _ = writeln!(out, "before: {},", escape_ron_str(&ev.before));
            push_indent(out, indent + 1);
            let _ = writeln!(out, "after: {},", escape_ron_str(&ev.after));
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_string_set_field(
    out: &mut String,
    indent: usize,
    field: &str,
    items: &BTreeSet<String>,
) {
    push_indent(out, indent);
    if items.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in items {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{},", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn write_ron_string_map_field(
    out: &mut String,
    indent: usize,
    field: &str,
    map: &BTreeMap<String, String>,
) {
    push_indent(out, indent);
    if map.is_empty() {
        let _ = writeln!(out, "{field}: {{}},");
    } else {
        let _ = writeln!(out, "{field}: {{");
        for (k, v) in map {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{}: {},", escape_ron_str(k), escape_ron_str(v));
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_assets_field(
    out: &mut String,
    indent: usize,
    assets: &BTreeMap<String, ModManifestLockfileDeltaAssetChecksum>,
) {
    push_indent(out, indent);
    if assets.is_empty() {
        out.push_str("assets: {},\n");
    } else {
        out.push_str("assets: {\n");
        for (path, checksum) in assets {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{}: (", escape_ron_str(path));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "byte_len: {},", checksum.byte_len);
            push_indent(out, indent + 2);
            let _ = writeln!(
                out,
                "content_blake3_hex: {},",
                escape_ron_str(&checksum.content_blake3_hex)
            );
            push_indent(out, indent + 1);
            out.push_str("),\n");
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_source_field(
    out: &mut String,
    indent: usize,
    source: &ModManifestLockfileDeltaSourceRecord,
) {
    push_indent(out, indent);
    out.push_str("source: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(out, "source_kind: {},", source.source_kind.as_str());
    push_indent(out, indent + 1);
    let _ = writeln!(out, "source_uri: {},", escape_ron_str(&source.source_uri));
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "signature_status: {},",
        source.signature_status.as_str()
    );
    write_ron_opt_str_field(
        out,
        indent + 1,
        "signer_fingerprint_hex",
        source.signer_fingerprint_hex.as_deref(),
    );
    write_ron_opt_str_field(
        out,
        indent + 1,
        "signature_blake3_hex",
        source.signature_blake3_hex.as_deref(),
    );
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_ron_compat_field(
    out: &mut String,
    indent: usize,
    compat: &ModManifestLockfileDeltaCompatConstraint,
) {
    push_indent(out, indent);
    out.push_str("compat: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "min_engine_version: {},",
        escape_ron_str(&compat.min_engine_version)
    );
    write_ron_opt_str_field(
        out,
        indent + 1,
        "max_engine_version",
        compat.max_engine_version.as_deref(),
    );
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_ron_dependencies_field(
    out: &mut String,
    indent: usize,
    deps: &[ModManifestLockfileDeltaDependencyRef],
) {
    push_indent(out, indent);
    if deps.is_empty() {
        out.push_str("dependencies: [],\n");
    } else {
        out.push_str("dependencies: [\n");
        for dep in deps {
            push_indent(out, indent + 1);
            out.push_str("(\n");
            push_indent(out, indent + 2);
            let _ = writeln!(out, "mod_id: {},", escape_ron_str(&dep.mod_id));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "min_version: {},", escape_ron_str(&dep.min_version));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "optional: {},", dep.optional);
            push_indent(out, indent + 1);
            out.push_str("),\n");
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn write_ron_entry_record_body(
    out: &mut String,
    indent: usize,
    rec: &ModManifestLockfileDeltaEntryRecord,
) {
    push_indent(out, indent);
    let _ = writeln!(out, "mod_id: {},", escape_ron_str(&rec.mod_id));
    push_indent(out, indent);
    let _ = writeln!(out, "version: {},", escape_ron_str(&rec.version));
    push_indent(out, indent);
    let _ = writeln!(out, "load_order: {},", rec.load_order);
    push_indent(out, indent);
    let _ = writeln!(out, "lock_level: {},", rec.lock_level.as_str());
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "manifest_blake3_hex: {},",
        escape_ron_str(&rec.manifest_blake3_hex)
    );
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        escape_ron_str(&rec.content_blake3_hex)
    );
    write_ron_assets_field(out, indent, &rec.assets);
    write_ron_source_field(out, indent, &rec.source);
    write_ron_compat_field(out, indent, &rec.compat);
    write_ron_dependencies_field(out, indent, &rec.dependencies);
    write_ron_string_set_field(out, indent, "tags", &rec.tags);
    write_ron_string_map_field(out, indent, "metadata", &rec.metadata);
}

fn write_ron_opt_entry_record_field(
    out: &mut String,
    indent: usize,
    field: &str,
    rec: Option<&ModManifestLockfileDeltaEntryRecord>,
) {
    push_indent(out, indent);
    match rec {
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
        Some(r) => {
            let _ = writeln!(out, "{field}: Some((");
            write_ron_entry_record_body(out, indent + 1, r);
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_entry_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("entry_deltas: {},\n");
    } else {
        out.push_str("entry_deltas: {\n");
        for (key, change) in deltas {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{}: (", escape_ron_str(key));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "mod_id: {},", escape_ron_str(&change.mod_id));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "kind: {},", change.kind.as_str());
            write_ron_opt_entry_record_field(out, indent + 2, "before", change.before.as_ref());
            write_ron_opt_entry_record_field(out, indent + 2, "after", change.after.as_ref());
            push_indent(out, indent + 1);
            out.push_str("),\n");
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_protected_mod_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("protected_mod_deltas: {},\n");
    } else {
        out.push_str("protected_mod_deltas: {\n");
        for (key, change) in deltas {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{}: (", escape_ron_str(key));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "mod_id: {},", escape_ron_str(&change.mod_id));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "kind: {},", change.kind.as_str());
            push_indent(out, indent + 1);
            out.push_str("),\n");
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_stats_field(
    out: &mut String,
    indent: usize,
    stats: &ModManifestLockfileDeltaPatchStats,
) {
    push_indent(out, indent);
    out.push_str("stats: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "engine_version_changed: {},",
        stats.engine_version_changed
    );
    push_indent(out, indent + 1);
    let _ = writeln!(out, "entries_added: {},", stats.entries_added);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "entries_updated: {},", stats.entries_updated);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "entries_removed: {},", stats.entries_removed);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "protected_mods_added: {},", stats.protected_mods_added);
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "protected_mods_removed: {},",
        stats.protected_mods_removed
    );
    push_indent(out, indent + 1);
    let _ = writeln!(out, "total_changes: {},", stats.total_changes);
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_ron_preflight_audit_field(
    out: &mut String,
    indent: usize,
    audit: &ModManifestLockfileDeltaPreflightAudit,
) {
    push_indent(out, indent);
    out.push_str("preflight_audit: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(out, "verdict: {},", audit.verdict.as_str());
    push_indent(out, indent + 1);
    if audit.findings.is_empty() {
        out.push_str("findings: [],\n");
    } else {
        out.push_str("findings: [\n");
        for finding in &audit.findings {
            push_indent(out, indent + 2);
            out.push_str("(\n");
            push_indent(out, indent + 3);
            let _ = writeln!(out, "code: {},", escape_ron_str(&finding.code));
            push_indent(out, indent + 3);
            let _ = writeln!(out, "severity: {},", finding.severity.as_str());
            push_indent(out, indent + 3);
            let _ = writeln!(out, "target: {},", escape_ron_str(&finding.target));
            push_indent(out, indent + 3);
            let _ = writeln!(out, "message: {},", escape_ron_str(&finding.message));
            push_indent(out, indent + 2);
            out.push_str("),\n");
        }
        push_indent(out, indent + 1);
        out.push_str("],\n");
    }
    push_indent(out, indent);
    out.push_str("),\n");
}

fn escape_ron_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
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
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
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
    out
}

// ============================================================================
// 手写确定性 JSON 序列化
// ============================================================================

/// 将补丁快照序列化为确定性紧凑 JSON。
#[must_use]
pub fn serialize_mod_manifest_lockfile_snapshot_to_canonical_json(
    snap: &ModManifestLockfileDeltaPatchSnapshot,
) -> String {
    let mut out = String::with_capacity(2048);
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"patch_id\":{},\"sequence\":{},\"workspace_id\":{},\"base_revision\":{},\"target_revision\":{},\"base_snapshot_blake3_hex\":{},\"target_snapshot_blake3_hex\":{},\"previous_snapshot_blake3_hex\":",
        snap.schema_version,
        escape_json(&snap.patch_id),
        snap.sequence,
        escape_json(&snap.workspace_id),
        snap.base_revision,
        snap.target_revision,
        escape_json(&snap.base_snapshot_blake3_hex),
        escape_json(&snap.target_snapshot_blake3_hex),
    );
    write_json_opt_str(&mut out, snap.previous_snapshot_blake3_hex.as_deref());
    let _ = write!(
        out,
        ",\"author\":{},\"reason\":{},\"engine_version_delta\":",
        escape_json(&snap.author),
        escape_json(&snap.reason),
    );
    match &snap.engine_version_delta {
        None => out.push_str("null"),
        Some(ev) => {
            let _ = write!(
                out,
                "{{\"before\":{},\"after\":{}}}",
                escape_json(&ev.before),
                escape_json(&ev.after),
            );
        }
    }
    out.push_str(",\"entry_deltas\":{");
    for (idx, (k, change)) in snap.entry_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:", escape_json(k));
        write_json_entry_change(&mut out, change);
    }
    out.push_str("},\"protected_mod_deltas\":{");
    for (idx, (k, change)) in snap.protected_mod_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{}:{{\"mod_id\":{},\"kind\":{}}}",
            escape_json(k),
            escape_json(&change.mod_id),
            escape_json(change.kind.as_str()),
        );
    }
    out.push_str("},\"approval_notes\":");
    write_json_string_map(&mut out, &snap.approval_notes);
    out.push_str(",\"stats\":");
    write_json_stats(&mut out, &snap.stats);
    out.push_str(",\"preflight_audit\":");
    write_json_preflight_audit(&mut out, &snap.preflight_audit);
    let _ = write!(
        out,
        ",\"payload_blake3_hex\":{},\"content_blake3_hex\":{}}}",
        escape_json(&snap.payload_blake3_hex),
        escape_json(&snap.content_blake3_hex),
    );
    out
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => out.push_str(&escape_json(v)),
        None => out.push_str("null"),
    }
}

fn write_json_string_list<'a, I: IntoIterator<Item = &'a String>>(out: &mut String, items: I) {
    out.push('[');
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_json(item));
    }
    out.push(']');
}

fn write_json_string_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", escape_json(k), escape_json(v));
    }
    out.push('}');
}

fn write_json_entry_record(out: &mut String, rec: &ModManifestLockfileDeltaEntryRecord) {
    let _ = write!(
        out,
        "{{\"mod_id\":{},\"version\":{},\"load_order\":{},\"lock_level\":{},\"manifest_blake3_hex\":{},\"content_blake3_hex\":{},\"assets\":{{",
        escape_json(&rec.mod_id),
        escape_json(&rec.version),
        rec.load_order,
        escape_json(rec.lock_level.as_str()),
        escape_json(&rec.manifest_blake3_hex),
        escape_json(&rec.content_blake3_hex),
    );
    for (idx, (path, checksum)) in rec.assets.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{}:{{\"byte_len\":{},\"content_blake3_hex\":{}}}",
            escape_json(path),
            checksum.byte_len,
            escape_json(&checksum.content_blake3_hex),
        );
    }
    let _ = write!(
        out,
        "}},\"source\":{{\"source_kind\":{},\"source_uri\":{},\"signature_status\":{},\"signer_fingerprint_hex\":",
        escape_json(rec.source.source_kind.as_str()),
        escape_json(&rec.source.source_uri),
        escape_json(rec.source.signature_status.as_str()),
    );
    write_json_opt_str(out, rec.source.signer_fingerprint_hex.as_deref());
    out.push_str(",\"signature_blake3_hex\":");
    write_json_opt_str(out, rec.source.signature_blake3_hex.as_deref());
    let _ = write!(
        out,
        "}},\"compat\":{{\"min_engine_version\":{},\"max_engine_version\":",
        escape_json(&rec.compat.min_engine_version),
    );
    write_json_opt_str(out, rec.compat.max_engine_version.as_deref());
    out.push_str("},\"dependencies\":[");
    for (idx, dep) in rec.dependencies.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"mod_id\":{},\"min_version\":{},\"optional\":{}}}",
            escape_json(&dep.mod_id),
            escape_json(&dep.min_version),
            dep.optional,
        );
    }
    out.push_str("],\"tags\":");
    write_json_string_list(out, &rec.tags);
    out.push_str(",\"metadata\":");
    write_json_string_map(out, &rec.metadata);
    out.push('}');
}

fn write_json_entry_change(out: &mut String, change: &ModManifestLockfileDeltaEntryChange) {
    let _ = write!(
        out,
        "{{\"mod_id\":{},\"kind\":{},\"before\":",
        escape_json(&change.mod_id),
        escape_json(change.kind.as_str()),
    );
    match &change.before {
        Some(b) => write_json_entry_record(out, b),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &change.after {
        Some(a) => write_json_entry_record(out, a),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_json_stats(out: &mut String, stats: &ModManifestLockfileDeltaPatchStats) {
    let _ = write!(
        out,
        "{{\"engine_version_changed\":{},\"entries_added\":{},\"entries_updated\":{},\"entries_removed\":{},\"protected_mods_added\":{},\"protected_mods_removed\":{},\"total_changes\":{}}}",
        stats.engine_version_changed,
        stats.entries_added,
        stats.entries_updated,
        stats.entries_removed,
        stats.protected_mods_added,
        stats.protected_mods_removed,
        stats.total_changes,
    );
}

fn write_json_preflight_audit(out: &mut String, audit: &ModManifestLockfileDeltaPreflightAudit) {
    let _ = write!(
        out,
        "{{\"verdict\":{},\"findings\":[",
        escape_json(audit.verdict.as_str())
    );
    for (idx, f) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"code\":{},\"severity\":{},\"target\":{},\"message\":{}}}",
            escape_json(&f.code),
            escape_json(f.severity.as_str()),
            escape_json(&f.target),
            escape_json(&f.message),
        );
    }
    out.push_str("]}");
}

// ============================================================================
// 严格离线 RON 解析器（零新依赖，防深层嵌套与尾随垃圾）
// ============================================================================

enum RonVal {
    Bool(bool),
    Int(u64),
    Str(String),
    Ident(String),
    None,
    Some(Box<Self>),
    Seq(Vec<Self>),
    Map(BTreeMap<String, Self>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(String::from("unterminated RON block comment"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn enter_nesting(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded max {MAX_RON_NESTING_DEPTH}"
            ));
        }
        Ok(())
    }

    fn exit_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        let b = self
            .peek()
            .ok_or_else(|| String::from("unexpected EOF in RON"))?;
        match b {
            b'"' => self.parse_string().map(RonVal::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_seq(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_uint().map(RonVal::Int),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonVal::Bool(true)),
                    "false" => Ok(RonVal::Bool(false)),
                    "None" => Ok(RonVal::None),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(String::from("expected '(' after Some"));
                        }
                        self.pos += 1;
                        self.enter_nesting()?;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() != Some(b')') {
                            return Err(String::from("expected ')' after Some(...)"));
                        }
                        self.pos += 1;
                        self.exit_nesting();
                        Ok(RonVal::Some(Box::new(inner)))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonVal::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} at RON offset {}",
                self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at RON offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| String::from("unterminated RON string escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|_| String::from("invalid utf-8 in \\u escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex {hex:?} in \\u escape"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                        out.push(ch);
                    }
                    other => return Err(format!("unsupported RON escape \\{}", other as char)),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid utf-8 in RON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in RON integer"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|err| format!("invalid RON u64 {raw:?}: {err}"))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in RON identifier"))?;
        Ok(s.to_owned())
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'(') {
            return Err(format!("expected '(' at RON offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_nesting()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after field {key:?}"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field {key:?}"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Struct(fields));
            }
            return Err(format!(
                "expected ',' or ')' in RON struct at offset {}",
                self.pos
            ));
        }
    }

    fn parse_seq(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'[') {
            return Err(format!("expected '[' at RON offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_nesting()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Seq(items));
            }
            return Err(format!(
                "expected ',' or ']' in RON seq at offset {}",
                self.pos
            ));
        }
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'{') {
            return Err(format!("expected '{{' at RON offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_nesting()?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after RON map key {key:?}"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key {key:?}"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Map(map));
            }
            return Err(format!(
                "expected ',' or '}}' in RON map at offset {}",
                self.pos
            ));
        }
    }
}

/// 从 RON 文本解析并完整校验 Mod 清单锁文件增量补丁快照。
pub fn parse_mod_manifest_lockfile_snapshot_from_ron(
    input: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, String> {
    if input.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload size {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing RON tokens at offset {}",
            parser.pos
        ));
    }
    let snap = decode_snapshot_from_ron(&root)?;
    snap.validate()?;
    Ok(snap)
}

fn ron_expect_struct<'a>(
    val: &'a RonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonVal>, String> {
    match val {
        RonVal::Struct(map) => Ok(map),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_reject_unknown_fields(
    map: &BTreeMap<String, RonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown RON field {k:?}"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonVal>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonVal, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required RON field {field:?}"))
}

fn ron_as_str<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON string")),
    }
}

fn ron_as_ident<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON enum variant ident")),
    }
}

fn ron_as_u64(val: &RonVal, ctx: &str) -> Result<u64, String> {
    match val {
        RonVal::Int(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected RON integer")),
    }
}

fn ron_as_usize(val: &RonVal, ctx: &str) -> Result<usize, String> {
    let n = ron_as_u64(val, ctx)?;
    usize::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows usize"))
}

fn ron_as_u32(val: &RonVal, ctx: &str) -> Result<u32, String> {
    let n = ron_as_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows u32"))
}

fn ron_as_bool(val: &RonVal, ctx: &str) -> Result<bool, String> {
    match val {
        RonVal::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected RON bool")),
    }
}

fn ron_as_opt_str(val: &RonVal, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_as_str(inner, ctx)?.to_owned())),
        _ => Err(format!("{ctx}: expected RON Option<String>")),
    }
}

fn ron_as_string_set(val: &RonVal, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonVal::Seq(items) = val else {
        return Err(format!("{ctx}: expected RON sequence"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_as_str(item, ctx)?.to_owned());
    }
    Ok(set)
}

fn ron_as_string_map(val: &RonVal, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonVal::Map(map) = val else {
        return Err(format!("{ctx}: expected RON map"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), ron_as_str(v, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_entry_record_ron(val: &RonVal) -> Result<ModManifestLockfileDeltaEntryRecord, String> {
    let m = ron_expect_struct(val, "entry_record")?;
    ron_reject_unknown_fields(
        m,
        &[
            "mod_id",
            "version",
            "load_order",
            "lock_level",
            "manifest_blake3_hex",
            "content_blake3_hex",
            "assets",
            "source",
            "compat",
            "dependencies",
            "tags",
            "metadata",
        ],
        "entry_record",
    )?;
    let RonVal::Map(assets_raw) = ron_req(m, "assets", "entry_record")? else {
        return Err(String::from("entry_record.assets: expected RON map"));
    };
    let mut assets = BTreeMap::new();
    for (path, v) in assets_raw {
        let am = ron_expect_struct(v, "entry_record.assets")?;
        ron_reject_unknown_fields(
            am,
            &["byte_len", "content_blake3_hex"],
            "entry_record.assets",
        )?;
        assets.insert(
            path.clone(),
            ModManifestLockfileDeltaAssetChecksum {
                byte_len: ron_as_u64(
                    ron_req(am, "byte_len", "entry_record.assets")?,
                    "entry_record.assets.byte_len",
                )?,
                content_blake3_hex: ron_as_str(
                    ron_req(am, "content_blake3_hex", "entry_record.assets")?,
                    "entry_record.assets.content_blake3_hex",
                )?
                .to_owned(),
            },
        );
    }

    let sm = ron_expect_struct(ron_req(m, "source", "entry_record")?, "entry_record.source")?;
    ron_reject_unknown_fields(
        sm,
        &[
            "source_kind",
            "source_uri",
            "signature_status",
            "signer_fingerprint_hex",
            "signature_blake3_hex",
        ],
        "entry_record.source",
    )?;
    let source = ModManifestLockfileDeltaSourceRecord {
        source_kind: ModManifestLockfileDeltaSourceKind::parse(ron_as_ident(
            ron_req(sm, "source_kind", "entry_record.source")?,
            "entry_record.source.source_kind",
        )?)?,
        source_uri: ron_as_str(
            ron_req(sm, "source_uri", "entry_record.source")?,
            "entry_record.source.source_uri",
        )?
        .to_owned(),
        signature_status: ModManifestLockfileDeltaSignatureStatus::parse(ron_as_ident(
            ron_req(sm, "signature_status", "entry_record.source")?,
            "entry_record.source.signature_status",
        )?)?,
        signer_fingerprint_hex: ron_as_opt_str(
            ron_req(sm, "signer_fingerprint_hex", "entry_record.source")?,
            "entry_record.source.signer_fingerprint_hex",
        )?,
        signature_blake3_hex: ron_as_opt_str(
            ron_req(sm, "signature_blake3_hex", "entry_record.source")?,
            "entry_record.source.signature_blake3_hex",
        )?,
    };

    let cm = ron_expect_struct(ron_req(m, "compat", "entry_record")?, "entry_record.compat")?;
    ron_reject_unknown_fields(
        cm,
        &["min_engine_version", "max_engine_version"],
        "entry_record.compat",
    )?;
    let compat = ModManifestLockfileDeltaCompatConstraint {
        min_engine_version: ron_as_str(
            ron_req(cm, "min_engine_version", "entry_record.compat")?,
            "entry_record.compat.min_engine_version",
        )?
        .to_owned(),
        max_engine_version: ron_as_opt_str(
            ron_req(cm, "max_engine_version", "entry_record.compat")?,
            "entry_record.compat.max_engine_version",
        )?,
    };

    let RonVal::Seq(deps_raw) = ron_req(m, "dependencies", "entry_record")? else {
        return Err(String::from("entry_record.dependencies: expected RON seq"));
    };
    let mut dependencies = Vec::with_capacity(deps_raw.len());
    for dv in deps_raw {
        let dm = ron_expect_struct(dv, "entry_record.dependencies")?;
        ron_reject_unknown_fields(
            dm,
            &["mod_id", "min_version", "optional"],
            "entry_record.dependencies",
        )?;
        dependencies.push(ModManifestLockfileDeltaDependencyRef {
            mod_id: ron_as_str(
                ron_req(dm, "mod_id", "entry_record.dependencies")?,
                "entry_record.dependencies.mod_id",
            )?
            .to_owned(),
            min_version: ron_as_str(
                ron_req(dm, "min_version", "entry_record.dependencies")?,
                "entry_record.dependencies.min_version",
            )?
            .to_owned(),
            optional: ron_as_bool(
                ron_req(dm, "optional", "entry_record.dependencies")?,
                "entry_record.dependencies.optional",
            )?,
        });
    }

    Ok(ModManifestLockfileDeltaEntryRecord {
        mod_id: ron_as_str(ron_req(m, "mod_id", "entry_record")?, "entry_record.mod_id")?
            .to_owned(),
        version: ron_as_str(
            ron_req(m, "version", "entry_record")?,
            "entry_record.version",
        )?
        .to_owned(),
        load_order: ron_as_u32(
            ron_req(m, "load_order", "entry_record")?,
            "entry_record.load_order",
        )?,
        lock_level: ModManifestLockfileDeltaLockLevel::parse(ron_as_ident(
            ron_req(m, "lock_level", "entry_record")?,
            "entry_record.lock_level",
        )?)?,
        manifest_blake3_hex: ron_as_str(
            ron_req(m, "manifest_blake3_hex", "entry_record")?,
            "entry_record.manifest_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: ron_as_str(
            ron_req(m, "content_blake3_hex", "entry_record")?,
            "entry_record.content_blake3_hex",
        )?
        .to_owned(),
        assets,
        source,
        compat,
        dependencies,
        tags: ron_as_string_set(ron_req(m, "tags", "entry_record")?, "entry_record.tags")?,
        metadata: ron_as_string_map(
            ron_req(m, "metadata", "entry_record")?,
            "entry_record.metadata",
        )?,
    })
}

fn decode_snapshot_from_ron(
    root: &RonVal,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, String> {
    let m = ron_expect_struct(root, "snapshot")?;
    ron_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "engine_version_delta",
            "entry_deltas",
            "protected_mod_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let engine_version_delta = match ron_req(m, "engine_version_delta", "snapshot")? {
        RonVal::None => None,
        RonVal::Some(inner) => {
            let evm = ron_expect_struct(inner, "engine_version_delta")?;
            ron_reject_unknown_fields(evm, &["before", "after"], "engine_version_delta")?;
            Some(ModManifestLockfileDeltaEngineVersionChange {
                before: ron_as_str(
                    ron_req(evm, "before", "engine_version_delta")?,
                    "engine_version_delta.before",
                )?
                .to_owned(),
                after: ron_as_str(
                    ron_req(evm, "after", "engine_version_delta")?,
                    "engine_version_delta.after",
                )?
                .to_owned(),
            })
        }
        _ => {
            return Err(String::from(
                "snapshot.engine_version_delta: expected Option<EngineVersionChange>",
            ));
        }
    };

    let RonVal::Map(ed_raw) = ron_req(m, "entry_deltas", "snapshot")? else {
        return Err(String::from("snapshot.entry_deltas: expected RON map"));
    };
    let mut entry_deltas = BTreeMap::new();
    for (k, v) in ed_raw {
        let cm = ron_expect_struct(v, "entry_deltas")?;
        ron_reject_unknown_fields(cm, &["mod_id", "kind", "before", "after"], "entry_deltas")?;
        let before = match ron_req(cm, "before", "entry_deltas")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_entry_record_ron(inner)?),
            _ => return Err(String::from("entry_deltas.before: expected Option")),
        };
        let after = match ron_req(cm, "after", "entry_deltas")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_entry_record_ron(inner)?),
            _ => return Err(String::from("entry_deltas.after: expected Option")),
        };
        entry_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaEntryChange {
                mod_id: ron_as_str(
                    ron_req(cm, "mod_id", "entry_deltas")?,
                    "entry_deltas.mod_id",
                )?
                .to_owned(),
                kind: ModManifestLockfileDeltaOpKind::parse(ron_as_ident(
                    ron_req(cm, "kind", "entry_deltas")?,
                    "entry_deltas.kind",
                )?)?,
                before,
                after,
            },
        );
    }

    let RonVal::Map(pd_raw) = ron_req(m, "protected_mod_deltas", "snapshot")? else {
        return Err(String::from(
            "snapshot.protected_mod_deltas: expected RON map",
        ));
    };
    let mut protected_mod_deltas = BTreeMap::new();
    for (k, v) in pd_raw {
        let pm = ron_expect_struct(v, "protected_mod_deltas")?;
        ron_reject_unknown_fields(pm, &["mod_id", "kind"], "protected_mod_deltas")?;
        protected_mod_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaProtectedModChange {
                mod_id: ron_as_str(
                    ron_req(pm, "mod_id", "protected_mod_deltas")?,
                    "protected_mod_deltas.mod_id",
                )?
                .to_owned(),
                kind: ModManifestLockfileDeltaProtectedModOpKind::parse(ron_as_ident(
                    ron_req(pm, "kind", "protected_mod_deltas")?,
                    "protected_mod_deltas.kind",
                )?)?,
            },
        );
    }

    let sm = ron_expect_struct(ron_req(m, "stats", "snapshot")?, "stats")?;
    ron_reject_unknown_fields(
        sm,
        &[
            "engine_version_changed",
            "entries_added",
            "entries_updated",
            "entries_removed",
            "protected_mods_added",
            "protected_mods_removed",
            "total_changes",
        ],
        "stats",
    )?;
    let stats = ModManifestLockfileDeltaPatchStats {
        engine_version_changed: ron_as_bool(
            ron_req(sm, "engine_version_changed", "stats")?,
            "stats.engine_version_changed",
        )?,
        entries_added: ron_as_usize(
            ron_req(sm, "entries_added", "stats")?,
            "stats.entries_added",
        )?,
        entries_updated: ron_as_usize(
            ron_req(sm, "entries_updated", "stats")?,
            "stats.entries_updated",
        )?,
        entries_removed: ron_as_usize(
            ron_req(sm, "entries_removed", "stats")?,
            "stats.entries_removed",
        )?,
        protected_mods_added: ron_as_usize(
            ron_req(sm, "protected_mods_added", "stats")?,
            "stats.protected_mods_added",
        )?,
        protected_mods_removed: ron_as_usize(
            ron_req(sm, "protected_mods_removed", "stats")?,
            "stats.protected_mods_removed",
        )?,
        total_changes: ron_as_usize(
            ron_req(sm, "total_changes", "stats")?,
            "stats.total_changes",
        )?,
    };

    let am = ron_expect_struct(
        ron_req(m, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    ron_reject_unknown_fields(am, &["verdict", "findings"], "preflight_audit")?;
    let RonVal::Seq(findings_raw) = ron_req(am, "findings", "preflight_audit")? else {
        return Err(String::from("preflight_audit.findings: expected RON seq"));
    };
    let mut findings = Vec::with_capacity(findings_raw.len());
    for fv in findings_raw {
        let fm = ron_expect_struct(fv, "preflight_audit.finding")?;
        ron_reject_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "preflight_audit.finding",
        )?;
        findings.push(ModManifestLockfileDeltaAuditFinding {
            code: ron_as_str(
                ron_req(fm, "code", "preflight_audit.finding")?,
                "finding.code",
            )?
            .to_owned(),
            severity: ModManifestLockfileDeltaAuditSeverity::parse(ron_as_ident(
                ron_req(fm, "severity", "preflight_audit.finding")?,
                "finding.severity",
            )?)?,
            target: ron_as_str(
                ron_req(fm, "target", "preflight_audit.finding")?,
                "finding.target",
            )?
            .to_owned(),
            message: ron_as_str(
                ron_req(fm, "message", "preflight_audit.finding")?,
                "finding.message",
            )?
            .to_owned(),
        });
    }
    let preflight_audit = ModManifestLockfileDeltaPreflightAudit {
        verdict: ModManifestLockfileDeltaPreflightVerdict::parse(ron_as_ident(
            ron_req(am, "verdict", "preflight_audit")?,
            "preflight_audit.verdict",
        )?)?,
        findings,
    };

    Ok(ModManifestLockfileDeltaPatchSnapshot {
        schema_version: ron_as_u32(
            ron_req(m, "schema_version", "snapshot")?,
            "snapshot.schema_version",
        )?,
        patch_id: ron_as_str(ron_req(m, "patch_id", "snapshot")?, "snapshot.patch_id")?.to_owned(),
        sequence: ron_as_u64(ron_req(m, "sequence", "snapshot")?, "snapshot.sequence")?,
        workspace_id: ron_as_str(
            ron_req(m, "workspace_id", "snapshot")?,
            "snapshot.workspace_id",
        )?
        .to_owned(),
        base_revision: ron_as_u64(
            ron_req(m, "base_revision", "snapshot")?,
            "snapshot.base_revision",
        )?,
        target_revision: ron_as_u64(
            ron_req(m, "target_revision", "snapshot")?,
            "snapshot.target_revision",
        )?,
        base_snapshot_blake3_hex: ron_as_str(
            ron_req(m, "base_snapshot_blake3_hex", "snapshot")?,
            "snapshot.base_snapshot_blake3_hex",
        )?
        .to_owned(),
        target_snapshot_blake3_hex: ron_as_str(
            ron_req(m, "target_snapshot_blake3_hex", "snapshot")?,
            "snapshot.target_snapshot_blake3_hex",
        )?
        .to_owned(),
        previous_snapshot_blake3_hex: ron_as_opt_str(
            ron_req(m, "previous_snapshot_blake3_hex", "snapshot")?,
            "snapshot.previous_snapshot_blake3_hex",
        )?,
        author: ron_as_str(ron_req(m, "author", "snapshot")?, "snapshot.author")?.to_owned(),
        reason: ron_as_str(ron_req(m, "reason", "snapshot")?, "snapshot.reason")?.to_owned(),
        engine_version_delta,
        entry_deltas,
        protected_mod_deltas,
        approval_notes: ron_as_string_map(
            ron_req(m, "approval_notes", "snapshot")?,
            "snapshot.approval_notes",
        )?,
        stats,
        preflight_audit,
        payload_blake3_hex: ron_as_str(
            ron_req(m, "payload_blake3_hex", "snapshot")?,
            "snapshot.payload_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: ron_as_str(
            ron_req(m, "content_blake3_hex", "snapshot")?,
            "snapshot.content_blake3_hex",
        )?
        .to_owned(),
    })
}

// ============================================================================
// 严格离线 JSON 解析器
// ============================================================================

/// 从 JSON 文本解析并完整校验 Mod 清单锁文件增量补丁快照。
pub fn parse_mod_manifest_lockfile_snapshot_from_json(
    input: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, String> {
    if input.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload size {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let root = ParsedJson::parse(input).map_err(|err| format!("parse JSON failed: {err}"))?;
    let obj = root
        .as_object()
        .map_err(|_| String::from("snapshot JSON root must be an object"))?;
    json_reject_unknown_fields(
        obj,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "engine_version_delta",
            "entry_deltas",
            "protected_mod_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let engine_version_delta = match json_req(obj, "engine_version_delta", "snapshot")? {
        ParsedJson::Null => None,
        other => {
            let evm = other
                .as_object()
                .map_err(|_| String::from("engine_version_delta must be object or null"))?;
            json_reject_unknown_fields(evm, &["before", "after"], "engine_version_delta")?;
            Some(ModManifestLockfileDeltaEngineVersionChange {
                before: json_req(evm, "before", "engine_version_delta")?
                    .as_str()
                    .map_err(|_| String::from("engine_version_delta.before must be string"))?
                    .to_owned(),
                after: json_req(evm, "after", "engine_version_delta")?
                    .as_str()
                    .map_err(|_| String::from("engine_version_delta.after must be string"))?
                    .to_owned(),
            })
        }
    };

    let ed_obj = json_req(obj, "entry_deltas", "snapshot")?
        .as_object()
        .map_err(|_| String::from("snapshot.entry_deltas must be object"))?;
    let mut entry_deltas = BTreeMap::new();
    for (k, v) in ed_obj {
        let cm = v
            .as_object()
            .map_err(|_| String::from("entry_deltas item must be object"))?;
        json_reject_unknown_fields(cm, &["mod_id", "kind", "before", "after"], "entry_deltas")?;
        let before = match json_req(cm, "before", "entry_deltas")? {
            ParsedJson::Null => None,
            other => Some(decode_entry_record_json(other)?),
        };
        let after = match json_req(cm, "after", "entry_deltas")? {
            ParsedJson::Null => None,
            other => Some(decode_entry_record_json(other)?),
        };
        entry_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaEntryChange {
                mod_id: json_req(cm, "mod_id", "entry_deltas")?
                    .as_str()
                    .map_err(|_| String::from("entry_deltas.mod_id must be string"))?
                    .to_owned(),
                kind: ModManifestLockfileDeltaOpKind::parse(
                    json_req(cm, "kind", "entry_deltas")?
                        .as_str()
                        .map_err(|_| String::from("entry_deltas.kind must be string"))?,
                )?,
                before,
                after,
            },
        );
    }

    let pd_obj = json_req(obj, "protected_mod_deltas", "snapshot")?
        .as_object()
        .map_err(|_| String::from("snapshot.protected_mod_deltas must be object"))?;
    let mut protected_mod_deltas = BTreeMap::new();
    for (k, v) in pd_obj {
        let pm = v
            .as_object()
            .map_err(|_| String::from("protected_mod_deltas item must be object"))?;
        json_reject_unknown_fields(pm, &["mod_id", "kind"], "protected_mod_deltas")?;
        protected_mod_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaProtectedModChange {
                mod_id: json_req(pm, "mod_id", "protected_mod_deltas")?
                    .as_str()
                    .map_err(|_| String::from("protected_mod_deltas.mod_id must be string"))?
                    .to_owned(),
                kind: ModManifestLockfileDeltaProtectedModOpKind::parse(
                    json_req(pm, "kind", "protected_mod_deltas")?
                        .as_str()
                        .map_err(|_| String::from("protected_mod_deltas.kind must be string"))?,
                )?,
            },
        );
    }

    let sm = json_req(obj, "stats", "snapshot")?
        .as_object()
        .map_err(|_| String::from("snapshot.stats must be object"))?;
    json_reject_unknown_fields(
        sm,
        &[
            "engine_version_changed",
            "entries_added",
            "entries_updated",
            "entries_removed",
            "protected_mods_added",
            "protected_mods_removed",
            "total_changes",
        ],
        "stats",
    )?;
    let stats = ModManifestLockfileDeltaPatchStats {
        engine_version_changed: json_req(sm, "engine_version_changed", "stats")?
            .as_bool()
            .map_err(|_| String::from("stats.engine_version_changed must be bool"))?,
        entries_added: json_as_usize(json_req(sm, "entries_added", "stats")?)?,
        entries_updated: json_as_usize(json_req(sm, "entries_updated", "stats")?)?,
        entries_removed: json_as_usize(json_req(sm, "entries_removed", "stats")?)?,
        protected_mods_added: json_as_usize(json_req(sm, "protected_mods_added", "stats")?)?,
        protected_mods_removed: json_as_usize(json_req(sm, "protected_mods_removed", "stats")?)?,
        total_changes: json_as_usize(json_req(sm, "total_changes", "stats")?)?,
    };

    let am = json_req(obj, "preflight_audit", "snapshot")?
        .as_object()
        .map_err(|_| String::from("snapshot.preflight_audit must be object"))?;
    json_reject_unknown_fields(am, &["verdict", "findings"], "preflight_audit")?;
    let findings_arr = json_req(am, "findings", "preflight_audit")?
        .as_array()
        .map_err(|_| String::from("preflight_audit.findings must be array"))?;
    let mut findings = Vec::with_capacity(findings_arr.len());
    for fv in findings_arr {
        let fm = fv
            .as_object()
            .map_err(|_| String::from("finding must be object"))?;
        json_reject_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "preflight_audit.finding",
        )?;
        findings.push(ModManifestLockfileDeltaAuditFinding {
            code: json_req(fm, "code", "finding")?
                .as_str()
                .map_err(|_| String::from("finding.code must be string"))?
                .to_owned(),
            severity: ModManifestLockfileDeltaAuditSeverity::parse(
                json_req(fm, "severity", "finding")?
                    .as_str()
                    .map_err(|_| String::from("finding.severity must be string"))?,
            )?,
            target: json_req(fm, "target", "finding")?
                .as_str()
                .map_err(|_| String::from("finding.target must be string"))?
                .to_owned(),
            message: json_req(fm, "message", "finding")?
                .as_str()
                .map_err(|_| String::from("finding.message must be string"))?
                .to_owned(),
        });
    }
    let preflight_audit = ModManifestLockfileDeltaPreflightAudit {
        verdict: ModManifestLockfileDeltaPreflightVerdict::parse(
            json_req(am, "verdict", "preflight_audit")?
                .as_str()
                .map_err(|_| String::from("preflight_audit.verdict must be string"))?,
        )?,
        findings,
    };

    let schema_version_u64 = json_req(obj, "schema_version", "snapshot")?
        .as_u64()
        .map_err(|_| String::from("snapshot.schema_version must be u64"))?;
    let schema_version = u32::try_from(schema_version_u64)
        .map_err(|_| String::from("snapshot.schema_version overflows u32"))?;

    let prev = match json_req(obj, "previous_snapshot_blake3_hex", "snapshot")? {
        ParsedJson::Null => None,
        v => Some(
            v.as_str()
                .map_err(|_| String::from("previous_snapshot_blake3_hex must be string or null"))?
                .to_owned(),
        ),
    };

    let snap = ModManifestLockfileDeltaPatchSnapshot {
        schema_version,
        patch_id: json_req(obj, "patch_id", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.patch_id must be string"))?
            .to_owned(),
        sequence: json_req(obj, "sequence", "snapshot")?
            .as_u64()
            .map_err(|_| String::from("snapshot.sequence must be u64"))?,
        workspace_id: json_req(obj, "workspace_id", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.workspace_id must be string"))?
            .to_owned(),
        base_revision: json_req(obj, "base_revision", "snapshot")?
            .as_u64()
            .map_err(|_| String::from("snapshot.base_revision must be u64"))?,
        target_revision: json_req(obj, "target_revision", "snapshot")?
            .as_u64()
            .map_err(|_| String::from("snapshot.target_revision must be u64"))?,
        base_snapshot_blake3_hex: json_req(obj, "base_snapshot_blake3_hex", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.base_snapshot_blake3_hex must be string"))?
            .to_owned(),
        target_snapshot_blake3_hex: json_req(obj, "target_snapshot_blake3_hex", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.target_snapshot_blake3_hex must be string"))?
            .to_owned(),
        previous_snapshot_blake3_hex: prev,
        author: json_req(obj, "author", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.author must be string"))?
            .to_owned(),
        reason: json_req(obj, "reason", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.reason must be string"))?
            .to_owned(),
        engine_version_delta,
        entry_deltas,
        protected_mod_deltas,
        approval_notes: json_as_string_map(json_req(obj, "approval_notes", "snapshot")?)?,
        stats,
        preflight_audit,
        payload_blake3_hex: json_req(obj, "payload_blake3_hex", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.payload_blake3_hex must be string"))?
            .to_owned(),
        content_blake3_hex: json_req(obj, "content_blake3_hex", "snapshot")?
            .as_str()
            .map_err(|_| String::from("snapshot.content_blake3_hex must be string"))?
            .to_owned(),
    };
    snap.validate()?;
    Ok(snap)
}

fn json_reject_unknown_fields(
    map: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown JSON field {k:?}"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required JSON field {field:?}"))
}

fn json_as_usize(val: &ParsedJson) -> Result<usize, String> {
    let n = val.as_u64().map_err(|_| String::from("expected u64"))?;
    usize::try_from(n).map_err(|_| format!("integer {n} overflows usize"))
}

fn json_as_u32(val: &ParsedJson) -> Result<u32, String> {
    let n = val.as_u64().map_err(|_| String::from("expected u64"))?;
    u32::try_from(n).map_err(|_| format!("integer {n} overflows u32"))
}

fn json_as_opt_str(val: &ParsedJson, ctx: &str) -> Result<Option<String>, String> {
    match val {
        ParsedJson::Null => Ok(None),
        v => Ok(Some(
            v.as_str()
                .map_err(|_| format!("{ctx}: expected string or null"))?
                .to_owned(),
        )),
    }
}

fn json_as_string_set(val: &ParsedJson) -> Result<BTreeSet<String>, String> {
    let arr = val.as_array().map_err(|_| String::from("expected array"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .map_err(|_| String::from("expected string in array"))?;
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn json_as_string_map(val: &ParsedJson) -> Result<BTreeMap<String, String>, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("expected object"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v
            .as_str()
            .map_err(|_| format!("expected string value for key {k:?}"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn decode_entry_record_json(
    val: &ParsedJson,
) -> Result<ModManifestLockfileDeltaEntryRecord, String> {
    let m = val
        .as_object()
        .map_err(|_| String::from("entry_record must be object"))?;
    json_reject_unknown_fields(
        m,
        &[
            "mod_id",
            "version",
            "load_order",
            "lock_level",
            "manifest_blake3_hex",
            "content_blake3_hex",
            "assets",
            "source",
            "compat",
            "dependencies",
            "tags",
            "metadata",
        ],
        "entry_record",
    )?;
    let assets_obj = json_req(m, "assets", "entry_record")?
        .as_object()
        .map_err(|_| String::from("entry_record.assets must be object"))?;
    let mut assets = BTreeMap::new();
    for (path, v) in assets_obj {
        let am = v
            .as_object()
            .map_err(|_| String::from("entry_record.assets item must be object"))?;
        json_reject_unknown_fields(
            am,
            &["byte_len", "content_blake3_hex"],
            "entry_record.assets",
        )?;
        assets.insert(
            path.clone(),
            ModManifestLockfileDeltaAssetChecksum {
                byte_len: json_req(am, "byte_len", "entry_record.assets")?
                    .as_u64()
                    .map_err(|_| String::from("entry_record.assets.byte_len must be u64"))?,
                content_blake3_hex: json_req(am, "content_blake3_hex", "entry_record.assets")?
                    .as_str()
                    .map_err(|_| {
                        String::from("entry_record.assets.content_blake3_hex must be string")
                    })?
                    .to_owned(),
            },
        );
    }

    let sm = json_req(m, "source", "entry_record")?
        .as_object()
        .map_err(|_| String::from("entry_record.source must be object"))?;
    json_reject_unknown_fields(
        sm,
        &[
            "source_kind",
            "source_uri",
            "signature_status",
            "signer_fingerprint_hex",
            "signature_blake3_hex",
        ],
        "entry_record.source",
    )?;
    let source = ModManifestLockfileDeltaSourceRecord {
        source_kind: ModManifestLockfileDeltaSourceKind::parse(
            json_req(sm, "source_kind", "entry_record.source")?
                .as_str()
                .map_err(|_| String::from("entry_record.source.source_kind must be string"))?,
        )?,
        source_uri: json_req(sm, "source_uri", "entry_record.source")?
            .as_str()
            .map_err(|_| String::from("entry_record.source.source_uri must be string"))?
            .to_owned(),
        signature_status: ModManifestLockfileDeltaSignatureStatus::parse(
            json_req(sm, "signature_status", "entry_record.source")?
                .as_str()
                .map_err(|_| String::from("entry_record.source.signature_status must be string"))?,
        )?,
        signer_fingerprint_hex: json_as_opt_str(
            json_req(sm, "signer_fingerprint_hex", "entry_record.source")?,
            "entry_record.source.signer_fingerprint_hex",
        )?,
        signature_blake3_hex: json_as_opt_str(
            json_req(sm, "signature_blake3_hex", "entry_record.source")?,
            "entry_record.source.signature_blake3_hex",
        )?,
    };

    let cm = json_req(m, "compat", "entry_record")?
        .as_object()
        .map_err(|_| String::from("entry_record.compat must be object"))?;
    json_reject_unknown_fields(
        cm,
        &["min_engine_version", "max_engine_version"],
        "entry_record.compat",
    )?;
    let compat = ModManifestLockfileDeltaCompatConstraint {
        min_engine_version: json_req(cm, "min_engine_version", "entry_record.compat")?
            .as_str()
            .map_err(|_| String::from("entry_record.compat.min_engine_version must be string"))?
            .to_owned(),
        max_engine_version: json_as_opt_str(
            json_req(cm, "max_engine_version", "entry_record.compat")?,
            "entry_record.compat.max_engine_version",
        )?,
    };

    let deps_arr = json_req(m, "dependencies", "entry_record")?
        .as_array()
        .map_err(|_| String::from("entry_record.dependencies must be array"))?;
    let mut dependencies = Vec::with_capacity(deps_arr.len());
    for dv in deps_arr {
        let dm = dv
            .as_object()
            .map_err(|_| String::from("entry_record.dependencies item must be object"))?;
        json_reject_unknown_fields(
            dm,
            &["mod_id", "min_version", "optional"],
            "entry_record.dependencies",
        )?;
        dependencies.push(ModManifestLockfileDeltaDependencyRef {
            mod_id: json_req(dm, "mod_id", "entry_record.dependencies")?
                .as_str()
                .map_err(|_| String::from("entry_record.dependencies.mod_id must be string"))?
                .to_owned(),
            min_version: json_req(dm, "min_version", "entry_record.dependencies")?
                .as_str()
                .map_err(|_| String::from("entry_record.dependencies.min_version must be string"))?
                .to_owned(),
            optional: json_req(dm, "optional", "entry_record.dependencies")?
                .as_bool()
                .map_err(|_| String::from("entry_record.dependencies.optional must be bool"))?,
        });
    }

    Ok(ModManifestLockfileDeltaEntryRecord {
        mod_id: json_req(m, "mod_id", "entry_record")?
            .as_str()
            .map_err(|_| String::from("entry_record.mod_id must be string"))?
            .to_owned(),
        version: json_req(m, "version", "entry_record")?
            .as_str()
            .map_err(|_| String::from("entry_record.version must be string"))?
            .to_owned(),
        load_order: json_as_u32(json_req(m, "load_order", "entry_record")?)?,
        lock_level: ModManifestLockfileDeltaLockLevel::parse(
            json_req(m, "lock_level", "entry_record")?
                .as_str()
                .map_err(|_| String::from("entry_record.lock_level must be string"))?,
        )?,
        manifest_blake3_hex: json_req(m, "manifest_blake3_hex", "entry_record")?
            .as_str()
            .map_err(|_| String::from("entry_record.manifest_blake3_hex must be string"))?
            .to_owned(),
        content_blake3_hex: json_req(m, "content_blake3_hex", "entry_record")?
            .as_str()
            .map_err(|_| String::from("entry_record.content_blake3_hex must be string"))?
            .to_owned(),
        assets,
        source,
        compat,
        dependencies,
        tags: json_as_string_set(json_req(m, "tags", "entry_record")?)?,
        metadata: json_as_string_map(json_req(m, "metadata", "entry_record")?)?,
    })
}

// ============================================================================
// 存储目录扫描与快照读取
// ============================================================================

struct ScannedStore {
    active_exists: bool,
    active_path: PathBuf,
    history_entries: Vec<(u64, String, PathBuf)>,
    quarantine_files: Vec<String>,
    temp_files: Vec<String>,
    backup_files: Vec<String>,
    unexpected_files: Vec<String>,
}

fn scan_store_dir(store_dir: &Path) -> Result<ScannedStore, String> {
    if !store_dir.exists() {
        return Err(format!(
            "store directory does not exist: {}",
            store_dir.display()
        ));
    }
    if !store_dir.is_dir() {
        return Err(format!(
            "store path is not a directory: {}",
            store_dir.display()
        ));
    }

    let active_path = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_exists = active_path.is_file();
    let mut history_entries = Vec::new();
    let mut quarantine_files = Vec::new();
    let mut temp_files = Vec::new();
    let mut backup_files = Vec::new();
    let mut unexpected_files = Vec::new();

    let entries = fs::read_dir(store_dir)
        .map_err(|err| format!("read store dir {} failed: {err}", store_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("read store dir entry failed: {err}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if path.is_dir() {
            if name == MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME
                || name == MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME
            {
                continue;
            }
            unexpected_files.push(format!("{name}/"));
            continue;
        }
        if name == MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME {
            continue;
        }
        if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX) {
            temp_files.push(name);
        } else if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX) {
            backup_files.push(name);
        } else {
            unexpected_files.push(name);
        }
    }

    let history_dir = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        let h_entries =
            fs::read_dir(&history_dir).map_err(|err| format!("read history dir failed: {err}"))?;
        for entry in h_entries {
            let entry = entry.map_err(|err| format!("read history entry failed: {err}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path.is_dir() {
                unexpected_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}/"
                ));
                continue;
            }
            if let Some(seq) = parse_mod_manifest_lockfile_delta_patch_history_sequence(&name) {
                history_entries.push((seq, name, path));
            } else if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX) {
                temp_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
                ));
            } else if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX) {
                backup_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
                ));
            } else {
                unexpected_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
                ));
            }
        }
    }

    let quarantine_dir = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    if quarantine_dir.is_dir() {
        let q_entries = fs::read_dir(&quarantine_dir)
            .map_err(|err| format!("read quarantine dir failed: {err}"))?;
        for entry in q_entries {
            let entry = entry.map_err(|err| format!("read quarantine entry failed: {err}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path.is_dir() {
                unexpected_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}/"
                ));
                continue;
            }
            if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX) {
                quarantine_files.push(name);
            } else if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX) {
                temp_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
                ));
            } else if name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX) {
                backup_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
                ));
            } else {
                unexpected_files.push(format!(
                    "{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
                ));
            }
        }
    }

    history_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    quarantine_files.sort();
    temp_files.sort();
    backup_files.sort();
    unexpected_files.sort();

    Ok(ScannedStore {
        active_exists,
        active_path,
        history_entries,
        quarantine_files,
        temp_files,
        backup_files,
        unexpected_files,
    })
}

fn read_and_validate_snapshot_file(
    path: &Path,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|err| format!("read {} failed: {err}", path.display()))?;
    if bytes.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file {} size {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            bytes.len()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|err| format!("file {} is not valid UTF-8: {err}", path.display()))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        parse_mod_manifest_lockfile_snapshot_from_json(&text)
    } else {
        parse_mod_manifest_lockfile_snapshot_from_ron(&text)
    }
}

// ============================================================================
// 5 个核心子命令实现：inspect / verify / diff / audit / prune
// ============================================================================

/// 执行 `inspect` 子命令。
pub fn inspect_mod_manifest_lockfile_delta_patch_store_cli(
    options: &ModManifestLockfileDeltaPatchStoreInspectOptions,
) -> Result<ModManifestLockfileDeltaPatchStoreInspectReport, HubError> {
    let scan = scan_store_dir(&options.store_dir)
        .map_err(|msg| io_format_error("MMLDPS_STORE_SCAN_FAILED", &msg, options.format))?;

    let (active_status, active_summary, active_error) = if scan.active_exists {
        match read_and_validate_snapshot_file(&scan.active_path) {
            Ok(snap) => (
                ModManifestLockfileDeltaPatchStoreIntegrityStatus::Valid,
                Some(snap.summary()),
                None,
            ),
            Err(err) => (
                ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                None,
                Some(err),
            ),
        }
    } else {
        (
            ModManifestLockfileDeltaPatchStoreIntegrityStatus::Missing,
            None,
            None,
        )
    };

    let mut history_items = Vec::with_capacity(scan.history_entries.len());
    for (seq, file_name, path) in &scan.history_entries {
        match read_and_validate_snapshot_file(path) {
            Ok(snap) if snap.sequence == *seq => {
                history_items.push(ModManifestLockfileDeltaPatchStoreHistoryItem {
                    sequence: *seq,
                    file_name: file_name.clone(),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Valid,
                    summary: Some(snap.summary()),
                    error: None,
                });
            }
            Ok(snap) => {
                history_items.push(ModManifestLockfileDeltaPatchStoreHistoryItem {
                    sequence: *seq,
                    file_name: file_name.clone(),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    summary: Some(snap.summary()),
                    error: Some(format!(
                        "history filename sequence {seq} does not match snapshot.sequence {}",
                        snap.sequence
                    )),
                });
            }
            Err(err) => {
                history_items.push(ModManifestLockfileDeltaPatchStoreHistoryItem {
                    sequence: *seq,
                    file_name: file_name.clone(),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    Ok(ModManifestLockfileDeltaPatchStoreInspectReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.to_string_lossy().into_owned(),
        active_status,
        active_summary,
        active_error,
        history_items,
        quarantine_files: scan.quarantine_files,
        temp_files: scan.temp_files,
        backup_files: scan.backup_files,
        unexpected_files: scan.unexpected_files,
    })
}

/// 执行 `verify` 子命令。
pub fn verify_mod_manifest_lockfile_delta_patch_store_cli(
    options: &ModManifestLockfileDeltaPatchStoreVerifyOptions,
) -> Result<ModManifestLockfileDeltaPatchStoreVerifyReport, HubError> {
    let scan = scan_store_dir(&options.store_dir)
        .map_err(|msg| io_format_error("MMLDPS_STORE_SCAN_FAILED", &msg, options.format))?;

    let mut file_checks = Vec::new();
    let mut failures = Vec::new();

    let (active_status, active_snap) = if scan.active_exists {
        match read_and_validate_snapshot_file(&scan.active_path) {
            Ok(snap) => {
                file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    file_name: String::from(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    sequence: Some(snap.sequence),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Valid,
                    patch_id: Some(snap.patch_id.clone()),
                    payload_blake3_hex: Some(snap.payload_blake3_hex.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    error: None,
                });
                (
                    ModManifestLockfileDeltaPatchStoreIntegrityStatus::Valid,
                    Some(snap),
                )
            }
            Err(err) => {
                failures.push(format!("active snapshot invalid: {err}"));
                file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    file_name: String::from(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    sequence: None,
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    patch_id: None,
                    payload_blake3_hex: None,
                    content_blake3_hex: None,
                    error: Some(err),
                });
                (
                    ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    None,
                )
            }
        }
    } else {
        if options.require_active {
            failures.push(String::from("active snapshot is missing"));
        }
        file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
            role: String::from("active"),
            file_name: String::from(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME),
            sequence: None,
            status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Missing,
            patch_id: None,
            payload_blake3_hex: None,
            content_blake3_hex: None,
            error: None,
        });
        (
            ModManifestLockfileDeltaPatchStoreIntegrityStatus::Missing,
            None,
        )
    };

    let mut valid_history: Vec<(u64, ModManifestLockfileDeltaPatchSnapshot)> = Vec::new();
    let history_checked = scan.history_entries.len();
    for (seq, file_name, path) in &scan.history_entries {
        match read_and_validate_snapshot_file(path) {
            Ok(snap) if snap.sequence == *seq => {
                file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    file_name: file_name.clone(),
                    sequence: Some(*seq),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Valid,
                    patch_id: Some(snap.patch_id.clone()),
                    payload_blake3_hex: Some(snap.payload_blake3_hex.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    error: None,
                });
                valid_history.push((*seq, snap));
            }
            Ok(snap) => {
                let msg = format!(
                    "history file {file_name} sequence {seq} mismatches snapshot.sequence {}",
                    snap.sequence
                );
                failures.push(msg.clone());
                file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    file_name: file_name.clone(),
                    sequence: Some(*seq),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    patch_id: Some(snap.patch_id.clone()),
                    payload_blake3_hex: Some(snap.payload_blake3_hex.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    error: Some(msg),
                });
            }
            Err(err) => {
                failures.push(format!("history file {file_name} invalid: {err}"));
                file_checks.push(ModManifestLockfileDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    file_name: file_name.clone(),
                    sequence: Some(*seq),
                    status: ModManifestLockfileDeltaPatchStoreIntegrityStatus::Corrupt,
                    patch_id: None,
                    payload_blake3_hex: None,
                    content_blake3_hex: None,
                    error: Some(err),
                });
            }
        }
    }

    // 校验活跃快照与同序号历史快照一致性
    if let Some(active) = &active_snap
        && let Some((_, hist)) = valid_history.iter().find(|(s, _)| *s == active.sequence)
        && hist.content_blake3_hex != active.content_blake3_hex
    {
        failures.push(format!(
            "active snapshot digest {} diverges from history sequence {} digest {}",
            active.content_blake3_hex, active.sequence, hist.content_blake3_hex
        ));
    }

    // 校验序列号连续性
    if options.require_contiguous_sequence && valid_history.len() > 1 {
        for pair in valid_history.windows(2) {
            let (s0, _) = &pair[0];
            let (s1, _) = &pair[1];
            if *s1 != s0.saturating_add(1) {
                failures.push(format!(
                    "non-contiguous history sequence: {s0} followed by {s1}"
                ));
            }
        }
    }

    // 校验 previous_snapshot_blake3_hex 哈希链连续性
    if options.require_chain && valid_history.len() > 1 {
        for pair in valid_history.windows(2) {
            let (s0, prev_snap) = &pair[0];
            let (s1, next_snap) = &pair[1];
            match &next_snap.previous_snapshot_blake3_hex {
                Some(prev_hex) if prev_hex == &prev_snap.content_blake3_hex => {}
                Some(prev_hex) => {
                    failures.push(format!(
                        "hash chain broken between seq {s0} ({}) and seq {s1} (previous_snapshot_blake3_hex={prev_hex})",
                        prev_snap.content_blake3_hex
                    ));
                }
                None => {
                    failures.push(format!(
                        "hash chain broken at seq {s1}: previous_snapshot_blake3_hex is None (expected {})",
                        prev_snap.content_blake3_hex
                    ));
                }
            }
        }
    }

    // 严格模式残留文件检查
    if options.strict {
        if !scan.quarantine_files.is_empty() {
            failures.push(format!(
                "strict mode rejects {} quarantine file(s)",
                scan.quarantine_files.len()
            ));
        }
        if !scan.temp_files.is_empty() {
            failures.push(format!(
                "strict mode rejects {} temp residual file(s)",
                scan.temp_files.len()
            ));
        }
        if !scan.backup_files.is_empty() {
            failures.push(format!(
                "strict mode rejects {} backup residual file(s)",
                scan.backup_files.len()
            ));
        }
        if !scan.unexpected_files.is_empty() {
            failures.push(format!(
                "strict mode rejects {} unexpected file(s)",
                scan.unexpected_files.len()
            ));
        }
    }

    let ok = failures.is_empty();
    Ok(ModManifestLockfileDeltaPatchStoreVerifyReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.to_string_lossy().into_owned(),
        ok,
        strict: options.strict,
        require_active: options.require_active,
        require_contiguous_sequence: options.require_contiguous_sequence,
        require_chain: options.require_chain,
        active_status,
        history_checked,
        history_valid: valid_history.len(),
        quarantine_files: scan.quarantine_files,
        temp_files: scan.temp_files,
        backup_files: scan.backup_files,
        unexpected_files: scan.unexpected_files,
        file_checks,
        failures,
    })
}

fn resolve_diff_endpoint(
    store_dir: &Path,
    spec: &str,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, HubError> {
    if spec == "active" {
        let active_path = store_dir.join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
        if !active_path.is_file() {
            return Err(io_format_error(
                "MMLDPS_ACTIVE_NOT_FOUND",
                &format!("active snapshot not found at {}", active_path.display()),
                format,
            ));
        }
        return read_and_validate_snapshot_file(&active_path)
            .map_err(|msg| verify_failed_error("MMLDPS_SNAPSHOT_INVALID", &msg, format));
    }

    if let Ok(seq) = spec.parse::<u64>()
        && seq > 0
    {
        let hist_path = store_dir
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_manifest_lockfile_delta_patch_history_file_name(seq));
        if !hist_path.is_file() {
            return Err(io_format_error(
                "MMLDPS_SEQUENCE_NOT_FOUND",
                &format!(
                    "history sequence {seq} not found at {}",
                    hist_path.display()
                ),
                format,
            ));
        }
        let snap = read_and_validate_snapshot_file(&hist_path)
            .map_err(|msg| verify_failed_error("MMLDPS_SNAPSHOT_INVALID", &msg, format))?;
        if snap.sequence != seq {
            return Err(verify_failed_error(
                "MMLDPS_SEQUENCE_MISMATCH",
                &format!(
                    "history sequence {seq} file contains snapshot.sequence {}",
                    snap.sequence
                ),
                format,
            ));
        }
        return Ok(snap);
    }

    let direct_path = Path::new(spec);
    if !direct_path.is_file() {
        return Err(io_format_error(
            "MMLDPS_ENDPOINT_NOT_FOUND",
            &format!(
                "diff endpoint {spec:?} is neither 'active', a valid sequence, nor an existing file"
            ),
            format,
        ));
    }
    read_and_validate_snapshot_file(direct_path)
        .map_err(|msg| verify_failed_error("MMLDPS_SNAPSHOT_INVALID", &msg, format))
}

fn snapshot_has_protected_entry_downgrade(snap: &ModManifestLockfileDeltaPatchSnapshot) -> bool {
    snap.entry_deltas.values().any(|change| {
        change.kind == ModManifestLockfileDeltaOpKind::Update
            && match (&change.before, &change.after) {
                (Some(before), Some(after)) => {
                    before.lock_level.is_protected_or_pinned()
                        && after.lock_level.security_rank() < before.lock_level.security_rank()
                }
                _ => false,
            }
    })
}

fn snapshot_has_protected_entry_removal(snap: &ModManifestLockfileDeltaPatchSnapshot) -> bool {
    snap.entry_deltas.values().any(|change| {
        change.kind == ModManifestLockfileDeltaOpKind::Remove
            && change
                .before
                .as_ref()
                .is_some_and(|before| before.lock_level.is_protected_or_pinned())
    })
}

fn snapshot_has_protected_mod_set_removal(snap: &ModManifestLockfileDeltaPatchSnapshot) -> bool {
    snap.protected_mod_deltas
        .values()
        .any(|change| change.kind == ModManifestLockfileDeltaProtectedModOpKind::Remove)
}

fn snapshot_has_unsigned_or_revoked(snap: &ModManifestLockfileDeltaPatchSnapshot) -> bool {
    snap.entry_deltas.values().any(|change| {
        change
            .after
            .as_ref()
            .is_some_and(|after| after.source.signature_status.is_unsigned_or_revoked())
    })
}

/// 执行 `diff` 子命令。
pub fn diff_mod_manifest_lockfile_delta_patch_store_cli(
    options: &ModManifestLockfileDeltaPatchStoreDiffOptions,
) -> Result<ModManifestLockfileDeltaPatchStoreDiffReport, HubError> {
    if !options.store_dir.is_dir() {
        return Err(io_format_error(
            "MMLDPS_STORE_NOT_FOUND",
            &format!(
                "store directory does not exist: {}",
                options.store_dir.display()
            ),
            options.format,
        ));
    }

    let from_snap = resolve_diff_endpoint(&options.store_dir, &options.from, options.format)?;
    let to_snap = resolve_diff_endpoint(&options.store_dir, &options.to, options.format)?;
    let diff = compute_mod_manifest_lockfile_delta_patch_diff(&from_snap, &to_snap);
    let changed = !diff.entries.is_empty();

    let mut policy_violations = Vec::new();
    if options.fail_on_change && changed {
        policy_violations.push(format!(
            "diff contains {} change(s) with --fail-on-change enabled",
            diff.entries.len()
        ));
    }
    if options.fail_on_engine_version_change && to_snap.engine_version_delta.is_some() {
        policy_violations.push(String::from(
            "target patch modifies engine_version_delta with --fail-on-engine-version-change enabled",
        ));
    }
    if options.fail_on_protected_entry_downgrade && snapshot_has_protected_entry_downgrade(&to_snap)
    {
        policy_violations.push(String::from(
            "target patch downgrades protected/pinned lock entry with --fail-on-protected-entry-downgrade enabled",
        ));
    }
    if options.fail_on_protected_entry_removal && snapshot_has_protected_entry_removal(&to_snap) {
        policy_violations.push(String::from(
            "target patch removes protected/pinned lock entry with --fail-on-protected-entry-removal enabled",
        ));
    }
    if options.fail_on_protected_mod_set_removal && snapshot_has_protected_mod_set_removal(&to_snap)
    {
        policy_violations.push(String::from(
            "target patch removes protected_mod_ids entry with --fail-on-protected-mod-set-removal enabled",
        ));
    }
    if options.fail_on_unsigned_or_revoked && snapshot_has_unsigned_or_revoked(&to_snap) {
        policy_violations.push(String::from(
            "target patch introduces unsigned or revoked mod source with --fail-on-unsigned-or-revoked enabled",
        ));
    }
    if options.fail_on_blocked
        && to_snap.preflight_audit.verdict == ModManifestLockfileDeltaPreflightVerdict::Blocked
    {
        policy_violations.push(String::from(
            "target patch preflight_audit verdict is Blocked with --fail-on-blocked enabled",
        ));
    }
    if let Some(max_d) = options.max_deltas
        && to_snap.stats.total_changes > max_d
    {
        policy_violations.push(format!(
            "target patch total_changes {} exceeds --max-deltas {max_d}",
            to_snap.stats.total_changes
        ));
    }
    if let Some(max_f) = options.max_findings
        && to_snap.preflight_audit.findings.len() > max_f
    {
        policy_violations.push(format!(
            "target patch findings {} exceeds --max-findings {max_f}",
            to_snap.preflight_audit.findings.len()
        ));
    }

    let policy_ok = policy_violations.is_empty();
    Ok(ModManifestLockfileDeltaPatchStoreDiffReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.to_string_lossy().into_owned(),
        from_spec: options.from.clone(),
        to_spec: options.to.clone(),
        changed,
        policy_ok,
        from_summary: from_snap.summary(),
        to_summary: to_snap.summary(),
        diff,
        policy_violations,
    })
}

fn evaluate_audit_item(
    role: &str,
    file_name: &str,
    snap: &ModManifestLockfileDeltaPatchSnapshot,
    options: &ModManifestLockfileDeltaPatchStoreAuditOptions,
) -> ModManifestLockfileDeltaPatchStoreAuditItem {
    let has_engine_version_change = snap.engine_version_delta.is_some();
    let has_protected_entry_downgrade = snapshot_has_protected_entry_downgrade(snap);
    let has_protected_entry_removal = snapshot_has_protected_entry_removal(snap);
    let has_protected_mod_set_removal = snapshot_has_protected_mod_set_removal(snap);
    let has_unsigned_or_revoked = snapshot_has_unsigned_or_revoked(snap);

    let mut violations = Vec::new();
    if snap.preflight_audit.verdict == ModManifestLockfileDeltaPreflightVerdict::Blocked
        && !options.allow_blocked
    {
        violations.push(format!(
            "{role}({file_name}): preflight_audit verdict is Blocked"
        ));
    }
    if snap.preflight_audit.verdict == ModManifestLockfileDeltaPreflightVerdict::Warning
        && !options.allow_warning
        && options.strict
    {
        violations.push(format!(
            "{role}({file_name}): strict audit rejects Warning verdict"
        ));
    }
    if has_engine_version_change && !options.allow_engine_version_change {
        violations.push(format!(
            "{role}({file_name}): modifies engine_version_delta without --allow-engine-version-change"
        ));
    }
    if has_protected_entry_downgrade && !options.allow_protected_entry_downgrade {
        violations.push(format!(
            "{role}({file_name}): downgrades protected/pinned lock entry without --allow-protected-entry-downgrade"
        ));
    }
    if has_protected_entry_removal && !options.allow_protected_entry_removal {
        violations.push(format!(
            "{role}({file_name}): removes protected/pinned lock entry without --allow-protected-entry-removal"
        ));
    }
    if has_protected_mod_set_removal && !options.allow_protected_mod_set_removal {
        violations.push(format!(
            "{role}({file_name}): removes protected_mod_ids entry without --allow-protected-mod-set-removal"
        ));
    }
    if has_unsigned_or_revoked && !options.allow_unsigned_or_revoked {
        violations.push(format!(
            "{role}({file_name}): contains unsigned or revoked mod source without --allow-unsigned-or-revoked"
        ));
    }
    if options.require_approval_notes && snap.approval_notes.is_empty() {
        violations.push(format!(
            "{role}({file_name}): approval_notes is empty with --require-approval-notes enabled"
        ));
    }
    if let Some(max_d) = options.max_deltas
        && snap.stats.total_changes > max_d
    {
        violations.push(format!(
            "{role}({file_name}): total_changes {} exceeds --max-deltas {max_d}",
            snap.stats.total_changes
        ));
    }
    if let Some(max_f) = options.max_findings
        && snap.preflight_audit.findings.len() > max_f
    {
        violations.push(format!(
            "{role}({file_name}): findings {} exceeds --max-findings {max_f}",
            snap.preflight_audit.findings.len()
        ));
    }

    let ok = violations.is_empty();
    ModManifestLockfileDeltaPatchStoreAuditItem {
        role: role.to_owned(),
        file_name: file_name.to_owned(),
        sequence: snap.sequence,
        patch_id: snap.patch_id.clone(),
        verdict: snap.preflight_audit.verdict,
        total_changes: snap.stats.total_changes,
        finding_count: snap.preflight_audit.findings.len(),
        has_engine_version_change,
        has_protected_entry_downgrade,
        has_protected_entry_removal,
        has_protected_mod_set_removal,
        has_unsigned_or_revoked,
        approval_notes_count: snap.approval_notes.len(),
        ok,
        violations,
    }
}

/// 执行 `audit` 子命令。
pub fn audit_mod_manifest_lockfile_delta_patch_store_cli(
    options: &ModManifestLockfileDeltaPatchStoreAuditOptions,
) -> Result<ModManifestLockfileDeltaPatchStoreAuditReport, HubError> {
    let scan = scan_store_dir(&options.store_dir)
        .map_err(|msg| io_format_error("MMLDPS_STORE_SCAN_FAILED", &msg, options.format))?;

    let mut items = Vec::new();
    let mut violations = Vec::new();

    if scan.active_exists {
        let snap = read_and_validate_snapshot_file(&scan.active_path).map_err(|msg| {
            verify_failed_error(
                "MMLDPS_ACTIVE_INVALID",
                &format!("active snapshot invalid during audit: {msg}"),
                options.format,
            )
        })?;
        let item = evaluate_audit_item(
            "active",
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME,
            &snap,
            options,
        );
        violations.extend(item.violations.iter().cloned());
        items.push(item);
    }

    for (seq, file_name, path) in &scan.history_entries {
        let snap = read_and_validate_snapshot_file(path).map_err(|msg| {
            verify_failed_error(
                "MMLDPS_HISTORY_INVALID",
                &format!("history {file_name} invalid during audit: {msg}"),
                options.format,
            )
        })?;
        if snap.sequence != *seq {
            return Err(verify_failed_error(
                "MMLDPS_SEQUENCE_MISMATCH",
                &format!(
                    "history {file_name} sequence {seq} mismatches snapshot.sequence {}",
                    snap.sequence
                ),
                options.format,
            ));
        }
        let item = evaluate_audit_item("history", file_name, &snap, options);
        violations.extend(item.violations.iter().cloned());
        items.push(item);
    }

    if options.strict {
        if !scan.quarantine_files.is_empty() {
            violations.push(format!(
                "strict audit rejects {} quarantine file(s)",
                scan.quarantine_files.len()
            ));
        }
        if !scan.temp_files.is_empty() {
            violations.push(format!(
                "strict audit rejects {} temp residual file(s)",
                scan.temp_files.len()
            ));
        }
        if !scan.backup_files.is_empty() {
            violations.push(format!(
                "strict audit rejects {} backup residual file(s)",
                scan.backup_files.len()
            ));
        }
        if !scan.unexpected_files.is_empty() {
            violations.push(format!(
                "strict audit rejects {} unexpected file(s)",
                scan.unexpected_files.len()
            ));
        }
    }

    let audited_count = items.len();
    let violation_count = violations.len();
    let ok = violations.is_empty();
    Ok(ModManifestLockfileDeltaPatchStoreAuditReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.to_string_lossy().into_owned(),
        ok,
        strict: options.strict,
        audited_count,
        violation_count,
        items,
        violations,
    })
}

/// 执行 `prune` 子命令（始终保护当前活跃快照对应序号的历史文件）。
pub fn prune_mod_manifest_lockfile_delta_patch_store_cli(
    options: &ModManifestLockfileDeltaPatchStorePruneOptions,
) -> Result<ModManifestLockfileDeltaPatchStorePruneReport, HubError> {
    if options.keep_history > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(io_format_error(
            "MMLDPS_INVALID_ARG",
            &format!(
                "--keep-history {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT}",
                options.keep_history
            ),
            options.format,
        ));
    }
    if options.keep_quarantine > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(io_format_error(
            "MMLDPS_INVALID_ARG",
            &format!(
                "--keep-quarantine {} exceeds max {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT}",
                options.keep_quarantine
            ),
            options.format,
        ));
    }

    let scan = scan_store_dir(&options.store_dir)
        .map_err(|msg| io_format_error("MMLDPS_STORE_SCAN_FAILED", &msg, options.format))?;

    let active_sequence = if scan.active_exists {
        read_and_validate_snapshot_file(&scan.active_path)
            .ok()
            .map(|s| s.sequence)
    } else {
        None
    };

    let mut kept_history_sequences = Vec::new();
    let mut candidate_paths: Vec<(String, PathBuf)> = Vec::new();

    // 保留最新的 keep_history 条历史记录 + 始终保护 active_sequence
    let total_hist = scan.history_entries.len();
    let drop_prefix = total_hist.saturating_sub(options.keep_history);
    for (idx, (seq, file_name, path)) in scan.history_entries.iter().enumerate() {
        let keep_by_window = idx >= drop_prefix;
        let protected_active = active_sequence == Some(*seq);
        if keep_by_window || protected_active {
            kept_history_sequences.push(*seq);
        } else {
            candidate_paths.push((
                format!("{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}"),
                path.clone(),
            ));
        }
    }

    let mut kept_quarantine_files = Vec::new();
    let total_q = scan.quarantine_files.len();
    let drop_q = total_q.saturating_sub(options.keep_quarantine);
    let q_dir = options
        .store_dir
        .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    for (idx, file_name) in scan.quarantine_files.iter().enumerate() {
        if idx >= drop_q {
            kept_quarantine_files.push(file_name.clone());
        } else {
            candidate_paths.push((
                format!("{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{file_name}"),
                q_dir.join(file_name),
            ));
        }
    }

    if options.remove_temp {
        for rel in &scan.temp_files {
            candidate_paths.push((rel.clone(), options.store_dir.join(rel)));
        }
    }
    if options.remove_backup {
        for rel in &scan.backup_files {
            candidate_paths.push((rel.clone(), options.store_dir.join(rel)));
        }
    }

    candidate_paths.sort_by(|a, b| a.0.cmp(&b.0));
    let candidate_files: Vec<String> = candidate_paths.iter().map(|(r, _)| r.clone()).collect();
    let mut deleted_files = Vec::new();

    if !options.dry_run {
        for (rel, path) in &candidate_paths {
            fs::remove_file(path).map_err(|err| {
                io_format_error(
                    "MMLDPS_PRUNE_IO_FAILED",
                    &format!("failed to delete {}: {err}", path.display()),
                    options.format,
                )
            })?;
            deleted_files.push(rel.clone());
        }
    }

    Ok(ModManifestLockfileDeltaPatchStorePruneReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.to_string_lossy().into_owned(),
        dry_run: options.dry_run,
        keep_history: options.keep_history,
        keep_quarantine: options.keep_quarantine,
        active_sequence,
        candidate_files,
        deleted_files,
        kept_history_sequences,
        kept_quarantine_files,
    })
}

// ============================================================================
// CLI 参数解析与子命令分发
// ============================================================================

/// 返回 `mod-manifest-lockfile-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_manifest_lockfile_delta_patch_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store diff (<store_dir> | --store <store_dir>) --from <seq|path|active> --to <seq|path|active> [--fail-on-change] [--fail-on-engine-version-change] [--fail-on-protected-entry-downgrade] [--fail-on-protected-entry-removal] [--fail-on-protected-mod-set-removal] [--fail-on-unsigned-or-revoked] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store audit (<store_dir> | --store <store_dir>) [--strict] [--allow-warning] [--allow-blocked] [--allow-engine-version-change] [--allow-protected-entry-downgrade] [--allow-protected-entry-removal] [--allow-protected-mod-set-removal] [--allow-unsigned-or-revoked] [--require-approval-notes] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-manifest-lockfile-delta-patch-store prune (<store_dir> | --store <store_dir>) [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
    )
}

/// 分发并执行 `mod-manifest-lockfile-delta-patch-store` 子命令。
pub fn run_mod_manifest_lockfile_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let Some((action, rest)) = args.split_first() else {
        return Err(io_format_error(
            "MMLDPS_MISSING_ACTION",
            "missing action (expected inspect|verify|diff|audit|prune)",
            fallback_fmt,
        ));
    };

    match action.as_str() {
        "-h" | "--help" | "help" => {
            Ok(mod_manifest_lockfile_delta_patch_store_usage_text().to_owned())
        }
        "inspect" => {
            let opts = parse_inspect_args(rest)?;
            let report = inspect_mod_manifest_lockfile_delta_patch_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest)?;
            let report = verify_mod_manifest_lockfile_delta_patch_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.ok {
                Ok(rendered)
            } else {
                Err(HubError::ModManifestLockfileDeltaPatchStoreVerifyFailed {
                    code: "MMLDPS_VERIFY_FAILED",
                    report: rendered,
                })
            }
        }
        "diff" => {
            let opts = parse_diff_args(rest)?;
            let report = diff_mod_manifest_lockfile_delta_patch_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.policy_ok {
                Ok(rendered)
            } else {
                Err(HubError::ModManifestLockfileDeltaPatchStoreAuditViolation {
                    code: "MMLDPS_DIFF_POLICY_VIOLATION",
                    report: rendered,
                })
            }
        }
        "audit" => {
            let opts = parse_audit_args(rest)?;
            let report = audit_mod_manifest_lockfile_delta_patch_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.ok {
                Ok(rendered)
            } else {
                Err(HubError::ModManifestLockfileDeltaPatchStoreAuditViolation {
                    code: "MMLDPS_AUDIT_VIOLATION",
                    report: rendered,
                })
            }
        }
        "prune" => {
            let opts = parse_prune_args(rest)?;
            let report = prune_mod_manifest_lockfile_delta_patch_store_cli(&opts)?;
            let rendered = render_prune_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        other => Err(io_format_error(
            "MMLDPS_UNKNOWN_ACTION",
            &format!("unknown action {other:?} (expected inspect|verify|diff|audit|prune)"),
            fallback_fmt,
        )),
    }
}

fn detect_requested_format(args: &[String]) -> ModManifestLockfileDeltaPatchStoreOutputFormat {
    let mut i = 0usize;
    let mut fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(i + 1) {
                    if val == "json" {
                        fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Json;
                    } else if val == "ron" {
                        fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron;
                    } else if val == "text" {
                        fmt = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    fmt
}

fn parse_format_value(
    val: &str,
    fallback: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<ModManifestLockfileDeltaPatchStoreOutputFormat, HubError> {
    match val {
        "text" => Ok(ModManifestLockfileDeltaPatchStoreOutputFormat::Text),
        "json" => Ok(ModManifestLockfileDeltaPatchStoreOutputFormat::Json),
        "ron" => Ok(ModManifestLockfileDeltaPatchStoreOutputFormat::Ron),
        other => Err(io_format_error(
            "MMLDPS_INVALID_FORMAT",
            &format!("invalid --format {other:?} (expected text|json|ron)"),
            fallback,
        )),
    }
}

fn parse_usize_arg(
    flag: &str,
    val: &str,
    fallback: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    val.parse::<usize>().map_err(|err| {
        io_format_error(
            "MMLDPS_INVALID_ARG",
            &format!("invalid integer for {flag}: {val:?} ({err})"),
            fallback,
        )
    })
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fallback: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        io_format_error(
            "MMLDPS_MISSING_ARG_VALUE",
            &format!("missing value for {flag}"),
            fallback,
        )
    })
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    fallback: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        io_format_error(
            "MMLDPS_MISSING_STORE_DIR",
            "missing <store_dir> (or --store <store_dir>)",
            fallback,
        )
    })
}

fn parse_inspect_args(
    args: &[String],
) -> Result<ModManifestLockfileDeltaPatchStoreInspectOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--store", fallback,
                )?))
            }
            "--format" => {
                format = parse_format_value(
                    next_arg_value(args, &mut i, "--format", fallback)?,
                    fallback,
                )?
            }
            "--json" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--out", fallback,
                )?))
            }
            arg if arg.starts_with('-') => {
                return Err(io_format_error(
                    "MMLDPS_UNKNOWN_FLAG",
                    &format!("unknown flag for inspect: {arg}"),
                    fallback,
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_error(
                        "MMLDPS_UNEXPECTED_ARG",
                        &format!("unexpected positional argument: {positional}"),
                        fallback,
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    Ok(ModManifestLockfileDeltaPatchStoreInspectOptions {
        store_dir: require_store_dir(store_dir, fallback)?,
        format,
        out_path,
    })
}

fn parse_verify_args(
    args: &[String],
) -> Result<ModManifestLockfileDeltaPatchStoreVerifyOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut require_active = false;
    let mut require_contiguous_sequence = false;
    let mut require_chain = false;
    let mut format = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--store", fallback,
                )?))
            }
            "--strict" => strict = true,
            "--require-active" => require_active = true,
            "--require-contiguous-sequence" => require_contiguous_sequence = true,
            "--require-chain" => require_chain = true,
            "--format" => {
                format = parse_format_value(
                    next_arg_value(args, &mut i, "--format", fallback)?,
                    fallback,
                )?
            }
            "--json" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--out", fallback,
                )?))
            }
            arg if arg.starts_with('-') => {
                return Err(io_format_error(
                    "MMLDPS_UNKNOWN_FLAG",
                    &format!("unknown flag for verify: {arg}"),
                    fallback,
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_error(
                        "MMLDPS_UNEXPECTED_ARG",
                        &format!("unexpected positional argument: {positional}"),
                        fallback,
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    Ok(ModManifestLockfileDeltaPatchStoreVerifyOptions {
        store_dir: require_store_dir(store_dir, fallback)?,
        strict,
        require_active,
        require_contiguous_sequence,
        require_chain,
        format,
        out_path,
    })
}

fn parse_diff_args(
    args: &[String],
) -> Result<ModManifestLockfileDeltaPatchStoreDiffOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut fail_on_change = false;
    let mut fail_on_engine_version_change = false;
    let mut fail_on_protected_entry_downgrade = false;
    let mut fail_on_protected_entry_removal = false;
    let mut fail_on_protected_mod_set_removal = false;
    let mut fail_on_unsigned_or_revoked = false;
    let mut fail_on_blocked = false;
    let mut max_deltas: Option<usize> = None;
    let mut max_findings: Option<usize> = None;
    let mut format = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--store", fallback,
                )?))
            }
            "--from" => from = Some(next_arg_value(args, &mut i, "--from", fallback)?.to_owned()),
            "--to" => to = Some(next_arg_value(args, &mut i, "--to", fallback)?.to_owned()),
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-engine-version-change" => fail_on_engine_version_change = true,
            "--fail-on-protected-entry-downgrade" => fail_on_protected_entry_downgrade = true,
            "--fail-on-protected-entry-removal" => fail_on_protected_entry_removal = true,
            "--fail-on-protected-mod-set-removal" => fail_on_protected_mod_set_removal = true,
            "--fail-on-unsigned-or-revoked" => fail_on_unsigned_or_revoked = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--max-deltas" => {
                let v = next_arg_value(args, &mut i, "--max-deltas", fallback)?;
                max_deltas = Some(parse_usize_arg("--max-deltas", v, fallback)?);
            }
            "--max-findings" => {
                let v = next_arg_value(args, &mut i, "--max-findings", fallback)?;
                max_findings = Some(parse_usize_arg("--max-findings", v, fallback)?);
            }
            "--format" => {
                format = parse_format_value(
                    next_arg_value(args, &mut i, "--format", fallback)?,
                    fallback,
                )?
            }
            "--json" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--out", fallback,
                )?))
            }
            arg if arg.starts_with('-') => {
                return Err(io_format_error(
                    "MMLDPS_UNKNOWN_FLAG",
                    &format!("unknown flag for diff: {arg}"),
                    fallback,
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_error(
                        "MMLDPS_UNEXPECTED_ARG",
                        &format!("unexpected positional argument: {positional}"),
                        fallback,
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    let from = from.ok_or_else(|| {
        io_format_error("MMLDPS_MISSING_FROM", "missing required --from", fallback)
    })?;
    let to =
        to.ok_or_else(|| io_format_error("MMLDPS_MISSING_TO", "missing required --to", fallback))?;
    Ok(ModManifestLockfileDeltaPatchStoreDiffOptions {
        store_dir: require_store_dir(store_dir, fallback)?,
        from,
        to,
        fail_on_change,
        fail_on_engine_version_change,
        fail_on_protected_entry_downgrade,
        fail_on_protected_entry_removal,
        fail_on_protected_mod_set_removal,
        fail_on_unsigned_or_revoked,
        fail_on_blocked,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_audit_args(
    args: &[String],
) -> Result<ModManifestLockfileDeltaPatchStoreAuditOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut allow_warning = false;
    let mut allow_blocked = false;
    let mut allow_engine_version_change = false;
    let mut allow_protected_entry_downgrade = false;
    let mut allow_protected_entry_removal = false;
    let mut allow_protected_mod_set_removal = false;
    let mut allow_unsigned_or_revoked = false;
    let mut require_approval_notes = false;
    let mut max_deltas: Option<usize> = None;
    let mut max_findings: Option<usize> = None;
    let mut format = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--store", fallback,
                )?))
            }
            "--strict" => strict = true,
            "--allow-warning" => allow_warning = true,
            "--allow-blocked" => allow_blocked = true,
            "--allow-engine-version-change" => allow_engine_version_change = true,
            "--allow-protected-entry-downgrade" => allow_protected_entry_downgrade = true,
            "--allow-protected-entry-removal" => allow_protected_entry_removal = true,
            "--allow-protected-mod-set-removal" => allow_protected_mod_set_removal = true,
            "--allow-unsigned-or-revoked" => allow_unsigned_or_revoked = true,
            "--require-approval-notes" => require_approval_notes = true,
            "--max-deltas" => {
                let v = next_arg_value(args, &mut i, "--max-deltas", fallback)?;
                max_deltas = Some(parse_usize_arg("--max-deltas", v, fallback)?);
            }
            "--max-findings" => {
                let v = next_arg_value(args, &mut i, "--max-findings", fallback)?;
                max_findings = Some(parse_usize_arg("--max-findings", v, fallback)?);
            }
            "--format" => {
                format = parse_format_value(
                    next_arg_value(args, &mut i, "--format", fallback)?,
                    fallback,
                )?
            }
            "--json" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--out", fallback,
                )?))
            }
            arg if arg.starts_with('-') => {
                return Err(io_format_error(
                    "MMLDPS_UNKNOWN_FLAG",
                    &format!("unknown flag for audit: {arg}"),
                    fallback,
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_error(
                        "MMLDPS_UNEXPECTED_ARG",
                        &format!("unexpected positional argument: {positional}"),
                        fallback,
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    Ok(ModManifestLockfileDeltaPatchStoreAuditOptions {
        store_dir: require_store_dir(store_dir, fallback)?,
        strict,
        allow_warning,
        allow_blocked,
        allow_engine_version_change,
        allow_protected_entry_downgrade,
        allow_protected_entry_removal,
        allow_protected_mod_set_removal,
        allow_unsigned_or_revoked,
        require_approval_notes,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_prune_args(
    args: &[String],
) -> Result<ModManifestLockfileDeltaPatchStorePruneOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut keep_history = MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut keep_quarantine = MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut remove_temp = false;
    let mut remove_backup = false;
    let mut dry_run = true;
    let mut saw_apply = false;
    let mut saw_dry_run = false;
    let mut format = ModManifestLockfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--store", fallback,
                )?))
            }
            "--keep-history" => {
                let v = next_arg_value(args, &mut i, "--keep-history", fallback)?;
                keep_history = parse_usize_arg("--keep-history", v, fallback)?;
            }
            "--keep-quarantine" => {
                let v = next_arg_value(args, &mut i, "--keep-quarantine", fallback)?;
                keep_quarantine = parse_usize_arg("--keep-quarantine", v, fallback)?;
            }
            "--remove-temp" => remove_temp = true,
            "--remove-backup" => remove_backup = true,
            "--apply" => {
                saw_apply = true;
                dry_run = false;
            }
            "--dry-run" => {
                saw_dry_run = true;
                dry_run = true;
            }
            "--format" => {
                format = parse_format_value(
                    next_arg_value(args, &mut i, "--format", fallback)?,
                    fallback,
                )?
            }
            "--json" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModManifestLockfileDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args, &mut i, "--out", fallback,
                )?))
            }
            arg if arg.starts_with('-') => {
                return Err(io_format_error(
                    "MMLDPS_UNKNOWN_FLAG",
                    &format!("unknown flag for prune: {arg}"),
                    fallback,
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_error(
                        "MMLDPS_UNEXPECTED_ARG",
                        &format!("unexpected positional argument: {positional}"),
                        fallback,
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }
    if saw_apply && saw_dry_run {
        return Err(io_format_error(
            "MMLDPS_CONFLICTING_FLAGS",
            "cannot specify both --apply and --dry-run",
            fallback,
        ));
    }
    Ok(ModManifestLockfileDeltaPatchStorePruneOptions {
        store_dir: require_store_dir(store_dir, fallback)?,
        keep_history,
        keep_quarantine,
        remove_temp,
        remove_backup,
        dry_run,
        format,
        out_path,
    })
}

// ============================================================================
// 原子写盘与错误格式化
// ============================================================================

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create parent dir {} failed: {err}", parent.display()))?;
    }
    let seq = ATOMIC_OUT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(
        ".{file_name}.{}.{seq}{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX}",
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|err| format!("create temp file {} failed: {err}", tmp_path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|err| format!("write temp file {} failed: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("sync temp file {} failed: {err}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "atomic rename {} -> {} failed: {err}",
            tmp_path.display(),
            path.display()
        )
    })
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        atomic_write_text(path, rendered)
            .map_err(|msg| io_format_error("MMLDPS_OUT_WRITE_FAILED", &msg, format))?;
    }
    Ok(())
}

fn format_error_payload(
    code: &str,
    message: &str,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => format!(
            "{{\"schema_version\":{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"ok\":false,\"code\":{},\"message\":{}}}",
            escape_json(code),
            escape_json(message),
        ),
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    ok: false,\n    code: {},\n    message: {},\n)\n",
            escape_ron_str(code),
            escape_ron_str(message),
        ),
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            format!("error[{code}]: {message}")
        }
    }
}

fn io_format_error(
    code: &'static str,
    message: &str,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModManifestLockfileDeltaPatchStoreIoOrFormatError {
        code,
        report: format_error_payload(code, message, format),
    }
}

fn verify_failed_error(
    code: &'static str,
    message: &str,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModManifestLockfileDeltaPatchStoreVerifyFailed {
        code,
        report: format_error_payload(code, message, format),
    }
}

// ============================================================================
// 报告渲染（text / json / ron）
// ============================================================================

fn render_summary_json(out: &mut String, s: &ModManifestLockfileDeltaPatchSummary) {
    let _ = write!(
        out,
        "{{\"patch_id\":{},\"sequence\":{},\"workspace_id\":{},\"base_revision\":{},\"target_revision\":{},\"engine_version_changed\":{},\"total_changes\":{},\"verdict\":{},\"finding_count\":{},\"payload_blake3_hex\":{},\"content_blake3_hex\":{},\"previous_snapshot_blake3_hex\":",
        escape_json(&s.patch_id),
        s.sequence,
        escape_json(&s.workspace_id),
        s.base_revision,
        s.target_revision,
        s.engine_version_changed,
        s.total_changes,
        escape_json(s.verdict.as_str()),
        s.finding_count,
        escape_json(&s.payload_blake3_hex),
        escape_json(&s.content_blake3_hex),
    );
    write_json_opt_str(out, s.previous_snapshot_blake3_hex.as_deref());
    out.push('}');
}

fn render_summary_ron(out: &mut String, indent: usize, s: &ModManifestLockfileDeltaPatchSummary) {
    push_indent(out, indent);
    let _ = writeln!(out, "patch_id: {},", escape_ron_str(&s.patch_id));
    push_indent(out, indent);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, indent);
    let _ = writeln!(out, "workspace_id: {},", escape_ron_str(&s.workspace_id));
    push_indent(out, indent);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, indent);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, indent);
    let _ = writeln!(out, "engine_version_changed: {},", s.engine_version_changed);
    push_indent(out, indent);
    let _ = writeln!(out, "total_changes: {},", s.total_changes);
    push_indent(out, indent);
    let _ = writeln!(out, "verdict: {},", s.verdict.as_str());
    push_indent(out, indent);
    let _ = writeln!(out, "finding_count: {},", s.finding_count);
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "payload_blake3_hex: {},",
        escape_ron_str(&s.payload_blake3_hex)
    );
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        escape_ron_str(&s.content_blake3_hex)
    );
    write_ron_opt_str_field(
        out,
        indent,
        "previous_snapshot_blake3_hex",
        s.previous_snapshot_blake3_hex.as_deref(),
    );
}

fn write_ron_str_vec_field(out: &mut String, indent: usize, field: &str, items: &[String]) {
    push_indent(out, indent);
    if items.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in items {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{},", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn render_inspect_report(
    report: &ModManifestLockfileDeltaPatchStoreInspectReport,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "action: inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "active_status: {}", report.active_status.as_str());
            if let Some(s) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_patch: {} (seq={}, verdict={}, changes={})",
                    s.patch_id,
                    s.sequence,
                    s.verdict.as_str(),
                    s.total_changes
                );
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(out, "history_count: {}", report.history_items.len());
            for item in &report.history_items {
                let _ = writeln!(
                    out,
                    "  seq={} file={} status={}",
                    item.sequence,
                    item.file_name,
                    item.status.as_str()
                );
            }
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(out, "temp_count: {}", report.temp_files.len());
            let _ = writeln!(out, "backup_count: {}", report.backup_files.len());
            let _ = writeln!(out, "unexpected_count: {}", report.unexpected_files.len());
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"inspect\",\"store_dir\":{},\"active_status\":{},\"active_summary\":",
                report.schema_version,
                escape_json(&report.store_dir),
                escape_json(report.active_status.as_str()),
            );
            match &report.active_summary {
                Some(s) => render_summary_json(&mut out, s),
                None => out.push_str("null"),
            }
            out.push_str(",\"active_error\":");
            write_json_opt_str(&mut out, report.active_error.as_deref());
            out.push_str(",\"history_items\":[");
            for (idx, item) in report.history_items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"sequence\":{},\"file_name\":{},\"status\":{},\"summary\":",
                    item.sequence,
                    escape_json(&item.file_name),
                    escape_json(item.status.as_str()),
                );
                match &item.summary {
                    Some(s) => render_summary_json(&mut out, s),
                    None => out.push_str("null"),
                }
                out.push_str(",\"error\":");
                write_json_opt_str(&mut out, item.error.as_deref());
                out.push('}');
            }
            out.push_str("],\"quarantine_files\":");
            write_json_string_list(&mut out, &report.quarantine_files);
            out.push_str(",\"temp_files\":");
            write_json_string_list(&mut out, &report.temp_files);
            out.push_str(",\"backup_files\":");
            write_json_string_list(&mut out, &report.backup_files);
            out.push_str(",\"unexpected_files\":");
            write_json_string_list(&mut out, &report.unexpected_files);
            out.push('}');
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"inspect\",\n");
            let _ = writeln!(out, "    store_dir: {},", escape_ron_str(&report.store_dir));
            let _ = writeln!(
                out,
                "    active_status: {},",
                escape_ron_str(report.active_status.as_str())
            );
            match &report.active_summary {
                Some(s) => {
                    out.push_str("    active_summary: Some((\n");
                    render_summary_ron(&mut out, 2, s);
                    out.push_str("    )),\n");
                }
                None => out.push_str("    active_summary: None,\n"),
            }
            write_ron_opt_str_field(&mut out, 1, "active_error", report.active_error.as_deref());
            if report.history_items.is_empty() {
                out.push_str("    history_items: [],\n");
            } else {
                out.push_str("    history_items: [\n");
                for item in &report.history_items {
                    out.push_str("        (\n");
                    let _ = writeln!(out, "            sequence: {},", item.sequence);
                    let _ = writeln!(
                        out,
                        "            file_name: {},",
                        escape_ron_str(&item.file_name)
                    );
                    let _ = writeln!(
                        out,
                        "            status: {},",
                        escape_ron_str(item.status.as_str())
                    );
                    match &item.summary {
                        Some(s) => {
                            out.push_str("            summary: Some((\n");
                            render_summary_ron(&mut out, 4, s);
                            out.push_str("            )),\n");
                        }
                        None => out.push_str("            summary: None,\n"),
                    }
                    write_ron_opt_str_field(&mut out, 3, "error", item.error.as_deref());
                    out.push_str("        ),\n");
                }
                out.push_str("    ],\n");
            }
            write_ron_str_vec_field(&mut out, 1, "quarantine_files", &report.quarantine_files);
            write_ron_str_vec_field(&mut out, 1, "temp_files", &report.temp_files);
            write_ron_str_vec_field(&mut out, 1, "backup_files", &report.backup_files);
            write_ron_str_vec_field(&mut out, 1, "unexpected_files", &report.unexpected_files);
            out.push_str(")\n");
            out
        }
    }
}

fn render_verify_report(
    report: &ModManifestLockfileDeltaPatchStoreVerifyReport,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "action: verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "ok: {}", report.ok);
            let _ = writeln!(out, "active_status: {}", report.active_status.as_str());
            let _ = writeln!(
                out,
                "history_valid: {}/{}",
                report.history_valid, report.history_checked
            );
            for f in &report.failures {
                let _ = writeln!(out, "failure: {f}");
            }
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"verify\",\"store_dir\":{},\"ok\":{},\"strict\":{},\"require_active\":{},\"require_contiguous_sequence\":{},\"require_chain\":{},\"active_status\":{},\"history_checked\":{},\"history_valid\":{},\"quarantine_files\":",
                report.schema_version,
                escape_json(&report.store_dir),
                report.ok,
                report.strict,
                report.require_active,
                report.require_contiguous_sequence,
                report.require_chain,
                escape_json(report.active_status.as_str()),
                report.history_checked,
                report.history_valid,
            );
            write_json_string_list(&mut out, &report.quarantine_files);
            out.push_str(",\"temp_files\":");
            write_json_string_list(&mut out, &report.temp_files);
            out.push_str(",\"backup_files\":");
            write_json_string_list(&mut out, &report.backup_files);
            out.push_str(",\"unexpected_files\":");
            write_json_string_list(&mut out, &report.unexpected_files);
            out.push_str(",\"file_checks\":[");
            for (idx, fc) in report.file_checks.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"role\":{},\"file_name\":{},\"sequence\":",
                    escape_json(&fc.role),
                    escape_json(&fc.file_name),
                );
                match fc.sequence {
                    Some(s) => {
                        let _ = write!(out, "{s}");
                    }
                    None => out.push_str("null"),
                }
                let _ = write!(
                    out,
                    ",\"status\":{},\"patch_id\":",
                    escape_json(fc.status.as_str())
                );
                write_json_opt_str(&mut out, fc.patch_id.as_deref());
                out.push_str(",\"payload_blake3_hex\":");
                write_json_opt_str(&mut out, fc.payload_blake3_hex.as_deref());
                out.push_str(",\"content_blake3_hex\":");
                write_json_opt_str(&mut out, fc.content_blake3_hex.as_deref());
                out.push_str(",\"error\":");
                write_json_opt_str(&mut out, fc.error.as_deref());
                out.push('}');
            }
            out.push_str("],\"failures\":");
            write_json_string_list(&mut out, &report.failures);
            out.push('}');
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"verify\",\n");
            let _ = writeln!(out, "    store_dir: {},", escape_ron_str(&report.store_dir));
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(out, "    require_active: {},", report.require_active);
            let _ = writeln!(
                out,
                "    require_contiguous_sequence: {},",
                report.require_contiguous_sequence
            );
            let _ = writeln!(out, "    require_chain: {},", report.require_chain);
            let _ = writeln!(
                out,
                "    active_status: {},",
                escape_ron_str(report.active_status.as_str())
            );
            let _ = writeln!(out, "    history_checked: {},", report.history_checked);
            let _ = writeln!(out, "    history_valid: {},", report.history_valid);
            write_ron_str_vec_field(&mut out, 1, "quarantine_files", &report.quarantine_files);
            write_ron_str_vec_field(&mut out, 1, "temp_files", &report.temp_files);
            write_ron_str_vec_field(&mut out, 1, "backup_files", &report.backup_files);
            write_ron_str_vec_field(&mut out, 1, "unexpected_files", &report.unexpected_files);
            write_ron_str_vec_field(&mut out, 1, "failures", &report.failures);
            out.push_str(")\n");
            out
        }
    }
}

fn render_diff_report(
    report: &ModManifestLockfileDeltaPatchStoreDiffReport,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "action: diff");
            let _ = writeln!(
                out,
                "from: {} (seq={})",
                report.from_spec, report.diff.from_sequence
            );
            let _ = writeln!(
                out,
                "to: {} (seq={})",
                report.to_spec, report.diff.to_sequence
            );
            let _ = writeln!(out, "changed: {}", report.changed);
            let _ = writeln!(out, "policy_ok: {}", report.policy_ok);
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff.diff_blake3_hex);
            let _ = writeln!(out, "entry_count: {}", report.diff.entries.len());
            for e in &report.diff.entries {
                let _ = writeln!(
                    out,
                    "  [{}] {}:{} ({:?} -> {:?})",
                    e.kind.as_str(),
                    e.scope,
                    e.key,
                    e.from_summary,
                    e.to_summary
                );
            }
            for v in &report.policy_violations {
                let _ = writeln!(out, "violation: {v}");
            }
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"diff\",\"store_dir\":{},\"from_spec\":{},\"to_spec\":{},\"changed\":{},\"policy_ok\":{},\"from_summary\":",
                report.schema_version,
                escape_json(&report.store_dir),
                escape_json(&report.from_spec),
                escape_json(&report.to_spec),
                report.changed,
                report.policy_ok,
            );
            render_summary_json(&mut out, &report.from_summary);
            out.push_str(",\"to_summary\":");
            render_summary_json(&mut out, &report.to_summary);
            let _ = write!(
                out,
                ",\"diff\":{{\"from_sequence\":{},\"to_sequence\":{},\"from_patch_id\":{},\"to_patch_id\":{},\"diff_blake3_hex\":{},\"entries\":[",
                report.diff.from_sequence,
                report.diff.to_sequence,
                escape_json(&report.diff.from_patch_id),
                escape_json(&report.diff.to_patch_id),
                escape_json(&report.diff.diff_blake3_hex),
            );
            for (idx, e) in report.diff.entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"scope\":{},\"key\":{},\"kind\":{},\"from_summary\":",
                    escape_json(&e.scope),
                    escape_json(&e.key),
                    escape_json(e.kind.as_str()),
                );
                write_json_opt_str(&mut out, e.from_summary.as_deref());
                out.push_str(",\"to_summary\":");
                write_json_opt_str(&mut out, e.to_summary.as_deref());
                out.push('}');
            }
            out.push_str("]},\"policy_violations\":");
            write_json_string_list(&mut out, &report.policy_violations);
            out.push('}');
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"diff\",\n");
            let _ = writeln!(out, "    store_dir: {},", escape_ron_str(&report.store_dir));
            let _ = writeln!(out, "    from_spec: {},", escape_ron_str(&report.from_spec));
            let _ = writeln!(out, "    to_spec: {},", escape_ron_str(&report.to_spec));
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    policy_ok: {},", report.policy_ok);
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                escape_ron_str(&report.diff.diff_blake3_hex)
            );
            let _ = writeln!(out, "    entry_count: {},", report.diff.entries.len());
            write_ron_str_vec_field(&mut out, 1, "policy_violations", &report.policy_violations);
            out.push_str(")\n");
            out
        }
    }
}

fn render_audit_report(
    report: &ModManifestLockfileDeltaPatchStoreAuditReport,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "action: audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "ok: {}", report.ok);
            let _ = writeln!(out, "audited_count: {}", report.audited_count);
            let _ = writeln!(out, "violation_count: {}", report.violation_count);
            for v in &report.violations {
                let _ = writeln!(out, "violation: {v}");
            }
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"audit\",\"store_dir\":{},\"ok\":{},\"strict\":{},\"audited_count\":{},\"violation_count\":{},\"items\":[",
                report.schema_version,
                escape_json(&report.store_dir),
                report.ok,
                report.strict,
                report.audited_count,
                report.violation_count,
            );
            for (idx, item) in report.items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"role\":{},\"file_name\":{},\"sequence\":{},\"patch_id\":{},\"verdict\":{},\"total_changes\":{},\"finding_count\":{},\"has_engine_version_change\":{},\"has_protected_entry_downgrade\":{},\"has_protected_entry_removal\":{},\"has_protected_mod_set_removal\":{},\"has_unsigned_or_revoked\":{},\"approval_notes_count\":{},\"ok\":{},\"violations\":",
                    escape_json(&item.role),
                    escape_json(&item.file_name),
                    item.sequence,
                    escape_json(&item.patch_id),
                    escape_json(item.verdict.as_str()),
                    item.total_changes,
                    item.finding_count,
                    item.has_engine_version_change,
                    item.has_protected_entry_downgrade,
                    item.has_protected_entry_removal,
                    item.has_protected_mod_set_removal,
                    item.has_unsigned_or_revoked,
                    item.approval_notes_count,
                    item.ok,
                );
                write_json_string_list(&mut out, &item.violations);
                out.push('}');
            }
            out.push_str("],\"violations\":");
            write_json_string_list(&mut out, &report.violations);
            out.push('}');
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"audit\",\n");
            let _ = writeln!(out, "    store_dir: {},", escape_ron_str(&report.store_dir));
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(out, "    audited_count: {},", report.audited_count);
            let _ = writeln!(out, "    violation_count: {},", report.violation_count);
            write_ron_str_vec_field(&mut out, 1, "violations", &report.violations);
            out.push_str(")\n");
            out
        }
    }
}

fn render_prune_report(
    report: &ModManifestLockfileDeltaPatchStorePruneReport,
    format: ModManifestLockfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModManifestLockfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "action: prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "dry_run: {}", report.dry_run);
            let _ = writeln!(out, "candidates: {}", report.candidate_files.len());
            let _ = writeln!(out, "deleted: {}", report.deleted_files.len());
            for f in &report.candidate_files {
                let _ = writeln!(out, "  candidate: {f}");
            }
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"prune\",\"store_dir\":{},\"dry_run\":{},\"keep_history\":{},\"keep_quarantine\":{},\"active_sequence\":",
                report.schema_version,
                escape_json(&report.store_dir),
                report.dry_run,
                report.keep_history,
                report.keep_quarantine,
            );
            match report.active_sequence {
                Some(seq) => {
                    let _ = write!(out, "{seq}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"candidate_files\":");
            write_json_string_list(&mut out, &report.candidate_files);
            out.push_str(",\"deleted_files\":");
            write_json_string_list(&mut out, &report.deleted_files);
            out.push_str(",\"kept_history_sequences\":[");
            for (idx, seq) in report.kept_history_sequences.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{seq}");
            }
            out.push_str("],\"kept_quarantine_files\":");
            write_json_string_list(&mut out, &report.kept_quarantine_files);
            out.push('}');
            out
        }
        ModManifestLockfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"prune\",\n");
            let _ = writeln!(out, "    store_dir: {},", escape_ron_str(&report.store_dir));
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    keep_history: {},", report.keep_history);
            let _ = writeln!(out, "    keep_quarantine: {},", report.keep_quarantine);
            match report.active_sequence {
                Some(seq) => {
                    let _ = writeln!(out, "    active_sequence: Some({seq}),");
                }
                None => out.push_str("    active_sequence: None,\n"),
            }
            write_ron_str_vec_field(&mut out, 1, "candidate_files", &report.candidate_files);
            write_ron_str_vec_field(&mut out, 1, "deleted_files", &report.deleted_files);
            write_ron_str_vec_field(
                &mut out,
                1,
                "kept_quarantine_files",
                &report.kept_quarantine_files,
            );
            out.push_str(")\n");
            out
        }
    }
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_entry(
        mod_id: &str,
        version: &str,
        lock_level: ModManifestLockfileDeltaLockLevel,
        sig_status: ModManifestLockfileDeltaSignatureStatus,
    ) -> ModManifestLockfileDeltaEntryRecord {
        let mut assets = BTreeMap::new();
        assets.insert(
            String::from("scripts/init.lua"),
            ModManifestLockfileDeltaAssetChecksum {
                byte_len: 1024,
                content_blake3_hex: hex64('a'),
            },
        );
        let (signer, sig) = if sig_status.requires_signature_material() {
            (Some(hex64('b')), Some(hex64('c')))
        } else {
            (None, None)
        };
        let mut tags = BTreeSet::new();
        tags.insert(String::from("core"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("channel"), String::from("stable"));
        ModManifestLockfileDeltaEntryRecord {
            mod_id: mod_id.to_owned(),
            version: version.to_owned(),
            load_order: 10,
            lock_level,
            manifest_blake3_hex: hex64('1'),
            content_blake3_hex: hex64('2'),
            assets,
            source: ModManifestLockfileDeltaSourceRecord {
                source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
                source_uri: format!("https://registry.unbound.dev/mods/{mod_id}/{version}.umd"),
                signature_status: sig_status,
                signer_fingerprint_hex: signer,
                signature_blake3_hex: sig,
            },
            compat: ModManifestLockfileDeltaCompatConstraint {
                min_engine_version: String::from("0.1.0"),
                max_engine_version: Some(String::from("0.9.0")),
            },
            dependencies: vec![ModManifestLockfileDeltaDependencyRef {
                mod_id: String::from("std.runtime"),
                min_version: String::from("1.0.0"),
                optional: false,
            }],
            tags,
            metadata,
        }
    }

    fn sample_clean_snapshot(
        patch_id: &str,
        seq: u64,
        prev: Option<String>,
    ) -> ModManifestLockfileDeltaPatchSnapshot {
        let mut entry_deltas = BTreeMap::new();
        entry_deltas.insert(
            String::from("mod.alpha"),
            ModManifestLockfileDeltaEntryChange {
                mod_id: String::from("mod.alpha"),
                kind: ModManifestLockfileDeltaOpKind::Add,
                before: None,
                after: Some(sample_entry(
                    "mod.alpha",
                    "1.0.0",
                    ModManifestLockfileDeltaLockLevel::Standard,
                    ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
                )),
            },
        );
        let mut notes = BTreeMap::new();
        notes.insert(String::from("approved_by"), String::from("release-bot"));
        ModManifestLockfileDeltaPatchSnapshot::build(ModManifestLockfileDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence: seq,
            workspace_id: String::from("ws.main"),
            base_revision: seq,
            target_revision: seq + 1,
            base_snapshot_blake3_hex: hex64('3'),
            target_snapshot_blake3_hex: hex64('4'),
            previous_snapshot_blake3_hex: prev,
            author: String::from("mod-ops"),
            reason: String::from("add alpha mod"),
            engine_version_delta: None,
            entry_deltas,
            protected_mod_deltas: BTreeMap::new(),
            approval_notes: notes,
        })
        .expect("build clean snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_preserve_double_layer_digests() {
        let snap = sample_clean_snapshot("patch-001", 1, None);
        let ron = serialize_mod_manifest_lockfile_snapshot_to_canonical_ron(&snap);
        assert!(ron.ends_with('\n'));
        assert!(!ron.contains('\r'));
        let from_ron = parse_mod_manifest_lockfile_snapshot_from_ron(&ron).expect("parse ron");
        assert_eq!(from_ron, snap);

        let json = serialize_mod_manifest_lockfile_snapshot_to_canonical_json(&snap);
        let from_json = parse_mod_manifest_lockfile_snapshot_from_json(&json).expect("parse json");
        assert_eq!(from_json, snap);
    }

    #[test]
    fn tampered_payload_or_content_digest_is_rejected() {
        let snap = sample_clean_snapshot("patch-tamper", 1, None);
        let ron = serialize_mod_manifest_lockfile_snapshot_to_canonical_ron(&snap);
        let tampered = ron.replace("add alpha mod", "evil alpha mod");
        let err = parse_mod_manifest_lockfile_snapshot_from_ron(&tampered)
            .expect_err("tampered ron must fail");
        assert!(err.contains("content_blake3_hex mismatch"));
    }

    #[test]
    fn preflight_audit_flags_protected_downgrade_removal_and_engine_version() {
        let before = sample_entry(
            "core.kernel",
            "1.0.0",
            ModManifestLockfileDeltaLockLevel::Protected,
            ModManifestLockfileDeltaSignatureStatus::PinnedKeySignature,
        );
        let mut after = before.clone();
        after.lock_level = ModManifestLockfileDeltaLockLevel::Standard;

        let mut entry_deltas = BTreeMap::new();
        entry_deltas.insert(
            String::from("core.kernel"),
            ModManifestLockfileDeltaEntryChange {
                mod_id: String::from("core.kernel"),
                kind: ModManifestLockfileDeltaOpKind::Update,
                before: Some(before),
                after: Some(after),
            },
        );
        entry_deltas.insert(
            String::from("core.pinned"),
            ModManifestLockfileDeltaEntryChange {
                mod_id: String::from("core.pinned"),
                kind: ModManifestLockfileDeltaOpKind::Remove,
                before: Some(sample_entry(
                    "core.pinned",
                    "1.0.0",
                    ModManifestLockfileDeltaLockLevel::Pinned,
                    ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
                )),
                after: None,
            },
        );
        let mut protected_mod_deltas = BTreeMap::new();
        protected_mod_deltas.insert(
            String::from("core.kernel"),
            ModManifestLockfileDeltaProtectedModChange {
                mod_id: String::from("core.kernel"),
                kind: ModManifestLockfileDeltaProtectedModOpKind::Remove,
            },
        );

        let snap = ModManifestLockfileDeltaPatchSnapshot::build(
            ModManifestLockfileDeltaPatchBuildParams {
                patch_id: String::from("patch-blocked"),
                sequence: 2,
                workspace_id: String::from("ws.main"),
                base_revision: 2,
                target_revision: 3,
                base_snapshot_blake3_hex: hex64('5'),
                target_snapshot_blake3_hex: hex64('6'),
                previous_snapshot_blake3_hex: None,
                author: String::from("mod-ops"),
                reason: String::from("emergency downgrade"),
                engine_version_delta: Some(ModManifestLockfileDeltaEngineVersionChange {
                    before: String::from("0.1.0"),
                    after: String::from("0.2.0"),
                }),
                entry_deltas,
                protected_mod_deltas,
                approval_notes: BTreeMap::new(),
            },
        )
        .expect("build blocked snapshot");

        assert_eq!(
            snap.preflight_audit.verdict,
            ModManifestLockfileDeltaPreflightVerdict::Blocked
        );
        let codes: BTreeSet<&str> = snap
            .preflight_audit
            .findings
            .iter()
            .map(|f| f.code.as_str())
            .collect();
        assert!(codes.contains("ENGINE_VERSION_CHANGED"));
        assert!(codes.contains("PROTECTED_ENTRY_DOWNGRADE"));
        assert!(codes.contains("PROTECTED_ENTRY_REMOVAL"));
        assert!(codes.contains("PROTECTED_MOD_SET_REMOVAL"));
        assert!(snapshot_has_protected_entry_downgrade(&snap));
        assert!(snapshot_has_protected_entry_removal(&snap));
        assert!(snapshot_has_protected_mod_set_removal(&snap));
    }

    #[test]
    fn history_filename_and_diff_determinism() {
        let name = mod_manifest_lockfile_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_mod_manifest_lockfile_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_manifest_lockfile_delta_patch_history_sequence(
                "seq_00000000000000000000.ron"
            ),
            None
        );

        let s1 = sample_clean_snapshot("patch-001", 1, None);
        let s2 = sample_clean_snapshot("patch-002", 2, Some(s1.content_blake3_hex.clone()));
        let d1 = compute_mod_manifest_lockfile_delta_patch_diff(&s1, &s2);
        let d2 = compute_mod_manifest_lockfile_delta_patch_diff(&s1, &s2);
        assert_eq!(d1, d2);
        assert!(d1.entries.is_empty());
        assert_eq!(d1.diff_blake3_hex.len(), 64);
    }
}

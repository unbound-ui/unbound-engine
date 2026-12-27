//! Mod 沙箱安全证明与信任基线增量补丁存储（`ModSandboxAttestationDeltaPatchStore`）
//! 离线校验、差异比对、全量历史时间线合规审计与安全修剪 CLI（Spec #293）。
//!
//! 职责边界：
//! - 严格遵循 `crates/unbound-engine-hub` 零 `unbound-engine-persist` 依赖的 crate 边界，
//!   在本地实现与 `crates/unbound-engine-persist/src/mod_sandbox_attestation_delta_patch_store.rs`
//!   逐字节对齐的数据结构、双层域隔离 BLAKE3 摘要校验算法、规范 LF RON 编解码与严格 RON/JSON 解析器；
//! - 提供 `inspect`、`verify`（含 `--strict` 与 `--seq`）、`diff`（含门禁失败开关）、
//!   `audit`（全量历史时间线合规审计）、`prune`（保护活跃快照，支持 `--max-history`/`--max-quarantine`/`--clean-tmp`/`--dry-run`）
//!   五大离线子操作；
//! - 支持 `--format text|json|ron`、`--json`、`--ron` 以及 `--out <path>` 原子落盘（临时文件 + `sync_all` + `rename`）；
//! - 严格零外部新依赖、零浮点数、零墙钟时间，全量使用 `BTreeMap` / `BTreeSet`；
//! - 退出码严格隔离：`126`（校验失败）、`127`（审计/差异门禁违规）、`128`（I/O、缺失目录/序号或参数/格式错误）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::json::ParsedJson;
use crate::{
    EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
};

// ============================================================================
// 公开常量（与 unbound-engine-persist 逐字节对齐）
// ============================================================================

/// Mod 沙箱安全证明增量补丁快照 Schema 版本号。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// CLI 报告 JSON/RON 包装 Schema 版本号。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
/// 存储默认子目录名。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_DIR_NAME: &str =
    "mod_sandbox_attestation_delta_patches";
/// 当前活跃补丁快照文件名。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_sandbox_attestation_delta_patch.ron";
/// 有界历史环目录名。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离目录名。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 快照文件扩展名。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 原子写入临时文件后缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 活跃快照备份文件后缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离区损坏文件后缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
/// 默认历史环最大保留条数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史环硬上限。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离区最大保留条数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区硬上限。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单文件最大允许字节数（4 MiB）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单补丁最大变更条目总数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单补丁预检审计最大发现条数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁/基线标识最小长度。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 3;
/// 补丁/基线标识最大长度。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;
/// 信任链允许最大深度。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH: u8 = 8;
/// 备注/原因字段最大字节长度。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN: usize = 256;
/// RON 解析最大嵌套深度。
pub const MAX_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_RON_DEPTH: usize = 64;

/// 基线快照 BLAKE3 域分离前缀（与 persist 逐字节一致）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_baseline.v1";
/// 增量补丁业务载荷 BLAKE3 域分离前缀（与 persist 逐字节一致）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.payload.v1";
/// 增量补丁封装快照 BLAKE3 域分离前缀（与 persist 逐字节一致）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.snapshot.v1";
/// 双快照结构化差异 BLAKE3 域分离前缀（与 persist 逐字节一致）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.diff.v1";
/// Hub CLI 离线报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-attestation-delta-patch-store-cli:v1\0";

const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const ISSUER_ID_MAX_LEN: usize = 128;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 领域枚举与数据结构（与 persist 逐字段对齐）
// ============================================================================

/// Mod 沙箱信任等级（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaTrustTier {
    /// 未受信任。
    Untrusted,
    /// 社区级信任。
    Community,
    /// 已验证级信任。
    Verified,
    /// 官方级信任。
    Official,
    /// 核心系统级信任。
    CoreSystem,
}

impl ModSandboxAttestationDeltaTrustTier {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "Untrusted",
            Self::Community => "Community",
            Self::Verified => "Verified",
            Self::Official => "Official",
            Self::CoreSystem => "CoreSystem",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Untrusted" => Ok(Self::Untrusted),
            "Community" => Ok(Self::Community),
            "Verified" => Ok(Self::Verified),
            "Official" => Ok(Self::Official),
            "CoreSystem" => Ok(Self::CoreSystem),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaTrustTier `{other}`"
            )),
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaTrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 签名与证书链强度策略（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaSignaturePolicy {
    /// 仅内容摘要校验。
    DigestOnly,
    /// 单 Ed25519 签名。
    Ed25519,
    /// 多签 Ed25519 门限签名。
    Ed25519MultiSig,
    /// 硬件根信任证书链。
    HardwareRooted,
}

impl ModSandboxAttestationDeltaSignaturePolicy {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigestOnly => "DigestOnly",
            Self::Ed25519 => "Ed25519",
            Self::Ed25519MultiSig => "Ed25519MultiSig",
            Self::HardwareRooted => "HardwareRooted",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "DigestOnly" => Ok(Self::DigestOnly),
            "Ed25519" => Ok(Self::Ed25519),
            "Ed25519MultiSig" => Ok(Self::Ed25519MultiSig),
            "HardwareRooted" => Ok(Self::HardwareRooted),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaSignaturePolicy `{other}`"
            )),
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaSignaturePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 信任锚与安全证明条目的受保护锁定策略（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaLockPolicy {
    /// 普通可变更条目。
    Unlocked,
    /// 受保护条目，变更/删除或降级锁定需审批门禁放行。
    Protected,
    /// 不可变核心条目，变更/删除或降级锁定需显式不可变覆写许可。
    Immutable,
}

impl ModSandboxAttestationDeltaLockPolicy {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::Protected => "Protected",
            Self::Immutable => "Immutable",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Unlocked" => Ok(Self::Unlocked),
            "Protected" => Ok(Self::Protected),
            "Immutable" => Ok(Self::Immutable),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaLockPolicy `{other}`"
            )),
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaLockPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 撤销目标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRevocationTargetKind {
    /// 按安全证明摘要撤销。
    AttestationDigest,
    /// 按 Mod 包摘要撤销。
    PackageDigest,
    /// 按 Mod 标识撤销。
    ModId,
    /// 按签发者标识撤销。
    IssuerId,
}

impl ModSandboxAttestationDeltaRevocationTargetKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "AttestationDigest",
            Self::PackageDigest => "PackageDigest",
            Self::ModId => "ModId",
            Self::IssuerId => "IssuerId",
        }
    }

    /// 返回规范键前缀。
    #[must_use]
    pub const fn key_prefix(self) -> &'static str {
        match self {
            Self::AttestationDigest => "attestation_digest",
            Self::PackageDigest => "package_digest",
            Self::ModId => "mod_id",
            Self::IssuerId => "issuer_id",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "AttestationDigest" => Ok(Self::AttestationDigest),
            "PackageDigest" => Ok(Self::PackageDigest),
            "ModId" => Ok(Self::ModId),
            "IssuerId" => Ok(Self::IssuerId),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaRevocationTargetKind `{other}`"
            )),
        }
    }
}

/// 撤销严重级别（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRevocationSeverity {
    /// 提示级撤销。
    Advisory,
    /// 高危撤销。
    High,
    /// 严重安全事件撤销。
    Critical,
}

impl ModSandboxAttestationDeltaRevocationSeverity {
    /// 是否属于高危撤销（`High` 或 `Critical`）。
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "Advisory",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Advisory" => Ok(Self::Advisory),
            "High" => Ok(Self::High),
            "Critical" => Ok(Self::Critical),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaRevocationSeverity `{other}`"
            )),
        }
    }
}

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaOpKind {
    /// 新增条目。
    Add,
    /// 更新既有条目。
    Update,
    /// 移除既有条目。
    Remove,
}

impl ModSandboxAttestationDeltaOpKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaOpKind `{other}`"
            )),
        }
    }
}

/// 预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaAuditStatus {
    /// 通过预检。
    Approved,
    /// 带告警通过。
    Warning,
    /// 被阻断，禁止自动应用。
    Blocked,
}

impl ModSandboxAttestationDeltaAuditStatus {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    /// 严格解析规范字符串表示。
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaAuditStatus `{other}`"
            )),
        }
    }
}

/// 信任锚定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaTrustAnchor {
    /// 信任锚唯一标识。
    pub anchor_id: String,
    /// 签发者标识。
    pub issuer_id: String,
    /// 公钥 BLAKE3 摘要（64 位小写十六进制）。
    pub public_key_digest_blake3_hex: String,
    /// 信任锚最高可授予的信任等级。
    pub trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 信任锚要求的最低签名策略。
    pub signature_policy: ModSandboxAttestationDeltaSignaturePolicy,
    /// 证书链最大深度（`1..=8`）。
    pub max_chain_depth: u8,
    /// 锁定保护策略。
    pub lock_policy: ModSandboxAttestationDeltaLockPolicy,
    /// 允许签发的 Mod ID 前缀集合（为空表示不限前缀）。
    pub allowed_mod_prefixes: BTreeSet<String>,
    /// 审计备注。
    pub notes: String,
}

/// 单条 Mod 安全证明记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRecord {
    /// Mod 标识。
    pub mod_id: String,
    /// 签发者标识（须与关联信任锚一致）。
    pub issuer_id: String,
    /// 关联信任锚标识。
    pub anchor_id: String,
    /// 安全证明摘要（64 位小写十六进制）。
    pub attestation_digest_blake3_hex: String,
    /// Mod 包内容摘要（64 位小写十六进制）。
    pub package_digest_blake3_hex: String,
    /// 沙箱策略摘要（64 位小写十六进制）。
    pub policy_digest_blake3_hex: String,
    /// 签发逻辑纪元。
    pub issued_epoch: u64,
    /// 有效截止逻辑纪元（须 `>= issued_epoch`）。
    pub valid_until_epoch: u64,
    /// 证明授予的信任等级。
    pub trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 证明使用的签名策略。
    pub signature_policy: ModSandboxAttestationDeltaSignaturePolicy,
    /// 锁定保护策略。
    pub lock_policy: ModSandboxAttestationDeltaLockPolicy,
    /// 审计备注。
    pub notes: String,
}

/// 撤销定位键。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModSandboxAttestationDeltaRevocationKey {
    /// 撤销目标类型。
    pub kind: ModSandboxAttestationDeltaRevocationTargetKind,
    /// 撤销目标值。
    pub target: String,
}

impl ModSandboxAttestationDeltaRevocationKey {
    /// 构造规范字符串键（`<kind_prefix>:<target>`）。
    #[must_use]
    pub fn canonical_key(&self) -> String {
        format!("{}:{}", self.kind.key_prefix(), self.target)
    }
}

/// 撤销条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRevocationEntry {
    /// 撤销定位键。
    pub key: ModSandboxAttestationDeltaRevocationKey,
    /// 撤销严重级别。
    pub severity: ModSandboxAttestationDeltaRevocationSeverity,
    /// 撤销生效逻辑纪元。
    pub revoked_at_epoch: u64,
    /// 撤销原因。
    pub reason: String,
}

/// 信任锚增量变更条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaTrustAnchorDelta {
    /// 目标信任锚标识。
    pub anchor_id: String,
    /// 变更操作类型。
    pub op: ModSandboxAttestationDeltaOpKind,
    /// 变更前锚点（`Update`/`Remove` 必填，`Add` 必须为 `None`）。
    pub before_anchor: Option<ModSandboxAttestationDeltaTrustAnchor>,
    /// 变更后锚点（`Add`/`Update` 必填，`Remove` 必须为 `None`）。
    pub after_anchor: Option<ModSandboxAttestationDeltaTrustAnchor>,
    /// 变更原因。
    pub reason: String,
}

/// 安全证明记录增量变更条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRecordDelta {
    /// 目标 Mod 标识。
    pub mod_id: String,
    /// 变更操作类型。
    pub op: ModSandboxAttestationDeltaOpKind,
    /// 变更前证明记录。
    pub before_record: Option<ModSandboxAttestationDeltaRecord>,
    /// 变更后证明记录。
    pub after_record: Option<ModSandboxAttestationDeltaRecord>,
    /// 变更原因。
    pub reason: String,
}

/// 撤销条目增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRevocationDelta {
    /// 规范撤销键（须与 `before_entry`/`after_entry` 的 `key.canonical_key()` 一致）。
    pub revocation_key: String,
    /// 变更操作类型。
    pub op: ModSandboxAttestationDeltaOpKind,
    /// 变更前撤销条目。
    pub before_entry: Option<ModSandboxAttestationDeltaRevocationEntry>,
    /// 变更后撤销条目。
    pub after_entry: Option<ModSandboxAttestationDeltaRevocationEntry>,
    /// 变更原因。
    pub reason: String,
}

/// 预检审计单条发现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaAuditFinding {
    /// 诊断码。
    pub code: String,
    /// 关联目标标识。
    pub target_id: String,
    /// 是否阻断自动应用。
    pub blocking: bool,
    /// 诊断说明。
    pub message: String,
}

/// 预检审计摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPreflightAudit {
    /// 预检总体状态。
    pub status: ModSandboxAttestationDeltaAuditStatus,
    /// 触及受保护信任锚数量。
    pub protected_anchors_touched: u32,
    /// 触及受保护安全证明数量。
    pub protected_attestations_touched: u32,
    /// 触及不可变条目数量。
    pub immutable_items_touched: u32,
    /// 信任等级降级次数。
    pub trust_tier_downgrades: u32,
    /// 签名策略降级次数。
    pub signature_policy_downgrades: u32,
    /// 撤销回滚/降级次数。
    pub revocation_rollbacks: u32,
    /// 高危撤销移除次数。
    pub high_risk_revocation_removals: u32,
    /// 详细发现列表。
    pub findings: Vec<ModSandboxAttestationDeltaAuditFinding>,
}

impl Default for ModSandboxAttestationDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: ModSandboxAttestationDeltaAuditStatus::Approved,
            protected_anchors_touched: 0,
            protected_attestations_touched: 0,
            immutable_items_touched: 0,
            trust_tier_downgrades: 0,
            signature_policy_downgrades: 0,
            revocation_rollbacks: 0,
            high_risk_revocation_removals: 0,
            findings: Vec::new(),
        }
    }
}

/// 补丁统计计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStats {
    /// 新增信任锚数。
    pub anchors_added: u32,
    /// 更新信任锚数。
    pub anchors_updated: u32,
    /// 移除信任锚数。
    pub anchors_removed: u32,
    /// 新增安全证明数。
    pub attestations_added: u32,
    /// 更新安全证明数。
    pub attestations_updated: u32,
    /// 移除安全证明数。
    pub attestations_removed: u32,
    /// 新增撤销条目数。
    pub revocations_added: u32,
    /// 更新撤销条目数。
    pub revocations_updated: u32,
    /// 移除撤销条目数。
    pub revocations_removed: u32,
    /// 变更条目总数。
    pub total_deltas: u32,
}

/// 构造增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchBuildParams {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调序号（须 `>= 1`）。
    pub sequence: u64,
    /// 确定性逻辑时间戳（tick，非墙钟）。
    pub logical_timestamp_ticks: u64,
    /// 目标基线标识。
    pub base_baseline_id: String,
    /// 预期基线序号。
    pub base_baseline_sequence: u64,
    /// 预期基线 BLAKE3 摘要。
    pub base_baseline_blake3_hex: String,
    /// 预期基线最低信任等级。
    pub base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 应用后目标基线序号。
    pub target_baseline_sequence: u64,
    /// 应用后目标最低信任等级。
    pub target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 信任锚增量表。
    pub anchor_deltas: BTreeMap<String, ModSandboxAttestationDeltaTrustAnchorDelta>,
    /// 安全证明增量表。
    pub attestation_deltas: BTreeMap<String, ModSandboxAttestationDeltaRecordDelta>,
    /// 撤销列表增量表。
    pub revocation_deltas: BTreeMap<String, ModSandboxAttestationDeltaRevocationDelta>,
    /// 预检审计结果。
    pub preflight_audit: ModSandboxAttestationDeltaPreflightAudit,
    /// 补丁备注。
    pub notes: String,
}

/// 持久化增量补丁快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchSnapshot {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调序号。
    pub sequence: u64,
    /// 确定性逻辑时间戳（tick）。
    pub logical_timestamp_ticks: u64,
    /// 基线标识。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 基线摘要（64 位小写十六进制）。
    pub base_baseline_blake3_hex: String,
    /// 基线最低信任等级。
    pub base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 目标最低信任等级。
    pub target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 信任锚增量表。
    pub anchor_deltas: BTreeMap<String, ModSandboxAttestationDeltaTrustAnchorDelta>,
    /// 安全证明增量表。
    pub attestation_deltas: BTreeMap<String, ModSandboxAttestationDeltaRecordDelta>,
    /// 撤销列表增量表。
    pub revocation_deltas: BTreeMap<String, ModSandboxAttestationDeltaRevocationDelta>,
    /// 增量统计。
    pub stats: ModSandboxAttestationDeltaPatchStats,
    /// 预检审计。
    pub preflight_audit: ModSandboxAttestationDeltaPreflightAudit,
    /// 补丁备注。
    pub notes: String,
    /// 内层业务载荷域分离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层快照封装域分离 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 历史环快照轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchSummary {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调序号。
    pub sequence: u64,
    /// 逻辑时间戳。
    pub logical_timestamp_ticks: u64,
    /// 目标基线标识。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 基线最低信任等级。
    pub base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 目标最低信任等级。
    pub target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 总变更数。
    pub total_deltas: u32,
    /// 预检审计状态。
    pub audit_status: ModSandboxAttestationDeltaAuditStatus,
    /// 内层载荷摘要。
    pub payload_blake3_hex: String,
    /// 外层快照摘要。
    pub content_blake3_hex: String,
}

/// 快照差异变化类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaPatchDiffChangeKind {
    /// 新增变更项。
    Added,
    /// 修改变更项。
    Modified,
    /// 移除变更项。
    Removed,
}

impl ModSandboxAttestationDeltaPatchDiffChangeKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Removed => "Removed",
        }
    }
}

/// 单条快照差异明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchDiffEntry {
    /// 所属域（`trust_anchor` / `attestation` / `revocation`）。
    pub domain: String,
    /// 条目标识。
    pub target_id: String,
    /// 差异类型。
    pub change: ModSandboxAttestationDeltaPatchDiffChangeKind,
    /// 前一快照操作类型。
    pub before_op: Option<ModSandboxAttestationDeltaOpKind>,
    /// 后一快照操作类型。
    pub after_op: Option<ModSandboxAttestationDeltaOpKind>,
}

/// 两版增量补丁快照之间的确定性结构化差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchDiff {
    /// 起始序号。
    pub from_sequence: u64,
    /// 目标序号。
    pub to_sequence: u64,
    /// 起始补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 起始外层摘要。
    pub from_content_blake3_hex: String,
    /// 目标外层摘要。
    pub to_content_blake3_hex: String,
    /// 最低信任等级目标策略是否发生变化。
    pub minimum_trust_tier_changed: bool,
    /// 结构化差异明细（按域与目标 ID 确定性排序）。
    pub entries: Vec<ModSandboxAttestationDeltaPatchDiffEntry>,
    /// 新增条数。
    pub added_count: usize,
    /// 修改条数。
    pub modified_count: usize,
    /// 移除条数。
    pub removed_count: usize,
    /// 差异内容 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModSandboxAttestationDeltaPatchDiff {
    /// 是否完全无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.minimum_trust_tier_changed && self.entries.is_empty()
    }

    /// 返回总差异条数。
    #[must_use]
    pub fn total_change_count(&self) -> usize {
        self.entries.len()
    }
}

// ============================================================================
// 校验、构造与双层 BLAKE3 摘要（与 persist 逐字节对齐）
// ============================================================================

/// 校验补丁标识合法性。
pub fn validate_mod_sandbox_attestation_delta_patch_id(patch_id: &str) -> Result<(), String> {
    validate_slug_identifier("patch_id", patch_id)
}

/// 校验基线标识合法性。
pub fn validate_mod_sandbox_attestation_baseline_id(baseline_id: &str) -> Result<(), String> {
    validate_slug_identifier("baseline_id", baseline_id)
}

/// 校验 Mod 标识合法性（与 `unbound-engine-persist::mod_fingerprint::validate_mod_id` 对齐）。
pub fn validate_mod_sandbox_attestation_mod_id(mod_id: &str) -> Result<(), String> {
    let bytes = mod_id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "mod_id `{mod_id}` length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod_id `{mod_id}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod_id `{mod_id}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_slug_identifier(field: &'static str, value: &str) -> Result<(), String> {
    let len = value.len();
    if !(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN
        ..=MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN)
        .contains(&len)
    {
        return Err(format!(
            "{field} `{value}` length must be in {}..={}",
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN,
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN
        ));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "{field} `{value}` must start with an ASCII alphanumeric character"
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(format!(
                "{field} `{value}` only lowercase ASCII alphanumeric, '-', '_', and '.' are allowed"
            ));
        }
    }
    if value.contains("..") {
        return Err(format!("{field} `{value}` must not contain '..'"));
    }
    Ok(())
}

fn validate_issuer_id(field: &'static str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > ISSUER_ID_MAX_LEN || value.trim() != value {
        return Err(format!(
            "{field} `{value}` must be non-empty, <= {ISSUER_ID_MAX_LEN} bytes, with no leading/trailing space"
        ));
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!(
            "{field} `{value}` must not contain control characters"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, digest: &str) -> Result<(), String> {
    if digest.len() != DIGEST_HEX_LEN
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{field} `{digest}` must be {DIGEST_HEX_LEN}-char lowercase hex"
        ));
    }
    Ok(())
}

fn validate_bounded_text(field: &'static str, text: &str) -> Result<(), String> {
    if text.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(format!(
            "{field} length {} exceeds max {}",
            text.len(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN
        ));
    }
    if text.bytes().any(|b| b == 0) {
        return Err(format!("{field} must not contain NUL bytes"));
    }
    Ok(())
}

fn validate_trust_anchor(anchor: &ModSandboxAttestationDeltaTrustAnchor) -> Result<(), String> {
    validate_slug_identifier("anchor_id", &anchor.anchor_id)?;
    validate_issuer_id("issuer_id", &anchor.issuer_id)?;
    validate_digest_hex(
        "public_key_digest_blake3_hex",
        &anchor.public_key_digest_blake3_hex,
    )?;
    if anchor.max_chain_depth == 0
        || anchor.max_chain_depth > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH
    {
        return Err(format!(
            "anchor '{}' max_chain_depth {} must be in 1..={}",
            anchor.anchor_id,
            anchor.max_chain_depth,
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH
        ));
    }
    for prefix in &anchor.allowed_mod_prefixes {
        if prefix.is_empty()
            || prefix.len() > 64
            || !prefix.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(format!(
                "allowed_mod_prefixes `{prefix}` is invalid for anchor '{}'",
                anchor.anchor_id
            ));
        }
    }
    validate_bounded_text("anchor.notes", &anchor.notes)?;
    Ok(())
}

fn validate_attestation_record(record: &ModSandboxAttestationDeltaRecord) -> Result<(), String> {
    validate_mod_sandbox_attestation_mod_id(&record.mod_id)?;
    validate_issuer_id("issuer_id", &record.issuer_id)?;
    validate_slug_identifier("anchor_id", &record.anchor_id)?;
    validate_digest_hex(
        "attestation_digest_blake3_hex",
        &record.attestation_digest_blake3_hex,
    )?;
    validate_digest_hex(
        "package_digest_blake3_hex",
        &record.package_digest_blake3_hex,
    )?;
    validate_digest_hex("policy_digest_blake3_hex", &record.policy_digest_blake3_hex)?;
    if record.valid_until_epoch < record.issued_epoch {
        return Err(format!(
            "attestation '{}' valid_until_epoch {} < issued_epoch {}",
            record.mod_id, record.valid_until_epoch, record.issued_epoch
        ));
    }
    validate_bounded_text("attestation.notes", &record.notes)?;
    Ok(())
}

fn validate_revocation_key(key: &ModSandboxAttestationDeltaRevocationKey) -> Result<(), String> {
    match key.kind {
        ModSandboxAttestationDeltaRevocationTargetKind::AttestationDigest
        | ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest => {
            validate_digest_hex("revocation.target", &key.target)
        }
        ModSandboxAttestationDeltaRevocationTargetKind::ModId => {
            validate_mod_sandbox_attestation_mod_id(&key.target)
        }
        ModSandboxAttestationDeltaRevocationTargetKind::IssuerId => {
            validate_issuer_id("revocation.target", &key.target)
        }
    }
}

fn validate_revocation_entry(
    entry: &ModSandboxAttestationDeltaRevocationEntry,
) -> Result<(), String> {
    validate_revocation_key(&entry.key)?;
    if entry.reason.trim().is_empty() {
        return Err(format!(
            "revocation '{}' reason must not be empty",
            entry.key.canonical_key()
        ));
    }
    validate_bounded_text("revocation.reason", &entry.reason)?;
    Ok(())
}

fn validate_anchor_delta(delta: &ModSandboxAttestationDeltaTrustAnchorDelta) -> Result<(), String> {
    validate_slug_identifier("anchor_id", &delta.anchor_id)?;
    validate_bounded_text("anchor_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_anchor.is_some() || delta.after_anchor.is_none() {
                return Err(format!(
                    "anchor Add delta '{}' requires only after_anchor",
                    delta.anchor_id
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_anchor, &delta.after_anchor) else {
                return Err(format!(
                    "anchor Update delta '{}' requires both before_anchor and after_anchor",
                    delta.anchor_id
                ));
            };
            if before == after {
                return Err(format!(
                    "anchor Update delta '{}' is a no-op",
                    delta.anchor_id
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_anchor.is_none() || delta.after_anchor.is_some() {
                return Err(format!(
                    "anchor Remove delta '{}' requires only before_anchor",
                    delta.anchor_id
                ));
            }
        }
    }
    if let Some(before) = &delta.before_anchor {
        if before.anchor_id != delta.anchor_id {
            return Err(format!(
                "before_anchor.anchor_id mismatch for '{}'",
                delta.anchor_id
            ));
        }
        validate_trust_anchor(before)?;
    }
    if let Some(after) = &delta.after_anchor {
        if after.anchor_id != delta.anchor_id {
            return Err(format!(
                "after_anchor.anchor_id mismatch for '{}'",
                delta.anchor_id
            ));
        }
        validate_trust_anchor(after)?;
    }
    Ok(())
}

fn validate_record_delta(delta: &ModSandboxAttestationDeltaRecordDelta) -> Result<(), String> {
    validate_mod_sandbox_attestation_mod_id(&delta.mod_id)?;
    validate_bounded_text("attestation_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_record.is_some() || delta.after_record.is_none() {
                return Err(format!(
                    "attestation Add delta '{}' requires only after_record",
                    delta.mod_id
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_record, &delta.after_record) else {
                return Err(format!(
                    "attestation Update delta '{}' requires both before_record and after_record",
                    delta.mod_id
                ));
            };
            if before == after {
                return Err(format!(
                    "attestation Update delta '{}' is a no-op",
                    delta.mod_id
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_record.is_none() || delta.after_record.is_some() {
                return Err(format!(
                    "attestation Remove delta '{}' requires only before_record",
                    delta.mod_id
                ));
            }
        }
    }
    if let Some(before) = &delta.before_record {
        if before.mod_id != delta.mod_id {
            return Err(format!(
                "before_record.mod_id mismatch for '{}'",
                delta.mod_id
            ));
        }
        validate_attestation_record(before)?;
    }
    if let Some(after) = &delta.after_record {
        if after.mod_id != delta.mod_id {
            return Err(format!(
                "after_record.mod_id mismatch for '{}'",
                delta.mod_id
            ));
        }
        validate_attestation_record(after)?;
    }
    Ok(())
}

fn validate_revocation_delta(
    delta: &ModSandboxAttestationDeltaRevocationDelta,
) -> Result<(), String> {
    validate_bounded_text("revocation_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_entry.is_some() || delta.after_entry.is_none() {
                return Err(format!(
                    "revocation Add delta '{}' requires only after_entry",
                    delta.revocation_key
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_entry, &delta.after_entry) else {
                return Err(format!(
                    "revocation Update delta '{}' requires both before_entry and after_entry",
                    delta.revocation_key
                ));
            };
            if before == after {
                return Err(format!(
                    "revocation Update delta '{}' is a no-op",
                    delta.revocation_key
                ));
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_entry.is_none() || delta.after_entry.is_some() {
                return Err(format!(
                    "revocation Remove delta '{}' requires only before_entry",
                    delta.revocation_key
                ));
            }
        }
    }
    if let Some(before) = &delta.before_entry {
        validate_revocation_entry(before)?;
        if before.key.canonical_key() != delta.revocation_key {
            return Err(format!(
                "before_entry canonical key mismatch for '{}'",
                delta.revocation_key
            ));
        }
    }
    if let Some(after) = &delta.after_entry {
        validate_revocation_entry(after)?;
        if after.key.canonical_key() != delta.revocation_key {
            return Err(format!(
                "after_entry canonical key mismatch for '{}'",
                delta.revocation_key
            ));
        }
    }
    Ok(())
}

fn validate_preflight_audit(
    audit: &ModSandboxAttestationDeltaPreflightAudit,
) -> Result<(), String> {
    if audit.findings.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS {
        return Err(format!(
            "preflight audit findings {} exceeds max {}",
            audit.findings.len(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS
        ));
    }
    for finding in &audit.findings {
        if finding.code.trim().is_empty() || finding.target_id.trim().is_empty() {
            return Err(String::from(
                "preflight audit finding code and target_id must be non-empty",
            ));
        }
        validate_bounded_text("audit_finding.code", &finding.code)?;
        validate_bounded_text("audit_finding.target_id", &finding.target_id)?;
        validate_bounded_text("audit_finding.message", &finding.message)?;
    }
    Ok(())
}

fn compute_patch_stats(
    anchor_deltas: &BTreeMap<String, ModSandboxAttestationDeltaTrustAnchorDelta>,
    attestation_deltas: &BTreeMap<String, ModSandboxAttestationDeltaRecordDelta>,
    revocation_deltas: &BTreeMap<String, ModSandboxAttestationDeltaRevocationDelta>,
) -> ModSandboxAttestationDeltaPatchStats {
    let mut stats = ModSandboxAttestationDeltaPatchStats::default();
    for delta in anchor_deltas.values() {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => stats.anchors_added += 1,
            ModSandboxAttestationDeltaOpKind::Update => stats.anchors_updated += 1,
            ModSandboxAttestationDeltaOpKind::Remove => stats.anchors_removed += 1,
        }
    }
    for delta in attestation_deltas.values() {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => stats.attestations_added += 1,
            ModSandboxAttestationDeltaOpKind::Update => stats.attestations_updated += 1,
            ModSandboxAttestationDeltaOpKind::Remove => stats.attestations_removed += 1,
        }
    }
    for delta in revocation_deltas.values() {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => stats.revocations_added += 1,
            ModSandboxAttestationDeltaOpKind::Update => stats.revocations_updated += 1,
            ModSandboxAttestationDeltaOpKind::Remove => stats.revocations_removed += 1,
        }
    }
    stats.total_deltas = stats
        .anchors_added
        .saturating_add(stats.anchors_updated)
        .saturating_add(stats.anchors_removed)
        .saturating_add(stats.attestations_added)
        .saturating_add(stats.attestations_updated)
        .saturating_add(stats.attestations_removed)
        .saturating_add(stats.revocations_added)
        .saturating_add(stats.revocations_updated)
        .saturating_add(stats.revocations_removed);
    stats
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hasher.write_bytes(&(s.len() as u64).to_le_bytes());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_trust_anchor(hasher: &mut Blake3Hasher, a: &ModSandboxAttestationDeltaTrustAnchor) {
    hash_str(hasher, &a.anchor_id);
    hash_str(hasher, &a.issuer_id);
    hash_str(hasher, &a.public_key_digest_blake3_hex);
    hash_str(hasher, a.trust_tier.as_str());
    hash_str(hasher, a.signature_policy.as_str());
    hasher.write_bytes(&[a.max_chain_depth]);
    hash_str(hasher, a.lock_policy.as_str());
    hasher.write_bytes(&(a.allowed_mod_prefixes.len() as u64).to_le_bytes());
    for prefix in &a.allowed_mod_prefixes {
        hash_str(hasher, prefix);
    }
    hash_str(hasher, &a.notes);
}

fn hash_attestation_record(hasher: &mut Blake3Hasher, r: &ModSandboxAttestationDeltaRecord) {
    hash_str(hasher, &r.mod_id);
    hash_str(hasher, &r.issuer_id);
    hash_str(hasher, &r.anchor_id);
    hash_str(hasher, &r.attestation_digest_blake3_hex);
    hash_str(hasher, &r.package_digest_blake3_hex);
    hash_str(hasher, &r.policy_digest_blake3_hex);
    hasher.write_bytes(&r.issued_epoch.to_le_bytes());
    hasher.write_bytes(&r.valid_until_epoch.to_le_bytes());
    hash_str(hasher, r.trust_tier.as_str());
    hash_str(hasher, r.signature_policy.as_str());
    hash_str(hasher, r.lock_policy.as_str());
    hash_str(hasher, &r.notes);
}

fn hash_revocation_entry(hasher: &mut Blake3Hasher, e: &ModSandboxAttestationDeltaRevocationEntry) {
    hash_str(hasher, e.key.kind.as_str());
    hash_str(hasher, &e.key.target);
    hash_str(hasher, e.severity.as_str());
    hasher.write_bytes(&e.revoked_at_epoch.to_le_bytes());
    hash_str(hasher, &e.reason);
}

fn hash_anchor_delta(hasher: &mut Blake3Hasher, d: &ModSandboxAttestationDeltaTrustAnchorDelta) {
    hash_str(hasher, &d.anchor_id);
    hash_str(hasher, d.op.as_str());
    match &d.before_anchor {
        Some(a) => {
            hasher.write_bytes(&[1]);
            hash_trust_anchor(hasher, a);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    match &d.after_anchor {
        Some(a) => {
            hasher.write_bytes(&[1]);
            hash_trust_anchor(hasher, a);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_record_delta(hasher: &mut Blake3Hasher, d: &ModSandboxAttestationDeltaRecordDelta) {
    hash_str(hasher, &d.mod_id);
    hash_str(hasher, d.op.as_str());
    match &d.before_record {
        Some(r) => {
            hasher.write_bytes(&[1]);
            hash_attestation_record(hasher, r);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    match &d.after_record {
        Some(r) => {
            hasher.write_bytes(&[1]);
            hash_attestation_record(hasher, r);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_revocation_delta(hasher: &mut Blake3Hasher, d: &ModSandboxAttestationDeltaRevocationDelta) {
    hash_str(hasher, &d.revocation_key);
    hash_str(hasher, d.op.as_str());
    match &d.before_entry {
        Some(e) => {
            hasher.write_bytes(&[1]);
            hash_revocation_entry(hasher, e);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    match &d.after_entry {
        Some(e) => {
            hasher.write_bytes(&[1]);
            hash_revocation_entry(hasher, e);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_stats(hasher: &mut Blake3Hasher, s: &ModSandboxAttestationDeltaPatchStats) {
    hasher.write_bytes(&s.anchors_added.to_le_bytes());
    hasher.write_bytes(&s.anchors_updated.to_le_bytes());
    hasher.write_bytes(&s.anchors_removed.to_le_bytes());
    hasher.write_bytes(&s.attestations_added.to_le_bytes());
    hasher.write_bytes(&s.attestations_updated.to_le_bytes());
    hasher.write_bytes(&s.attestations_removed.to_le_bytes());
    hasher.write_bytes(&s.revocations_added.to_le_bytes());
    hasher.write_bytes(&s.revocations_updated.to_le_bytes());
    hasher.write_bytes(&s.revocations_removed.to_le_bytes());
    hasher.write_bytes(&s.total_deltas.to_le_bytes());
}

fn hash_preflight_audit(hasher: &mut Blake3Hasher, a: &ModSandboxAttestationDeltaPreflightAudit) {
    hash_str(hasher, a.status.as_str());
    hasher.write_bytes(&a.protected_anchors_touched.to_le_bytes());
    hasher.write_bytes(&a.protected_attestations_touched.to_le_bytes());
    hasher.write_bytes(&a.immutable_items_touched.to_le_bytes());
    hasher.write_bytes(&a.trust_tier_downgrades.to_le_bytes());
    hasher.write_bytes(&a.signature_policy_downgrades.to_le_bytes());
    hasher.write_bytes(&a.revocation_rollbacks.to_le_bytes());
    hasher.write_bytes(&a.high_risk_revocation_removals.to_le_bytes());
    hasher.write_bytes(&(a.findings.len() as u64).to_le_bytes());
    for finding in &a.findings {
        hash_str(hasher, &finding.code);
        hash_str(hasher, &finding.target_id);
        hasher.write_bytes(&[u8::from(finding.blocking)]);
        hash_str(hasher, &finding.message);
    }
}

impl ModSandboxAttestationDeltaPatchSnapshot {
    /// 根据参数构造并校验补丁快照，自动计算统计与双层 BLAKE3 摘要。
    pub fn build(params: ModSandboxAttestationDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_patch_stats(
            &params.anchor_deltas,
            &params.attestation_deltas,
            &params.revocation_deltas,
        );
        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            logical_timestamp_ticks: params.logical_timestamp_ticks,
            base_baseline_id: params.base_baseline_id,
            base_baseline_sequence: params.base_baseline_sequence,
            base_baseline_blake3_hex: params.base_baseline_blake3_hex,
            base_minimum_trust_tier: params.base_minimum_trust_tier,
            target_baseline_sequence: params.target_baseline_sequence,
            target_minimum_trust_tier: params.target_minimum_trust_tier,
            anchor_deltas: params.anchor_deltas,
            attestation_deltas: params.attestation_deltas,
            revocation_deltas: params.revocation_deltas,
            stats,
            preflight_audit: params.preflight_audit,
            notes: params.notes,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算内层业务载荷域分离 BLAKE3 摘要（与 persist 逐字节一致）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.base_baseline_id);
        hasher.write_bytes(&self.base_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.base_baseline_blake3_hex);
        hash_str(&mut hasher, self.base_minimum_trust_tier.as_str());
        hasher.write_bytes(&self.target_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, self.target_minimum_trust_tier.as_str());

        hasher.write_bytes(&(self.anchor_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.anchor_deltas {
            hash_str(&mut hasher, key);
            hash_anchor_delta(&mut hasher, delta);
        }

        hasher.write_bytes(&(self.attestation_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.attestation_deltas {
            hash_str(&mut hasher, key);
            hash_record_delta(&mut hasher, delta);
        }

        hasher.write_bytes(&(self.revocation_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.revocation_deltas {
            hash_str(&mut hasher, key);
            hash_revocation_delta(&mut hasher, delta);
        }

        hash_stats(&mut hasher, &self.stats);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算外层快照封装域分离 BLAKE3 摘要（与 persist 逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.write_bytes(&self.sequence.to_le_bytes());
        hasher.write_bytes(&self.logical_timestamp_ticks.to_le_bytes());
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hash_str(&mut hasher, &self.notes);
        hash_to_hex(&hasher.finalize())
    }

    /// 严格校验快照所有约束与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION
            ));
        }
        validate_mod_sandbox_attestation_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_mod_sandbox_attestation_baseline_id(&self.base_baseline_id)?;
        validate_digest_hex("base_baseline_blake3_hex", &self.base_baseline_blake3_hex)?;
        validate_bounded_text("notes", &self.notes)?;

        let total_deltas = self
            .anchor_deltas
            .len()
            .saturating_add(self.attestation_deltas.len())
            .saturating_add(self.revocation_deltas.len());
        if total_deltas > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "delta count {total_deltas} exceeds maximum {}",
                MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_DELTAS
            ));
        }

        for (key, delta) in &self.anchor_deltas {
            if key != &delta.anchor_id {
                return Err(format!(
                    "anchor_deltas key '{key}' does not match anchor_id '{}'",
                    delta.anchor_id
                ));
            }
            validate_anchor_delta(delta)?;
        }

        for (key, delta) in &self.attestation_deltas {
            if key != &delta.mod_id {
                return Err(format!(
                    "attestation_deltas key '{key}' does not match mod_id '{}'",
                    delta.mod_id
                ));
            }
            validate_record_delta(delta)?;
        }

        for (key, delta) in &self.revocation_deltas {
            if key != &delta.revocation_key {
                return Err(format!(
                    "revocation_deltas key '{key}' does not match revocation_key '{}'",
                    delta.revocation_key
                ));
            }
            validate_revocation_delta(delta)?;
        }

        let expected_stats = compute_patch_stats(
            &self.anchor_deltas,
            &self.attestation_deltas,
            &self.revocation_deltas,
        );
        if self.stats != expected_stats {
            return Err(String::from("stats does not match actual delta entries"));
        }

        validate_preflight_audit(&self.preflight_audit)?;

        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: expected {expected_payload}, actual {}",
                self.payload_blake3_hex
            ));
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: expected {expected_content}, actual {}",
                self.content_blake3_hex
            ));
        }

        Ok(())
    }

    /// 提取轻量摘要信息。
    #[must_use]
    pub fn summary(&self) -> ModSandboxAttestationDeltaPatchSummary {
        ModSandboxAttestationDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            logical_timestamp_ticks: self.logical_timestamp_ticks,
            base_baseline_id: self.base_baseline_id.clone(),
            base_baseline_sequence: self.base_baseline_sequence,
            target_baseline_sequence: self.target_baseline_sequence,
            base_minimum_trust_tier: self.base_minimum_trust_tier,
            target_minimum_trust_tier: self.target_minimum_trust_tier,
            total_deltas: self.stats.total_deltas,
            audit_status: self.preflight_audit.status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 计算任意两版增量补丁快照之间的结构化差异与确定性 `diff_blake3_hex`（与 persist 逐字节一致）。
pub fn compute_mod_sandbox_attestation_delta_patch_diff(
    from: &ModSandboxAttestationDeltaPatchSnapshot,
    to: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<ModSandboxAttestationDeltaPatchDiff, String> {
    from.validate()?;
    to.validate()?;

    let mut entries = Vec::new();
    collect_domain_diffs(
        "trust_anchor",
        &from.anchor_deltas,
        &to.anchor_deltas,
        |d| d.op,
        &mut entries,
    );
    collect_domain_diffs(
        "attestation",
        &from.attestation_deltas,
        &to.attestation_deltas,
        |d| d.op,
        &mut entries,
    );
    collect_domain_diffs(
        "revocation",
        &from.revocation_deltas,
        &to.revocation_deltas,
        |d| d.op,
        &mut entries,
    );

    let mut added_count = 0usize;
    let mut modified_count = 0usize;
    let mut removed_count = 0usize;
    for entry in &entries {
        match entry.change {
            ModSandboxAttestationDeltaPatchDiffChangeKind::Added => added_count += 1,
            ModSandboxAttestationDeltaPatchDiffChangeKind::Modified => modified_count += 1,
            ModSandboxAttestationDeltaPatchDiffChangeKind::Removed => removed_count += 1,
        }
    }

    let minimum_trust_tier_changed = from.target_minimum_trust_tier != to.target_minimum_trust_tier;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&from.sequence.to_le_bytes());
    hasher.write_bytes(&to.sequence.to_le_bytes());
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_str(&mut hasher, &from.content_blake3_hex);
    hash_str(&mut hasher, &to.content_blake3_hex);
    hasher.write_bytes(&[u8::from(minimum_trust_tier_changed)]);
    hasher.write_bytes(&(entries.len() as u64).to_le_bytes());
    for entry in &entries {
        hash_str(&mut hasher, &entry.domain);
        hash_str(&mut hasher, &entry.target_id);
        hash_str(&mut hasher, entry.change.as_str());
        hash_opt_str(
            &mut hasher,
            entry
                .before_op
                .map(ModSandboxAttestationDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            entry.after_op.map(ModSandboxAttestationDeltaOpKind::as_str),
        );
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModSandboxAttestationDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_content_blake3_hex: from.content_blake3_hex.clone(),
        to_content_blake3_hex: to.content_blake3_hex.clone(),
        minimum_trust_tier_changed,
        entries,
        added_count,
        modified_count,
        removed_count,
        diff_blake3_hex,
    })
}

fn collect_domain_diffs<T: PartialEq>(
    domain: &str,
    from_map: &BTreeMap<String, T>,
    to_map: &BTreeMap<String, T>,
    get_op: impl Fn(&T) -> ModSandboxAttestationDeltaOpKind,
    out: &mut Vec<ModSandboxAttestationDeltaPatchDiffEntry>,
) {
    let mut keys = BTreeSet::new();
    keys.extend(from_map.keys().cloned());
    keys.extend(to_map.keys().cloned());
    for key in keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(after)) => out.push(ModSandboxAttestationDeltaPatchDiffEntry {
                domain: domain.to_owned(),
                target_id: key,
                change: ModSandboxAttestationDeltaPatchDiffChangeKind::Added,
                before_op: None,
                after_op: Some(get_op(after)),
            }),
            (Some(before), None) => out.push(ModSandboxAttestationDeltaPatchDiffEntry {
                domain: domain.to_owned(),
                target_id: key,
                change: ModSandboxAttestationDeltaPatchDiffChangeKind::Removed,
                before_op: Some(get_op(before)),
                after_op: None,
            }),
            (Some(before), Some(after)) if before != after => {
                out.push(ModSandboxAttestationDeltaPatchDiffEntry {
                    domain: domain.to_owned(),
                    target_id: key,
                    change: ModSandboxAttestationDeltaPatchDiffChangeKind::Modified,
                    before_op: Some(get_op(before)),
                    after_op: Some(get_op(after)),
                });
            }
            _ => {}
        }
    }
}

// ============================================================================
// 历史文件名规范与本地快照原子写入辅助
// ============================================================================

/// 构造规范历史环快照文件名（`seq_{sequence:020}_{patch_id}.ron`，与 persist 一致）。
#[must_use]
pub fn mod_sandbox_attestation_delta_patch_history_file_name(
    sequence: u64,
    patch_id: &str,
) -> String {
    format!("seq_{sequence:020}_{patch_id}.{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史快照文件名中解析单调序号与可选补丁标识。
#[must_use]
pub fn parse_mod_sandbox_attestation_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let suffix = format!(".{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION}");
    let stem = rest.strip_suffix(&suffix)?;
    let seq_part = stem.split('_').next()?;
    if seq_part.len() != 20 || !seq_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seq_part.parse::<u64>().ok().filter(|&s| s >= 1)
}

fn parse_history_file_parts(file_name: &str) -> Option<(u64, Option<&str>)> {
    let rest = file_name.strip_prefix("seq_")?;
    let suffix = format!(".{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION}");
    let stem = rest.strip_suffix(&suffix)?;
    let (seq_part, patch_part) = match stem.split_once('_') {
        Some((s, p)) => (s, Some(p)),
        None => (stem, None),
    };
    if seq_part.len() != 20 || !seq_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = seq_part.parse::<u64>().ok().filter(|&s| s >= 1)?;
    Some((seq, patch_part))
}

/// 将补丁快照以规范 LF RON 原子写入存储目录（供集成测试与离线工具使用）。
pub fn save_mod_sandbox_attestation_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let encoded = to_canonical_mod_sandbox_attestation_delta_patch_ron(snapshot)?;
    if encoded.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "encoded snapshot size {} exceeds max {}",
            encoded.len(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }

    let history_dir = store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|e| format!("create history dir `{}`: {e}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine dir `{}`: {e}", quarantine_dir.display()))?;

    let active_path = store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let bak_path = PathBuf::from(format!(
            "{}{}",
            active_path.display(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX
        ));
        let prev = fs::read(&active_path)
            .map_err(|e| format!("read previous active `{}`: {e}", active_path.display()))?;
        atomic_write_file(&bak_path, &prev)?;
    }

    let history_path = history_dir.join(mod_sandbox_attestation_delta_patch_history_file_name(
        snapshot.sequence,
        &snapshot.patch_id,
    ));
    atomic_write_file(&history_path, encoded.as_bytes())?;
    atomic_write_file(&active_path, encoded.as_bytes())?;
    Ok(history_path)
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create parent dir `{}`: {e}", parent.display()))?;

    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name =
        format!(".{file_name}.{pid}.{counter}{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX}");
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write temp file `{}`: {err}", tmp_path.display()));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            target.display()
        ));
    }
    Ok(())
}

// ============================================================================
// CLI 选项、输出格式与报告类型
// ============================================================================

/// CLI 输出格式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchStoreOutputFormat {
    /// 人类可读确定性文本。
    #[default]
    Text,
    /// 确定性 JSON。
    Json,
    /// 规范 LF RON。
    Ron,
}

impl ModSandboxAttestationDeltaPatchStoreOutputFormat {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported `--format` value `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

/// 存储目录整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchStoreIntegrityStatus {
    /// 活跃快照与历史环均完整有效，无隔离损坏文件。
    Healthy,
    /// 存在告警项（如隔离损坏文件、残留临时文件或备份损坏）但主存储可读。
    Degraded,
    /// 活跃快照或历史环存在损坏或一致性破坏。
    Corrupted,
    /// 目录存在但尚未写入任何快照。
    Empty,
}

impl ModSandboxAttestationDeltaPatchStoreIntegrityStatus {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Corrupted => "Corrupted",
            Self::Empty => "Empty",
        }
    }
}

/// `inspect` 历史环单项摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreHistoryItem {
    /// 文件名。
    pub file_name: String,
    /// 是否通过解析与双层摘要校验。
    pub valid: bool,
    /// 快照摘要（仅当有效时存在）。
    pub summary: Option<ModSandboxAttestationDeltaPatchSummary>,
    /// 校验失败原因（仅当无效时存在）。
    pub error: Option<String>,
}

/// `inspect` 命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
    /// 可选原子落盘输出路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 离线报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreInspectReport {
    /// 规范化存储目录路径。
    pub store_dir: String,
    /// 整体健康状态。
    pub integrity_status: ModSandboxAttestationDeltaPatchStoreIntegrityStatus,
    /// 活跃快照文件是否存在。
    pub active_exists: bool,
    /// 活跃快照摘要（有效时存在）。
    pub active_summary: Option<ModSandboxAttestationDeltaPatchSummary>,
    /// 活跃快照错误（损坏时存在）。
    pub active_error: Option<String>,
    /// 备份文件 `.bak` 是否存在。
    pub backup_exists: bool,
    /// 备份文件 `.bak` 是否有效。
    pub backup_valid: bool,
    /// 备份文件错误（损坏时存在）。
    pub backup_error: Option<String>,
    /// 历史文件总数。
    pub history_total_count: usize,
    /// 有效历史文件数。
    pub history_valid_count: usize,
    /// 损坏历史文件数。
    pub history_corrupt_count: usize,
    /// 历史环明细。
    pub history_items: Vec<ModSandboxAttestationDeltaPatchStoreHistoryItem>,
    /// 隔离区文件列表。
    pub quarantine_files: Vec<String>,
    /// 残留临时文件列表。
    pub leftover_tmp_files: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `verify` 单文件检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreFileCheck {
    /// 角色（`active` / `backup` / `history`）。
    pub role: String,
    /// 相对路径。
    pub relative_path: String,
    /// 是否校验通过。
    pub valid: bool,
    /// 解析出的序号。
    pub sequence: Option<u64>,
    /// 解析出的补丁标识。
    pub patch_id: Option<String>,
    /// 外层内容摘要。
    pub content_blake3_hex: Option<String>,
    /// 失败原因。
    pub error: Option<String>,
}

/// `verify` 命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 是否开启严格模式（存在残留 `.tmp` 或隔离文件即失败）。
    pub strict: bool,
    /// 仅校验指定序号的历史快照。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
    /// 可选原子落盘输出路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 离线报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreVerifyReport {
    /// 规范化存储目录路径。
    pub store_dir: String,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 目标序号过滤。
    pub target_seq: Option<u64>,
    /// 总体是否通过。
    pub verified: bool,
    /// 通过校验的文件数。
    pub valid_file_count: usize,
    /// 未通过校验的文件数。
    pub failed_file_count: usize,
    /// 残留临时文件列表。
    pub leftover_tmp_files: Vec<String>,
    /// 隔离区文件列表。
    pub quarantine_files: Vec<String>,
    /// 单文件校验明细。
    pub checks: Vec<ModSandboxAttestationDeltaPatchStoreFileCheck>,
    /// 一致性/严格模式违规列表。
    pub strict_violations: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `diff` 命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 起始序号。
    pub from_seq: u64,
    /// 目标序号。
    pub to_seq: u64,
    /// 存在任意差异即触发门禁失败。
    pub fail_on_change: bool,
    /// 存在移除操作或条目移除即触发门禁失败。
    pub fail_on_removed: bool,
    /// 存在信任等级降级即触发门禁失败。
    pub fail_on_trust_tier_downgrade: bool,
    /// 存在签名策略降级即触发门禁失败。
    pub fail_on_signature_policy_downgrade: bool,
    /// 触及 `Protected`/`Immutable` 锁定条目即触发门禁失败。
    pub fail_on_locked_change: bool,
    /// 存在高危撤销移除即触发门禁失败。
    pub fail_on_high_risk_revocation_removal: bool,
    /// 预检审计状态恶化（`to > from`）即触发门禁失败。
    pub fail_on_audit_regression: bool,
    /// 目标快照处于 `Blocked` 状态即触发门禁失败。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
    /// 可选原子落盘输出路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 离线报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreDiffReport {
    /// 规范化存储目录路径。
    pub store_dir: String,
    /// 底层确定性结构化差异。
    pub diff: ModSandboxAttestationDeltaPatchDiff,
    /// 是否存在任意差异。
    pub changed: bool,
    /// 移除变更数。
    pub removed_change_count: usize,
    /// 目标快照信任等级降级计数。
    pub trust_tier_downgrade_count: u32,
    /// 目标快照签名策略降级计数。
    pub signature_policy_downgrade_count: u32,
    /// 目标快照受保护/不可变条目触及计数。
    pub locked_change_count: u32,
    /// 目标快照高危撤销移除计数。
    pub high_risk_revocation_removal_count: u32,
    /// 起始快照审计状态。
    pub from_audit_status: ModSandboxAttestationDeltaAuditStatus,
    /// 目标快照审计状态。
    pub to_audit_status: ModSandboxAttestationDeltaAuditStatus,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 差异门禁是否通过。
    pub gate_passed: bool,
    /// 差异门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `audit` 全量历史时间线单步跃迁摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreAuditTransition {
    /// 起始序号。
    pub from_seq: u64,
    /// 目标序号。
    pub to_seq: u64,
    /// 起始补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 总差异条数。
    pub total_changes: usize,
    /// 最低信任等级目标策略是否变化。
    pub minimum_trust_tier_changed: bool,
    /// 预检审计状态是否恶化。
    pub audit_regressed: bool,
    /// 跃迁差异 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// `audit` 命令选项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 要求活跃快照审计状态必须为 `Approved`。
    pub require_approved: bool,
    /// 活跃快照或历史时间线包含 `Blocked` 即失败。
    pub fail_on_blocked: bool,
    /// 活跃快照处于 `Warning` 或 `Blocked` 即失败。
    pub fail_on_warnings: bool,
    /// 禁止信任等级降级。
    pub disallow_trust_tier_downgrade: bool,
    /// 禁止签名策略降级。
    pub disallow_signature_policy_downgrade: bool,
    /// 禁止修改/删除 `Protected` 锁定条目。
    pub disallow_protected_mutation: bool,
    /// 禁止修改/删除 `Immutable` 锁定条目。
    pub disallow_immutable_mutation: bool,
    /// 禁止撤销回滚。
    pub disallow_revocation_rollback: bool,
    /// 禁止移除高危（`High`/`Critical`）撤销条目。
    pub disallow_high_risk_revocation_removal: bool,
    /// 要求目标最低信任等级不低于指定级别。
    pub min_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 要求所有新增/更新的信任锚与安全证明签名策略不低于指定级别。
    pub min_signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 要求所有新增/更新的信任锚证书链深度不超过指定上限（`1..=8`）。
    pub max_chain_depth: Option<u8>,
    /// 限制活跃快照预检审计发现条数上限。
    pub max_findings: Option<usize>,
    /// 限制活跃快照总变更条目数上限。
    pub max_total_deltas: Option<u32>,
    /// 输出格式。
    pub format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
    /// 可选原子落盘输出路径。
    pub out_path: Option<PathBuf>,
}

/// `audit` 离线合规审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreAuditReport {
    /// 规范化存储目录路径。
    pub store_dir: String,
    /// 活跃快照摘要。
    pub active_summary: ModSandboxAttestationDeltaPatchSummary,
    /// 历史环有效快照总数。
    pub history_count: usize,
    /// 历史时间线跃迁明细。
    pub transitions: Vec<ModSandboxAttestationDeltaPatchStoreAuditTransition>,
    /// 合规门禁是否通过。
    pub policy_gate_passed: bool,
    /// 合规门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `prune` 命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStorePruneOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 历史环最大保留条数。
    pub max_history: usize,
    /// 隔离区最大保留条数。
    pub max_quarantine: usize,
    /// 是否清理残留 `.tmp` 文件。
    pub clean_tmp: bool,
    /// 仅预览裁剪计划而不执行物理删除。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
    /// 可选原子落盘输出路径。
    pub out_path: Option<PathBuf>,
}

impl Default for ModSandboxAttestationDeltaPatchStorePruneOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            max_history: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            clean_tmp: false,
            dry_run: false,
            format: ModSandboxAttestationDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        }
    }
}

/// `prune` 离线安全修剪报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStorePruneReport {
    /// 规范化存储目录路径。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 目标历史保留上限。
    pub max_history: usize,
    /// 目标隔离区保留上限。
    pub max_quarantine: usize,
    /// 受保护的当前活跃快照序号。
    pub protected_active_seq: Option<u64>,
    /// 被裁剪（或计划裁剪）的历史文件名列表。
    pub pruned_history_files: Vec<String>,
    /// 被裁剪（或计划裁剪）的隔离文件名列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 被清理（或计划清理）的残留临时文件列表。
    pub cleaned_tmp_files: Vec<String>,
    /// 修剪后剩余历史文件数。
    pub retained_history_count: usize,
    /// 修剪后剩余隔离文件数。
    pub retained_quarantine_count: usize,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

// ============================================================================
// 五大离线核心操作实现
// ============================================================================

/// 执行 `inspect` 离线检查操作。
pub fn inspect_mod_sandbox_attestation_delta_patch_store_cli(
    options: &ModSandboxAttestationDeltaPatchStoreInspectOptions,
) -> Result<(ModSandboxAttestationDeltaPatchStoreInspectReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_exists = active_path.is_file();
    let (active_summary, active_error) = if active_exists {
        match read_and_validate_snapshot(&active_path) {
            Ok(snap) => (Some(snap.summary()), None),
            Err(err) => (None, Some(err)),
        }
    } else {
        (None, None)
    };

    let backup_path = PathBuf::from(format!(
        "{}{}",
        active_path.display(),
        MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX
    ));
    let backup_exists = backup_path.is_file();
    let (backup_valid, backup_error) = if backup_exists {
        match read_and_validate_snapshot(&backup_path) {
            Ok(_) => (true, None),
            Err(err) => (false, Some(err)),
        }
    } else {
        (false, None)
    };

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_history_snapshot_file_name(file_name) {
            continue;
        }
        match read_and_validate_snapshot(&path) {
            Ok(snap) => history_items.push(ModSandboxAttestationDeltaPatchStoreHistoryItem {
                file_name: file_name.to_owned(),
                valid: true,
                summary: Some(snap.summary()),
                error: None,
            }),
            Err(err) => history_items.push(ModSandboxAttestationDeltaPatchStoreHistoryItem {
                file_name: file_name.to_owned(),
                valid: false,
                summary: None,
                error: Some(err),
            }),
        }
    }

    let history_total_count = history_items.len();
    let history_valid_count = history_items.iter().filter(|i| i.valid).count();
    let history_corrupt_count = history_total_count.saturating_sub(history_valid_count);

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;

    let integrity_status = if !active_exists && history_total_count == 0 {
        ModSandboxAttestationDeltaPatchStoreIntegrityStatus::Empty
    } else if active_error.is_some()
        || history_corrupt_count > 0
        || (!active_exists && history_valid_count > 0)
    {
        ModSandboxAttestationDeltaPatchStoreIntegrityStatus::Corrupted
    } else if (backup_exists && !backup_valid)
        || !quarantine_files.is_empty()
        || !leftover_tmp_files.is_empty()
    {
        ModSandboxAttestationDeltaPatchStoreIntegrityStatus::Degraded
    } else {
        ModSandboxAttestationDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = ModSandboxAttestationDeltaPatchStoreInspectReport {
        store_dir: store_dir_display,
        integrity_status,
        active_exists,
        active_summary,
        active_error,
        backup_exists,
        backup_valid,
        backup_error,
        history_total_count,
        history_valid_count,
        history_corrupt_count,
        history_items,
        quarantine_files,
        leftover_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);

    let rendered = render_inspect_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

/// 执行 `verify` 离线双层摘要与一致性校验操作（支持 `--strict` 与 `--seq`）。
pub fn verify_mod_sandbox_attestation_delta_patch_store_cli(
    options: &ModSandboxAttestationDeltaPatchStoreVerifyOptions,
) -> Result<(ModSandboxAttestationDeltaPatchStoreVerifyReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let mut checks = Vec::new();
    let mut sequence_consistency_violations = Vec::new();

    if let Some(target_seq) = options.target_seq {
        if target_seq == 0 {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_INVALID_SEQ",
                "`--seq` must be >= 1",
                options.format,
            ));
        }
        let target_path = find_history_file_for_sequence(&options.store_dir, target_seq)
            .map_err(|e| {
                make_io_or_format_error(
                    "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                    &e,
                    options.format,
                )
            })?
            .ok_or_else(|| {
                make_io_or_format_error(
                    "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
                    &format!(
                        "history snapshot seq {target_seq} not found in `{store_dir_display}`"
                    ),
                    options.format,
                )
            })?;
        let rel = relative_display(&options.store_dir, &target_path);
        let check = check_snapshot_file("history", &rel, &target_path);
        if let Some(file_name) = target_path.file_name().and_then(|n| n.to_str()) {
            verify_history_filename_consistency(
                file_name,
                &check,
                &mut sequence_consistency_violations,
            );
        }
        checks.push(check);
    } else {
        let active_path = options
            .store_dir
            .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
        let mut active_seq = None;
        if active_path.is_file() {
            let check = check_snapshot_file(
                "active",
                MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME,
                &active_path,
            );
            active_seq = check.sequence;
            checks.push(check);
        } else {
            sequence_consistency_violations.push(format!(
                "missing active snapshot file `{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME}`"
            ));
        }

        let backup_name = format!(
            "{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX}"
        );
        let backup_path = options.store_dir.join(&backup_name);
        if backup_path.is_file() {
            checks.push(check_snapshot_file("backup", &backup_name, &backup_path));
        }

        let history_dir = options
            .store_dir
            .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
        let mut max_history_seq = 0u64;
        let mut seen_sequences = BTreeSet::new();
        for path in list_sorted_files(&history_dir).map_err(|e| {
            make_io_or_format_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                &e,
                options.format,
            )
        })? {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_history_snapshot_file_name(file_name) {
                continue;
            }
            let rel = format!("{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}");
            let check = check_snapshot_file("history", &rel, &path);
            verify_history_filename_consistency(
                file_name,
                &check,
                &mut sequence_consistency_violations,
            );
            if let Some(seq) = check.sequence {
                if !seen_sequences.insert(seq) {
                    sequence_consistency_violations.push(format!(
                        "duplicate history snapshot sequence {seq} (`{file_name}`)"
                    ));
                }
                if seq > max_history_seq {
                    max_history_seq = seq;
                }
            }
            checks.push(check);
        }

        if let Some(a_seq) = active_seq
            && max_history_seq > a_seq
        {
            sequence_consistency_violations.push(format!(
                "active snapshot sequence {a_seq} lags behind latest history sequence {max_history_seq}"
            ));
        }
    }

    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;
    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;

    let mut strict_violations = sequence_consistency_violations;
    if options.strict {
        if !leftover_tmp_files.is_empty() {
            strict_violations.push(format!(
                "strict verify found {} residual temp file(s)",
                leftover_tmp_files.len()
            ));
        }
        if !quarantine_files.is_empty() {
            strict_violations.push(format!(
                "strict verify found {} quarantined file(s)",
                quarantine_files.len()
            ));
        }
    }

    let valid_file_count = checks.iter().filter(|c| c.valid).count();
    let failed_file_count = checks.iter().filter(|c| !c.valid).count();
    let verified = failed_file_count == 0 && strict_violations.is_empty();

    let mut report = ModSandboxAttestationDeltaPatchStoreVerifyReport {
        store_dir: store_dir_display,
        strict: options.strict,
        target_seq: options.target_seq,
        verified,
        valid_file_count,
        failed_file_count,
        leftover_tmp_files,
        quarantine_files,
        checks,
        strict_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);

    let rendered = render_verify_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.verified {
        return Err(HubError::ModSandboxAttestationDeltaPatchStoreVerifyFailed {
            code: "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `diff` 两版补丁差异对比与可选策略门禁。
pub fn diff_mod_sandbox_attestation_delta_patch_store_cli(
    options: &ModSandboxAttestationDeltaPatchStoreDiffOptions,
) -> Result<(ModSandboxAttestationDeltaPatchStoreDiffReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let from_snap = load_sequence_snapshot(&options.store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_snapshot(&options.store_dir, options.to_seq, options.format)?;

    let diff =
        compute_mod_sandbox_attestation_delta_patch_diff(&from_snap, &to_snap).map_err(|e| {
            make_verify_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED",
                &e,
                options.format,
            )
        })?;

    let changed = !diff.is_empty();
    let removed_change_count = diff
        .entries
        .iter()
        .filter(|e| {
            e.change == ModSandboxAttestationDeltaPatchDiffChangeKind::Removed
                || e.after_op == Some(ModSandboxAttestationDeltaOpKind::Remove)
        })
        .count();
    let trust_tier_downgrade_count = to_snap.preflight_audit.trust_tier_downgrades;
    let signature_policy_downgrade_count = to_snap.preflight_audit.signature_policy_downgrades;
    let locked_change_count = to_snap
        .preflight_audit
        .protected_anchors_touched
        .saturating_add(to_snap.preflight_audit.protected_attestations_touched)
        .saturating_add(to_snap.preflight_audit.immutable_items_touched);
    let high_risk_revocation_removal_count = to_snap.preflight_audit.high_risk_revocation_removals;
    let from_audit_status = from_snap.preflight_audit.status;
    let to_audit_status = to_snap.preflight_audit.status;
    let audit_regressed = to_audit_status > from_audit_status;

    let mut gate_violations = Vec::new();
    if options.fail_on_change && changed {
        gate_violations.push(format!(
            "diff detected {} change(s) (minimum_trust_tier_changed={}) between seq {} and seq {}",
            diff.total_change_count(),
            diff.minimum_trust_tier_changed,
            options.from_seq,
            options.to_seq
        ));
    }
    if options.fail_on_removed && removed_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {removed_change_count} removed delta change(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_trust_tier_downgrade
        && (trust_tier_downgrade_count > 0
            || to_snap.target_minimum_trust_tier < from_snap.target_minimum_trust_tier)
    {
        gate_violations.push(format!(
            "diff detected trust tier downgrade (target_downgrades={trust_tier_downgrade_count}, minimum_trust_tier: {} -> {})",
            from_snap.target_minimum_trust_tier.as_str(),
            to_snap.target_minimum_trust_tier.as_str()
        ));
    }
    if options.fail_on_signature_policy_downgrade && signature_policy_downgrade_count > 0 {
        gate_violations.push(format!(
            "diff detected {signature_policy_downgrade_count} signature policy downgrade(s) in seq {}",
            options.to_seq
        ));
    }
    if options.fail_on_locked_change && locked_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {locked_change_count} protected/immutable item mutation(s) in seq {}",
            options.to_seq
        ));
    }
    if options.fail_on_high_risk_revocation_removal && high_risk_revocation_removal_count > 0 {
        gate_violations.push(format!(
            "diff detected {high_risk_revocation_removal_count} high-risk revocation removal(s) in seq {}",
            options.to_seq
        ));
    }
    if options.fail_on_audit_regression && audit_regressed {
        gate_violations.push(format!(
            "preflight audit status regressed from {} to {}",
            from_audit_status.as_str(),
            to_audit_status.as_str()
        ));
    }
    if options.fail_on_blocked && to_audit_status == ModSandboxAttestationDeltaAuditStatus::Blocked
    {
        gate_violations.push(format!(
            "target snapshot seq {} has Blocked preflight audit status",
            options.to_seq
        ));
    }

    let gate_passed = gate_violations.is_empty();
    let mut report = ModSandboxAttestationDeltaPatchStoreDiffReport {
        store_dir: store_dir_display,
        diff,
        changed,
        removed_change_count,
        trust_tier_downgrade_count,
        signature_policy_downgrade_count,
        locked_change_count,
        high_risk_revocation_removal_count,
        from_audit_status,
        to_audit_status,
        audit_regressed,
        gate_passed,
        gate_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);

    let rendered = render_diff_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.gate_passed {
        return Err(
            HubError::ModSandboxAttestationDeltaPatchStoreAuditViolation {
                code: "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION",
                report: rendered,
            },
        );
    }
    Ok((report, rendered))
}

/// 执行 `audit` 全量历史时间线离线合规审计操作。
pub fn audit_mod_sandbox_attestation_delta_patch_store_cli(
    options: &ModSandboxAttestationDeltaPatchStoreAuditOptions,
) -> Result<(ModSandboxAttestationDeltaPatchStoreAuditReport, String), HubError> {
    if let Some(depth) = options.max_chain_depth
        && (depth == 0 || depth > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH)
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-chain-depth` must be within 1..={MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH} (got {depth})"
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
    if !active_path.is_file() {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_EMPTY",
            &format!("no active snapshot found in `{store_dir_display}`"),
            options.format,
        ));
    }
    let active_snap = read_and_validate_snapshot(&active_path).map_err(|e| {
        make_verify_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CORRUPTED",
            &e,
            options.format,
        )
    })?;

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_snaps: Vec<ModSandboxAttestationDeltaPatchSnapshot> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_history_snapshot_file_name(name) {
            continue;
        }
        let snap = read_and_validate_snapshot(&path).map_err(|e| {
            make_verify_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                options.format,
            )
        })?;
        history_snaps.push(snap);
    }
    history_snaps.sort_by(|a, b| {
        a.sequence
            .cmp(&b.sequence)
            .then_with(|| a.patch_id.cmp(&b.patch_id))
    });

    let mut transitions = Vec::new();
    for pair in history_snaps.windows(2) {
        let diff =
            compute_mod_sandbox_attestation_delta_patch_diff(&pair[0], &pair[1]).map_err(|e| {
                make_verify_error(
                    "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED",
                    &e,
                    options.format,
                )
            })?;
        transitions.push(ModSandboxAttestationDeltaPatchStoreAuditTransition {
            from_seq: pair[0].sequence,
            to_seq: pair[1].sequence,
            from_patch_id: pair[0].patch_id.clone(),
            to_patch_id: pair[1].patch_id.clone(),
            total_changes: diff.total_change_count(),
            minimum_trust_tier_changed: diff.minimum_trust_tier_changed,
            audit_regressed: pair[1].preflight_audit.status > pair[0].preflight_audit.status,
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let mut gate_violations = Vec::new();
    let active_status = active_snap.preflight_audit.status;
    if options.require_approved && active_status != ModSandboxAttestationDeltaAuditStatus::Approved
    {
        gate_violations.push(format!(
            "active snapshot seq {} audit status is {} (required Approved)",
            active_snap.sequence,
            active_status.as_str()
        ));
    }
    if options.fail_on_blocked && active_status == ModSandboxAttestationDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) is Blocked with {} finding(s)",
            active_snap.sequence,
            active_snap.patch_id,
            active_snap.preflight_audit.findings.len()
        ));
    }
    if options.fail_on_blocked {
        for hist in &history_snaps {
            if hist.sequence != active_snap.sequence
                && hist.preflight_audit.status == ModSandboxAttestationDeltaAuditStatus::Blocked
            {
                gate_violations.push(format!(
                    "history snapshot seq {} (`{}`) is Blocked with {} finding(s)",
                    hist.sequence,
                    hist.patch_id,
                    hist.preflight_audit.findings.len()
                ));
            }
        }
    }
    if options.fail_on_warnings && active_status >= ModSandboxAttestationDeltaAuditStatus::Warning {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) has audit status {} (>= Warning)",
            active_snap.sequence,
            active_snap.patch_id,
            active_status.as_str()
        ));
    }
    if options.disallow_trust_tier_downgrade
        && (active_snap.preflight_audit.trust_tier_downgrades > 0
            || active_snap.target_minimum_trust_tier < active_snap.base_minimum_trust_tier)
    {
        gate_violations.push(format!(
            "active snapshot seq {} contains trust tier downgrade (count={}, min_tier: {} -> {}) while --disallow-trust-tier-downgrade is set",
            active_snap.sequence,
            active_snap.preflight_audit.trust_tier_downgrades,
            active_snap.base_minimum_trust_tier.as_str(),
            active_snap.target_minimum_trust_tier.as_str()
        ));
    }
    if options.disallow_signature_policy_downgrade
        && active_snap.preflight_audit.signature_policy_downgrades > 0
    {
        gate_violations.push(format!(
            "active snapshot seq {} contains {} signature policy downgrade(s) while --disallow-signature-policy-downgrade is set",
            active_snap.sequence, active_snap.preflight_audit.signature_policy_downgrades
        ));
    }
    if options.disallow_protected_mutation
        && (active_snap.preflight_audit.protected_anchors_touched > 0
            || active_snap.preflight_audit.protected_attestations_touched > 0)
    {
        gate_violations.push(format!(
            "active snapshot seq {} mutates protected items (anchors={}, attestations={}) while --disallow-protected-mutation is set",
            active_snap.sequence,
            active_snap.preflight_audit.protected_anchors_touched,
            active_snap.preflight_audit.protected_attestations_touched
        ));
    }
    if options.disallow_immutable_mutation
        && active_snap.preflight_audit.immutable_items_touched > 0
    {
        gate_violations.push(format!(
            "active snapshot seq {} mutates {} immutable item(s) while --disallow-immutable-mutation is set",
            active_snap.sequence, active_snap.preflight_audit.immutable_items_touched
        ));
    }
    if options.disallow_revocation_rollback && active_snap.preflight_audit.revocation_rollbacks > 0
    {
        gate_violations.push(format!(
            "active snapshot seq {} contains {} revocation rollback(s) while --disallow-revocation-rollback is set",
            active_snap.sequence, active_snap.preflight_audit.revocation_rollbacks
        ));
    }
    if options.disallow_high_risk_revocation_removal
        && active_snap.preflight_audit.high_risk_revocation_removals > 0
    {
        gate_violations.push(format!(
            "active snapshot seq {} removes {} high-risk revocation(s) while --disallow-high-risk-revocation-removal is set",
            active_snap.sequence, active_snap.preflight_audit.high_risk_revocation_removals
        ));
    }
    if let Some(min_tier) = options.min_trust_tier
        && active_snap.target_minimum_trust_tier < min_tier
    {
        gate_violations.push(format!(
            "active snapshot target_minimum_trust_tier {} is below required --min-trust-tier {}",
            active_snap.target_minimum_trust_tier.as_str(),
            min_tier.as_str()
        ));
    }
    if let Some(max_findings) = options.max_findings
        && active_snap.preflight_audit.findings.len() > max_findings
    {
        gate_violations.push(format!(
            "active snapshot findings count {} exceeds --max-findings {max_findings}",
            active_snap.preflight_audit.findings.len()
        ));
    }
    if let Some(max_deltas) = options.max_total_deltas
        && active_snap.stats.total_deltas > max_deltas
    {
        gate_violations.push(format!(
            "active snapshot total_deltas {} exceeds --max-total-deltas {max_deltas}",
            active_snap.stats.total_deltas
        ));
    }

    for delta in active_snap.anchor_deltas.values() {
        if let Some(after) = &delta.after_anchor {
            if let Some(min_sig) = options.min_signature_policy
                && after.signature_policy < min_sig
            {
                gate_violations.push(format!(
                    "anchor `{}` signature_policy {} is weaker than --min-signature-policy {}",
                    after.anchor_id,
                    after.signature_policy.as_str(),
                    min_sig.as_str()
                ));
            }
            if let Some(max_depth) = options.max_chain_depth
                && after.max_chain_depth > max_depth
            {
                gate_violations.push(format!(
                    "anchor `{}` max_chain_depth {} exceeds --max-chain-depth {max_depth}",
                    after.anchor_id, after.max_chain_depth
                ));
            }
        }
    }
    for delta in active_snap.attestation_deltas.values() {
        if let Some(after) = &delta.after_record
            && let Some(min_sig) = options.min_signature_policy
            && after.signature_policy < min_sig
        {
            gate_violations.push(format!(
                "attestation `{}` signature_policy {} is weaker than --min-signature-policy {}",
                after.mod_id,
                after.signature_policy.as_str(),
                min_sig.as_str()
            ));
        }
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = ModSandboxAttestationDeltaPatchStoreAuditReport {
        store_dir: store_dir_display,
        active_summary: active_snap.summary(),
        history_count: history_snaps.len(),
        transitions,
        policy_gate_passed,
        gate_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);

    let rendered = render_audit_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.policy_gate_passed {
        return Err(
            HubError::ModSandboxAttestationDeltaPatchStoreAuditViolation {
                code: "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_AUDIT_VIOLATION",
                report: rendered,
            },
        );
    }
    Ok((report, rendered))
}

/// 执行 `prune` 安全修剪操作（始终保护当前活跃快照序号，支持 `--dry-run`）。
pub fn prune_mod_sandbox_attestation_delta_patch_store_cli(
    options: &ModSandboxAttestationDeltaPatchStorePruneOptions,
) -> Result<(ModSandboxAttestationDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-history` must be within 1..={MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT} (got {})",
                options.max_history
            ),
            options.format,
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-quarantine` must be within 1..={MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT} (got {})",
                options.max_quarantine
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.is_file() {
        read_and_validate_snapshot(&active_path)
            .ok()
            .map(|snap| snap.sequence)
    } else {
        None
    };

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_entries: Vec<(u64, String, PathBuf)> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_history_snapshot_file_name(name) {
            continue;
        }
        let seq = parse_mod_sandbox_attestation_delta_patch_history_sequence(name)
            .or_else(|| read_and_validate_snapshot(&path).ok().map(|s| s.sequence))
            .unwrap_or(0);
        history_entries.push((seq, name.to_owned(), path));
    }
    history_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut pruned_history_files = Vec::new();
    let mut remaining_history = history_entries.len();
    for (seq, name, path) in &history_entries {
        if remaining_history <= options.max_history {
            break;
        }
        if protected_active_seq.is_some_and(|active_seq| active_seq == *seq && *seq > 0) {
            continue;
        }
        if !options.dry_run {
            fs::remove_file(path).map_err(|e| {
                make_io_or_format_error(
                    "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                    &format!("remove history file `{}`: {e}", path.display()),
                    options.format,
                )
            })?;
        }
        pruned_history_files.push(name.clone());
        remaining_history -= 1;
    }

    let quarantine_dir = options
        .store_dir
        .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_paths = list_sorted_files(&quarantine_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;
    let mut pruned_quarantine_files = Vec::new();
    let mut remaining_quarantine = quarantine_paths.len();
    for path in &quarantine_paths {
        if remaining_quarantine <= options.max_quarantine {
            break;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !options.dry_run {
            fs::remove_file(path).map_err(|e| {
                make_io_or_format_error(
                    "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                    &format!("remove quarantine file `{}`: {e}", path.display()),
                    options.format,
                )
            })?;
        }
        pruned_quarantine_files.push(name.to_owned());
        remaining_quarantine -= 1;
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_entries = list_leftover_tmp_entries(&options.store_dir).map_err(|e| {
            make_io_or_format_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                &e,
                options.format,
            )
        })?;
        for (rel, path) in tmp_entries {
            if !options.dry_run {
                fs::remove_file(&path).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO",
                        &format!("remove residual temp file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = ModSandboxAttestationDeltaPatchStorePruneReport {
        store_dir: store_dir_display,
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        retained_history_count: remaining_history,
        retained_quarantine_count: remaining_quarantine,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);

    let rendered = render_prune_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

// ============================================================================
// CLI 帮助与命令行参数分发
// ============================================================================

/// 返回 `mod-sandbox-attestation-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_sandbox_attestation_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-sandbox-attestation-delta-patch-store - offline verification, diff, timeline compliance audit, and prune CLI for mod sandbox attestation delta patch stores (Spec #293)",
        "",
        "Usage:",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store diff (<store_dir> | --store <store_dir>) (--from <seq> | --from-seq <seq>) (--to <seq> | --to-seq <seq>) [--fail-on-change] [--fail-on-removed] [--fail-on-trust-tier-downgrade] [--fail-on-signature-policy-downgrade] [--fail-on-locked-change] [--fail-on-high-risk-revocation-removal] [--fail-on-audit-regression] [--fail-on-blocked] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-approved] [--fail-on-blocked] [--fail-on-warnings] [--disallow-trust-tier-downgrade] [--disallow-signature-policy-downgrade] [--disallow-protected-mutation] [--disallow-immutable-mutation] [--disallow-revocation-rollback] [--disallow-high-risk-revocation-removal] [--min-trust-tier <tier>] [--min-signature-policy <policy>] [--max-chain-depth <u8>] [--max-findings <usize>] [--max-total-deltas <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "Exit codes:",
        "  0   Success",
        "  126 Verification failed (digest mismatch, corrupted snapshot, sequence inconsistency, or --strict violation)",
        "  127 Audit or diff compliance gate violation",
        "  128 I/O error, missing store/sequence, or invalid CLI/config format",
    ]
    .join("\n")
}

/// 分发 `unbound-engine-hub mod-sandbox-attestation-delta-patch-store` 子命令参数。
pub fn run_mod_sandbox_attestation_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(
            mod_sandbox_attestation_delta_patch_store_usage_text(),
        ));
    };
    if matches!(first, "-h" | "--help" | "help") {
        return Ok(mod_sandbox_attestation_delta_patch_store_usage_text());
    }
    let rest = &args[1..];
    match first {
        "inspect" => {
            let options = parse_inspect_args(rest)?;
            let (_, rendered) = inspect_mod_sandbox_attestation_delta_patch_store_cli(&options)?;
            Ok(rendered)
        }
        "verify" => {
            let options = parse_verify_args(rest)?;
            let (_, rendered) = verify_mod_sandbox_attestation_delta_patch_store_cli(&options)?;
            Ok(rendered)
        }
        "diff" => {
            let options = parse_diff_args(rest)?;
            let (_, rendered) = diff_mod_sandbox_attestation_delta_patch_store_cli(&options)?;
            Ok(rendered)
        }
        "audit" => {
            let options = parse_audit_args(rest)?;
            let (_, rendered) = audit_mod_sandbox_attestation_delta_patch_store_cli(&options)?;
            Ok(rendered)
        }
        "prune" => {
            let options = parse_prune_args(rest)?;
            let (_, rendered) = prune_mod_sandbox_attestation_delta_patch_store_cli(&options)?;
            Ok(rendered)
        }
        other => Err(HubError::InvalidArguments(format!(
            "unknown `mod-sandbox-attestation-delta-patch-store` action `{other}`\n\n{}",
            mod_sandbox_attestation_delta_patch_store_usage_text()
        ))),
    }
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut ModSandboxAttestationDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    if arg == "--store" {
        let val = next_arg_value(args, *idx, "--store")?;
        set_store_dir(store_dir, val)?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--store=") {
        set_store_dir(store_dir, val)?;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--format" {
        let val = next_arg_value(args, *idx, "--format")?;
        *format = ModSandboxAttestationDeltaPatchStoreOutputFormat::parse_str(val)
            .map_err(HubError::InvalidArguments)?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--format=") {
        *format = ModSandboxAttestationDeltaPatchStoreOutputFormat::parse_str(val)
            .map_err(HubError::InvalidArguments)?;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--json" {
        *format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Json;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--ron" {
        *format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--out" {
        let val = next_arg_value(args, *idx, "--out")?;
        set_out_path(out_path, val)?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--out=") {
        set_out_path(out_path, val)?;
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

fn next_arg_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1)
        .map(String::as_str)
        .ok_or_else(|| HubError::InvalidArguments(format!("missing value for `{flag}`")))
}

fn set_store_dir(slot: &mut Option<PathBuf>, raw: &str) -> Result<(), HubError> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "store directory path must not be empty or contain NUL bytes",
        )));
    }
    if slot.is_some() {
        return Err(HubError::InvalidArguments(String::from(
            "store directory specified more than once",
        )));
    }
    *slot = Some(PathBuf::from(raw));
    Ok(())
}

fn set_out_path(slot: &mut Option<PathBuf>, raw: &str) -> Result<(), HubError> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "`--out` path must not be empty or contain NUL bytes",
        )));
    }
    *slot = Some(PathBuf::from(raw));
    Ok(())
}

fn parse_u64_flag(flag: &str, raw: &str) -> Result<u64, HubError> {
    raw.parse::<u64>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid u64 for `{flag}`: `{raw}`")))
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32, HubError> {
    raw.parse::<u32>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid u32 for `{flag}`: `{raw}`")))
}

fn parse_u8_flag(flag: &str, raw: &str) -> Result<u8, HubError> {
    raw.parse::<u8>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid u8 for `{flag}`: `{raw}`")))
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, HubError> {
    raw.parse::<usize>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid usize for `{flag}`: `{raw}`")))
}

fn parse_inspect_args(
    args: &[String],
) -> Result<ModSandboxAttestationDeltaPatchStoreInspectOptions, HubError> {
    let mut store_dir = None;
    let mut format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-sandbox-attestation-delta-patch-store inspect`"
            )));
        }
        set_store_dir(&mut store_dir, arg)?;
        idx += 1;
    }
    let store_dir = store_dir.ok_or_else(|| {
        HubError::InvalidArguments(String::from(
            "missing <store_dir> (or `--store <store_dir>`) for `inspect`",
        ))
    })?;
    Ok(ModSandboxAttestationDeltaPatchStoreInspectOptions {
        store_dir,
        format,
        out_path,
    })
}

fn parse_verify_args(
    args: &[String],
) -> Result<ModSandboxAttestationDeltaPatchStoreVerifyOptions, HubError> {
    let mut store_dir = None;
    let mut strict = false;
    let mut target_seq = None;
    let mut format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--strict" {
            strict = true;
            idx += 1;
        } else if arg == "--seq" {
            let val = next_arg_value(args, idx, "--seq")?;
            target_seq = Some(parse_u64_flag("--seq", val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seq=") {
            target_seq = Some(parse_u64_flag("--seq", val)?);
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-sandbox-attestation-delta-patch-store verify`"
            )));
        } else {
            set_store_dir(&mut store_dir, arg)?;
            idx += 1;
        }
    }
    let store_dir = store_dir.ok_or_else(|| {
        HubError::InvalidArguments(String::from(
            "missing <store_dir> (or `--store <store_dir>`) for `verify`",
        ))
    })?;
    Ok(ModSandboxAttestationDeltaPatchStoreVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    })
}

fn parse_diff_args(
    args: &[String],
) -> Result<ModSandboxAttestationDeltaPatchStoreDiffOptions, HubError> {
    let mut store_dir = None;
    let mut from_seq = None;
    let mut to_seq = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_trust_tier_downgrade = false;
    let mut fail_on_signature_policy_downgrade = false;
    let mut fail_on_locked_change = false;
    let mut fail_on_high_risk_revocation_removal = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--from" || arg == "--from-seq" {
            let val = next_arg_value(args, idx, arg)?;
            from_seq = Some(parse_u64_flag(arg, val)?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--from=")
            .or_else(|| arg.strip_prefix("--from-seq="))
        {
            from_seq = Some(parse_u64_flag("--from", val)?);
            idx += 1;
        } else if arg == "--to" || arg == "--to-seq" {
            let val = next_arg_value(args, idx, arg)?;
            to_seq = Some(parse_u64_flag(arg, val)?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--to=")
            .or_else(|| arg.strip_prefix("--to-seq="))
        {
            to_seq = Some(parse_u64_flag("--to", val)?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-removed" {
            fail_on_removed = true;
            idx += 1;
        } else if arg == "--fail-on-trust-tier-downgrade" {
            fail_on_trust_tier_downgrade = true;
            idx += 1;
        } else if arg == "--fail-on-signature-policy-downgrade" {
            fail_on_signature_policy_downgrade = true;
            idx += 1;
        } else if arg == "--fail-on-locked-change" {
            fail_on_locked_change = true;
            idx += 1;
        } else if arg == "--fail-on-high-risk-revocation-removal" {
            fail_on_high_risk_revocation_removal = true;
            idx += 1;
        } else if arg == "--fail-on-audit-regression" {
            fail_on_audit_regression = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-sandbox-attestation-delta-patch-store diff`"
            )));
        } else {
            set_store_dir(&mut store_dir, arg)?;
            idx += 1;
        }
    }

    let store_dir = store_dir.ok_or_else(|| {
        HubError::InvalidArguments(String::from(
            "missing <store_dir> (or `--store <store_dir>`) for `diff`",
        ))
    })?;
    let from_seq = from_seq.ok_or_else(|| {
        HubError::InvalidArguments(String::from("missing `--from <seq>` for `diff`"))
    })?;
    let to_seq = to_seq.ok_or_else(|| {
        HubError::InvalidArguments(String::from("missing `--to <seq>` for `diff`"))
    })?;

    Ok(ModSandboxAttestationDeltaPatchStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_removed,
        fail_on_trust_tier_downgrade,
        fail_on_signature_policy_downgrade,
        fail_on_locked_change,
        fail_on_high_risk_revocation_removal,
        fail_on_audit_regression,
        fail_on_blocked,
        format,
        out_path,
    })
}

fn parse_audit_args(
    args: &[String],
) -> Result<ModSandboxAttestationDeltaPatchStoreAuditOptions, HubError> {
    let mut store_dir = None;
    let mut format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut opts = ModSandboxAttestationDeltaPatchStoreAuditOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--require-approved" {
            opts.require_approved = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            opts.fail_on_blocked = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            opts.fail_on_warnings = true;
            idx += 1;
        } else if arg == "--disallow-trust-tier-downgrade" {
            opts.disallow_trust_tier_downgrade = true;
            idx += 1;
        } else if arg == "--disallow-signature-policy-downgrade" {
            opts.disallow_signature_policy_downgrade = true;
            idx += 1;
        } else if arg == "--disallow-protected-mutation" {
            opts.disallow_protected_mutation = true;
            idx += 1;
        } else if arg == "--disallow-immutable-mutation" {
            opts.disallow_immutable_mutation = true;
            idx += 1;
        } else if arg == "--disallow-revocation-rollback" {
            opts.disallow_revocation_rollback = true;
            idx += 1;
        } else if arg == "--disallow-high-risk-revocation-removal" {
            opts.disallow_high_risk_revocation_removal = true;
            idx += 1;
        } else if arg == "--min-trust-tier" {
            let val = next_arg_value(args, idx, "--min-trust-tier")?;
            opts.min_trust_tier = Some(
                ModSandboxAttestationDeltaTrustTier::parse_str(val)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--min-trust-tier=") {
            opts.min_trust_tier = Some(
                ModSandboxAttestationDeltaTrustTier::parse_str(val)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 1;
        } else if arg == "--min-signature-policy" {
            let val = next_arg_value(args, idx, "--min-signature-policy")?;
            opts.min_signature_policy = Some(
                ModSandboxAttestationDeltaSignaturePolicy::parse_str(val)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--min-signature-policy=") {
            opts.min_signature_policy = Some(
                ModSandboxAttestationDeltaSignaturePolicy::parse_str(val)
                    .map_err(HubError::InvalidArguments)?,
            );
            idx += 1;
        } else if arg == "--max-chain-depth" {
            let val = next_arg_value(args, idx, "--max-chain-depth")?;
            opts.max_chain_depth = Some(parse_u8_flag("--max-chain-depth", val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-chain-depth=") {
            opts.max_chain_depth = Some(parse_u8_flag("--max-chain-depth", val)?);
            idx += 1;
        } else if arg == "--max-findings" {
            let val = next_arg_value(args, idx, "--max-findings")?;
            opts.max_findings = Some(parse_usize_flag("--max-findings", val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-findings=") {
            opts.max_findings = Some(parse_usize_flag("--max-findings", val)?);
            idx += 1;
        } else if arg == "--max-total-deltas" {
            let val = next_arg_value(args, idx, "--max-total-deltas")?;
            opts.max_total_deltas = Some(parse_u32_flag("--max-total-deltas", val)?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-total-deltas=") {
            opts.max_total_deltas = Some(parse_u32_flag("--max-total-deltas", val)?);
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-sandbox-attestation-delta-patch-store audit`"
            )));
        } else {
            set_store_dir(&mut store_dir, arg)?;
            idx += 1;
        }
    }

    opts.store_dir = store_dir.ok_or_else(|| {
        HubError::InvalidArguments(String::from(
            "missing <store_dir> (or `--store <store_dir>`) for `audit`",
        ))
    })?;
    opts.format = format;
    opts.out_path = out_path;
    Ok(opts)
}

fn parse_prune_args(
    args: &[String],
) -> Result<ModSandboxAttestationDeltaPatchStorePruneOptions, HubError> {
    let mut store_dir = None;
    let mut format = ModSandboxAttestationDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut opts = ModSandboxAttestationDeltaPatchStorePruneOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--max-history" {
            let val = next_arg_value(args, idx, "--max-history")?;
            opts.max_history = parse_usize_flag("--max-history", val)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-history=") {
            opts.max_history = parse_usize_flag("--max-history", val)?;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let val = next_arg_value(args, idx, "--max-quarantine")?;
            opts.max_quarantine = parse_usize_flag("--max-quarantine", val)?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            opts.max_quarantine = parse_usize_flag("--max-quarantine", val)?;
            idx += 1;
        } else if arg == "--clean-tmp" {
            opts.clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            opts.dry_run = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-sandbox-attestation-delta-patch-store prune`"
            )));
        } else {
            set_store_dir(&mut store_dir, arg)?;
            idx += 1;
        }
    }

    opts.store_dir = store_dir.ok_or_else(|| {
        HubError::InvalidArguments(String::from(
            "missing <store_dir> (or `--store <store_dir>`) for `prune`",
        ))
    })?;
    opts.format = format;
    opts.out_path = out_path;
    Ok(opts)
}

// ============================================================================
// 文件系统与错误辅助
// ============================================================================

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.exists() {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(store_dir)
            ),
            format,
        ));
    }
    if !store_dir.is_dir() {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_NOT_DIR",
            &format!(
                "store path `{}` is not a directory",
                normalize_display_path(store_dir)
            ),
            format,
        ));
    }
    Ok(())
}

fn normalize_display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(normalize_display_path)
        .unwrap_or_else(|_| normalize_display_path(path))
}

fn is_history_snapshot_file_name(file_name: &str) -> bool {
    file_name.ends_with(&format!(
        ".{MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION}"
    )) && !file_name.ends_with(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX)
}

fn list_sorted_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| format!("read directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("iterate directory `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn list_quarantine_file_names(store_dir: &Path) -> Result<Vec<String>, String> {
    let dir = store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut names = Vec::new();
    for path in list_sorted_files(&dir)? {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn list_leftover_tmp_entries(store_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let dirs = [
        store_dir.to_path_buf(),
        store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME),
        store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME),
    ];
    let mut items = Vec::new();
    for dir in dirs {
        for path in list_sorted_files(&dir)? {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX)
            {
                items.push((relative_display(store_dir, &path), path));
            }
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(items)
}

fn list_leftover_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_leftover_tmp_entries(store_dir)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect())
}

fn find_history_file_for_sequence(store_dir: &Path, seq: u64) -> Result<Option<PathBuf>, String> {
    let history_dir = store_dir.join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME);
    for path in list_sorted_files(&history_dir)? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_history_snapshot_file_name(name) {
            continue;
        }
        if parse_mod_sandbox_attestation_delta_patch_history_sequence(name) == Some(seq) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

fn load_sequence_snapshot(
    store_dir: &Path,
    seq: u64,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, HubError> {
    if seq == 0 {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_INVALID_SEQ",
            "sequence must be >= 1",
            format,
        ));
    }
    let path = find_history_file_for_sequence(store_dir, seq)
        .map_err(|e| {
            make_io_or_format_error("MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO", &e, format)
        })?
        .ok_or_else(|| {
            make_io_or_format_error(
                "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
                &format!(
                    "history snapshot seq {seq} not found in `{}`",
                    normalize_display_path(store_dir)
                ),
                format,
            )
        })?;
    read_and_validate_snapshot(&path).map_err(|e| {
        make_verify_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CORRUPTED",
            &e,
            format,
        )
    })
}

fn read_and_validate_snapshot(
    path: &Path,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
    if bytes.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot `{}` size {} exceeds maximum {} bytes",
            path.display(),
            bytes.len(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("snapshot `{}` is not valid UTF-8: {e}", path.display()))?;
    parse_mod_sandbox_attestation_delta_patch_snapshot_str(text)
}

fn check_snapshot_file(
    role: &str,
    relative_path: &str,
    path: &Path,
) -> ModSandboxAttestationDeltaPatchStoreFileCheck {
    match read_and_validate_snapshot(path) {
        Ok(snap) => ModSandboxAttestationDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            relative_path: relative_path.to_owned(),
            valid: true,
            sequence: Some(snap.sequence),
            patch_id: Some(snap.patch_id),
            content_blake3_hex: Some(snap.content_blake3_hex),
            error: None,
        },
        Err(err) => ModSandboxAttestationDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            relative_path: relative_path.to_owned(),
            valid: false,
            sequence: None,
            patch_id: None,
            content_blake3_hex: None,
            error: Some(err),
        },
    }
}

fn verify_history_filename_consistency(
    file_name: &str,
    check: &ModSandboxAttestationDeltaPatchStoreFileCheck,
    violations: &mut Vec<String>,
) {
    let Some((file_seq, file_patch_id)) = parse_history_file_parts(file_name) else {
        violations.push(format!(
            "history filename `{file_name}` does not follow canonical `seq_<20-digit>_<patch_id>.ron` format"
        ));
        return;
    };
    if let Some(snap_seq) = check.sequence
        && snap_seq != file_seq
    {
        violations.push(format!(
            "history filename `{file_name}` encodes seq {file_seq} but snapshot payload has seq {snap_seq}"
        ));
    }
    if let (Some(file_pid), Some(snap_pid)) = (file_patch_id, check.patch_id.as_deref())
        && file_pid != snap_pid
    {
        violations.push(format!(
            "history filename `{file_name}` encodes patch_id `{file_pid}` but snapshot payload has `{snap_pid}`"
        ));
    }
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    let mut payload = rendered.to_owned();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    atomic_write_file(path, payload.as_bytes()).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            format,
        )
    })
}

fn make_error_report(
    code: &'static str,
    exit_code: u8,
    message: &str,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"status\": \"failed\",\n");
            out.push_str("  \"error_code\": ");
            write_json_str(&mut out, code);
            out.push_str(",\n");
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            out.push_str("  \"message\": ");
            write_json_str(&mut out, message);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_str(&mut out, code);
            out.push_str(",\n");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n)");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            format!("[{code}] {message}")
        }
    }
}

fn make_verify_error(
    code: &'static str,
    message: &str,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModSandboxAttestationDeltaPatchStoreVerifyFailed {
        code,
        report: make_error_report(
            code,
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_VERIFY_FAILED,
            message,
            format,
        ),
    }
}

fn make_io_or_format_error(
    code: &'static str,
    message: &str,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModSandboxAttestationDeltaPatchStoreIoOrFormatError {
        code,
        report: make_error_report(
            code,
            EXIT_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            message,
            format,
        ),
    }
}

// ============================================================================
// 报告确定性 BLAKE3 摘要
// ============================================================================

fn compute_inspect_report_digest(
    report: &ModSandboxAttestationDeltaPatchStoreInspectReport,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, report.integrity_status.as_str());
    h.write_bytes(&[u8::from(report.active_exists)]);
    hash_opt_str(
        &mut h,
        report
            .active_summary
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    hash_opt_str(&mut h, report.active_error.as_deref());
    h.write_bytes(&[
        u8::from(report.backup_exists),
        u8::from(report.backup_valid),
    ]);
    hash_opt_str(&mut h, report.backup_error.as_deref());
    h.write_bytes(&(report.history_items.len() as u64).to_le_bytes());
    for item in &report.history_items {
        hash_str(&mut h, &item.file_name);
        h.write_bytes(&[u8::from(item.valid)]);
        hash_opt_str(
            &mut h,
            item.summary.as_ref().map(|s| s.content_blake3_hex.as_str()),
        );
        hash_opt_str(&mut h, item.error.as_deref());
    }
    h.write_bytes(&(report.quarantine_files.len() as u64).to_le_bytes());
    for f in &report.quarantine_files {
        hash_str(&mut h, f);
    }
    h.write_bytes(&(report.leftover_tmp_files.len() as u64).to_le_bytes());
    for f in &report.leftover_tmp_files {
        hash_str(&mut h, f);
    }
    hash_to_hex(&h.finalize())
}

fn compute_verify_report_digest(
    report: &ModSandboxAttestationDeltaPatchStoreVerifyReport,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "verify");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.strict), u8::from(report.verified)]);
    h.write_bytes(&report.target_seq.unwrap_or(0).to_le_bytes());
    h.write_bytes(&(report.checks.len() as u64).to_le_bytes());
    for c in &report.checks {
        hash_str(&mut h, &c.role);
        hash_str(&mut h, &c.relative_path);
        h.write_bytes(&[u8::from(c.valid)]);
        h.write_bytes(&c.sequence.unwrap_or(0).to_le_bytes());
        hash_opt_str(&mut h, c.patch_id.as_deref());
        hash_opt_str(&mut h, c.content_blake3_hex.as_deref());
        hash_opt_str(&mut h, c.error.as_deref());
    }
    h.write_bytes(&(report.strict_violations.len() as u64).to_le_bytes());
    for v in &report.strict_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(report: &ModSandboxAttestationDeltaPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, &report.diff.diff_blake3_hex);
    h.write_bytes(&[
        u8::from(report.changed),
        u8::from(report.audit_regressed),
        u8::from(report.gate_passed),
    ]);
    h.write_bytes(&(report.removed_change_count as u64).to_le_bytes());
    h.write_bytes(&report.trust_tier_downgrade_count.to_le_bytes());
    h.write_bytes(&report.signature_policy_downgrade_count.to_le_bytes());
    h.write_bytes(&report.locked_change_count.to_le_bytes());
    h.write_bytes(&report.high_risk_revocation_removal_count.to_le_bytes());
    hash_str(&mut h, report.from_audit_status.as_str());
    hash_str(&mut h, report.to_audit_status.as_str());
    h.write_bytes(&(report.gate_violations.len() as u64).to_le_bytes());
    for v in &report.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(report: &ModSandboxAttestationDeltaPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, &report.active_summary.content_blake3_hex);
    h.write_bytes(&(report.history_count as u64).to_le_bytes());
    h.write_bytes(&[u8::from(report.policy_gate_passed)]);
    h.write_bytes(&(report.transitions.len() as u64).to_le_bytes());
    for t in &report.transitions {
        h.write_bytes(&t.from_seq.to_le_bytes());
        h.write_bytes(&t.to_seq.to_le_bytes());
        hash_str(&mut h, &t.diff_blake3_hex);
        h.write_bytes(&[
            u8::from(t.minimum_trust_tier_changed),
            u8::from(t.audit_regressed),
        ]);
    }
    h.write_bytes(&(report.gate_violations.len() as u64).to_le_bytes());
    for v in &report.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(report: &ModSandboxAttestationDeltaPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "prune");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.dry_run)]);
    h.write_bytes(&(report.max_history as u64).to_le_bytes());
    h.write_bytes(&(report.max_quarantine as u64).to_le_bytes());
    h.write_bytes(&report.protected_active_seq.unwrap_or(0).to_le_bytes());
    h.write_bytes(&(report.pruned_history_files.len() as u64).to_le_bytes());
    for f in &report.pruned_history_files {
        hash_str(&mut h, f);
    }
    h.write_bytes(&(report.pruned_quarantine_files.len() as u64).to_le_bytes());
    for f in &report.pruned_quarantine_files {
        hash_str(&mut h, f);
    }
    h.write_bytes(&(report.cleaned_tmp_files.len() as u64).to_le_bytes());
    for f in &report.cleaned_tmp_files {
        hash_str(&mut h, f);
    }
    h.write_bytes(&(report.retained_history_count as u64).to_le_bytes());
    h.write_bytes(&(report.retained_quarantine_count as u64).to_le_bytes());
    hash_to_hex(&h.finalize())
}

// ============================================================================
// 报告渲染（Text / JSON / RON）
// ============================================================================

fn render_inspect_report(
    report: &ModSandboxAttestationDeltaPatchStoreInspectReport,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-sandbox-attestation-delta-patch-store inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "integrity_status: {}",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "active_exists: {}", report.active_exists);
            if let Some(s) = &report.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} patch_id={} baseline={} ({}->{}) min_tier={}->{} deltas={} audit={} content_blake3={}",
                    s.sequence,
                    s.patch_id,
                    s.base_baseline_id,
                    s.base_baseline_sequence,
                    s.target_baseline_sequence,
                    s.base_minimum_trust_tier.as_str(),
                    s.target_minimum_trust_tier.as_str(),
                    s.total_deltas,
                    s.audit_status.as_str(),
                    s.content_blake3_hex
                );
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(
                out,
                "backup: exists={} valid={}",
                report.backup_exists, report.backup_valid
            );
            let _ = writeln!(
                out,
                "history: total={} valid={} corrupt={}",
                report.history_total_count,
                report.history_valid_count,
                report.history_corrupt_count
            );
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(
                out,
                "leftover_tmp_count: {}",
                report.leftover_tmp_files.len()
            );
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"action\": \"inspect\",\n");
            out.push_str("  \"status\": \"ok\",\n");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n  \"integrity_status\": ");
            write_json_str(&mut out, report.integrity_status.as_str());
            let _ = writeln!(out, ",\n  \"active_exists\": {},", report.active_exists);
            out.push_str("  \"active_summary\": ");
            match &report.active_summary {
                Some(s) => write_summary_json(&mut out, s, 2),
                None => out.push_str("null"),
            }
            out.push_str(",\n  \"active_error\": ");
            write_opt_json_str(&mut out, report.active_error.as_deref());
            let _ = writeln!(out, ",\n  \"backup_exists\": {},", report.backup_exists);
            let _ = writeln!(out, "  \"backup_valid\": {},", report.backup_valid);
            out.push_str("  \"backup_error\": ");
            write_opt_json_str(&mut out, report.backup_error.as_deref());
            let _ = writeln!(
                out,
                ",\n  \"history_total_count\": {},",
                report.history_total_count
            );
            let _ = writeln!(
                out,
                "  \"history_valid_count\": {},",
                report.history_valid_count
            );
            let _ = writeln!(
                out,
                "  \"history_corrupt_count\": {},",
                report.history_corrupt_count
            );
            out.push_str("  \"history_items\": [");
            for (idx, item) in report.history_items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("\n    {\n      \"file_name\": ");
                write_json_str(&mut out, &item.file_name);
                let _ = writeln!(out, ",\n      \"valid\": {},", item.valid);
                out.push_str("      \"summary\": ");
                match &item.summary {
                    Some(s) => write_summary_json(&mut out, s, 6),
                    None => out.push_str("null"),
                }
                out.push_str(",\n      \"error\": ");
                write_opt_json_str(&mut out, item.error.as_deref());
                out.push_str("\n    }");
            }
            if !report.history_items.is_empty() {
                out.push_str("\n  ");
            }
            out.push_str("],\n  \"quarantine_files\": ");
            write_json_str_array(&mut out, &report.quarantine_files);
            out.push_str(",\n  \"leftover_tmp_files\": ");
            write_json_str_array(&mut out, &report.leftover_tmp_files);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    action: \"inspect\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            out.push_str(",\n    integrity_status: ");
            write_ron_str(&mut out, report.integrity_status.as_str());
            let _ = writeln!(out, ",\n    active_exists: {},", report.active_exists);
            let _ = writeln!(out, "    backup_exists: {},", report.backup_exists);
            let _ = writeln!(out, "    backup_valid: {},", report.backup_valid);
            let _ = writeln!(
                out,
                "    history_total_count: {},",
                report.history_total_count
            );
            let _ = writeln!(
                out,
                "    history_valid_count: {},",
                report.history_valid_count
            );
            let _ = writeln!(
                out,
                "    history_corrupt_count: {},",
                report.history_corrupt_count
            );
            out.push_str("    quarantine_files: ");
            write_ron_str_list(&mut out, &report.quarantine_files);
            out.push_str(",\n    leftover_tmp_files: ");
            write_ron_str_list(&mut out, &report.leftover_tmp_files);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    report: &ModSandboxAttestationDeltaPatchStoreVerifyReport,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-sandbox-attestation-delta-patch-store verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "strict: {}", report.strict);
            if let Some(seq) = report.target_seq {
                let _ = writeln!(out, "target_seq: {seq}");
            }
            let _ = writeln!(out, "verified: {}", report.verified);
            let _ = writeln!(
                out,
                "files: valid={} failed={}",
                report.valid_file_count, report.failed_file_count
            );
            for v in &report.strict_violations {
                let _ = writeln!(out, "violation: {v}");
            }
            for c in &report.checks {
                if let Some(err) = &c.error {
                    let _ = writeln!(
                        out,
                        "failed_file: [{}] {} -> {err}",
                        c.role, c.relative_path
                    );
                }
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"action\": \"verify\",\n");
            let _ = writeln!(
                out,
                "  \"status\": \"{}\",",
                if report.verified { "ok" } else { "failed" }
            );
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n  \"strict\": {},", report.strict);
            out.push_str("  \"target_seq\": ");
            match report.target_seq {
                Some(seq) => {
                    let _ = write!(out, "{seq}");
                }
                None => out.push_str("null"),
            }
            let _ = writeln!(out, ",\n  \"verified\": {},", report.verified);
            let _ = writeln!(out, "  \"valid_file_count\": {},", report.valid_file_count);
            let _ = writeln!(
                out,
                "  \"failed_file_count\": {},",
                report.failed_file_count
            );
            out.push_str("  \"leftover_tmp_files\": ");
            write_json_str_array(&mut out, &report.leftover_tmp_files);
            out.push_str(",\n  \"quarantine_files\": ");
            write_json_str_array(&mut out, &report.quarantine_files);
            out.push_str(",\n  \"checks\": [");
            for (idx, c) in report.checks.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("\n    {\n      \"role\": ");
                write_json_str(&mut out, &c.role);
                out.push_str(",\n      \"relative_path\": ");
                write_json_str(&mut out, &c.relative_path);
                let _ = writeln!(out, ",\n      \"valid\": {},", c.valid);
                out.push_str("      \"sequence\": ");
                match c.sequence {
                    Some(seq) => {
                        let _ = write!(out, "{seq}");
                    }
                    None => out.push_str("null"),
                }
                out.push_str(",\n      \"patch_id\": ");
                write_opt_json_str(&mut out, c.patch_id.as_deref());
                out.push_str(",\n      \"content_blake3_hex\": ");
                write_opt_json_str(&mut out, c.content_blake3_hex.as_deref());
                out.push_str(",\n      \"error\": ");
                write_opt_json_str(&mut out, c.error.as_deref());
                out.push_str("\n    }");
            }
            if !report.checks.is_empty() {
                out.push_str("\n  ");
            }
            out.push_str("],\n  \"strict_violations\": ");
            write_json_str_array(&mut out, &report.strict_violations);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    action: \"verify\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n    strict: {},", report.strict);
            let _ = writeln!(out, "    verified: {},", report.verified);
            let _ = writeln!(out, "    valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", report.failed_file_count);
            out.push_str("    strict_violations: ");
            write_ron_str_list(&mut out, &report.strict_violations);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_diff_report(
    report: &ModSandboxAttestationDeltaPatchStoreDiffReport,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-sandbox-attestation-delta-patch-store diff");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "range: seq {} ({}) -> seq {} ({})",
                report.diff.from_sequence,
                report.diff.from_patch_id,
                report.diff.to_sequence,
                report.diff.to_patch_id
            );
            let _ = writeln!(
                out,
                "changed: {} (added={}, modified={}, removed={}, minimum_trust_tier_changed={})",
                report.changed,
                report.diff.added_count,
                report.diff.modified_count,
                report.diff.removed_count,
                report.diff.minimum_trust_tier_changed
            );
            let _ = writeln!(
                out,
                "audit: {} -> {} (regressed={})",
                report.from_audit_status.as_str(),
                report.to_audit_status.as_str(),
                report.audit_regressed
            );
            let _ = writeln!(out, "gate_passed: {}", report.gate_passed);
            for v in &report.gate_violations {
                let _ = writeln!(out, "gate_violation: {v}");
            }
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"action\": \"diff\",\n");
            let _ = writeln!(
                out,
                "  \"status\": \"{}\",",
                if report.gate_passed { "ok" } else { "failed" }
            );
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            let _ = writeln!(
                out,
                ",\n  \"from_sequence\": {},",
                report.diff.from_sequence
            );
            let _ = writeln!(out, "  \"to_sequence\": {},", report.diff.to_sequence);
            out.push_str("  \"from_patch_id\": ");
            write_json_str(&mut out, &report.diff.from_patch_id);
            out.push_str(",\n  \"to_patch_id\": ");
            write_json_str(&mut out, &report.diff.to_patch_id);
            let _ = writeln!(out, ",\n  \"changed\": {},", report.changed);
            let _ = writeln!(
                out,
                "  \"minimum_trust_tier_changed\": {},",
                report.diff.minimum_trust_tier_changed
            );
            let _ = writeln!(out, "  \"added_count\": {},", report.diff.added_count);
            let _ = writeln!(out, "  \"modified_count\": {},", report.diff.modified_count);
            let _ = writeln!(out, "  \"removed_count\": {},", report.diff.removed_count);
            let _ = writeln!(
                out,
                "  \"removed_change_count\": {},",
                report.removed_change_count
            );
            let _ = writeln!(
                out,
                "  \"trust_tier_downgrade_count\": {},",
                report.trust_tier_downgrade_count
            );
            let _ = writeln!(
                out,
                "  \"signature_policy_downgrade_count\": {},",
                report.signature_policy_downgrade_count
            );
            let _ = writeln!(
                out,
                "  \"locked_change_count\": {},",
                report.locked_change_count
            );
            let _ = writeln!(
                out,
                "  \"high_risk_revocation_removal_count\": {},",
                report.high_risk_revocation_removal_count
            );
            out.push_str("  \"from_audit_status\": ");
            write_json_str(&mut out, report.from_audit_status.as_str());
            out.push_str(",\n  \"to_audit_status\": ");
            write_json_str(&mut out, report.to_audit_status.as_str());
            let _ = writeln!(out, ",\n  \"audit_regressed\": {},", report.audit_regressed);
            let _ = writeln!(out, "  \"gate_passed\": {},", report.gate_passed);
            out.push_str("  \"gate_violations\": ");
            write_json_str_array(&mut out, &report.gate_violations);
            out.push_str(",\n  \"entries\": [");
            for (idx, e) in report.diff.entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("\n    {\n      \"domain\": ");
                write_json_str(&mut out, &e.domain);
                out.push_str(",\n      \"target_id\": ");
                write_json_str(&mut out, &e.target_id);
                out.push_str(",\n      \"change\": ");
                write_json_str(&mut out, e.change.as_str());
                out.push_str(",\n      \"before_op\": ");
                write_opt_json_str(
                    &mut out,
                    e.before_op.map(ModSandboxAttestationDeltaOpKind::as_str),
                );
                out.push_str(",\n      \"after_op\": ");
                write_opt_json_str(
                    &mut out,
                    e.after_op.map(ModSandboxAttestationDeltaOpKind::as_str),
                );
                out.push_str("\n    }");
            }
            if !report.diff.entries.is_empty() {
                out.push_str("\n  ");
            }
            out.push_str("],\n  \"diff_blake3_hex\": ");
            write_json_str(&mut out, &report.diff.diff_blake3_hex);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    action: \"diff\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n    from_sequence: {},", report.diff.from_sequence);
            let _ = writeln!(out, "    to_sequence: {},", report.diff.to_sequence);
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    gate_passed: {},", report.gate_passed);
            out.push_str("    gate_violations: ");
            write_ron_str_list(&mut out, &report.gate_violations);
            out.push_str(",\n    diff_blake3_hex: ");
            write_ron_str(&mut out, &report.diff.diff_blake3_hex);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    report: &ModSandboxAttestationDeltaPatchStoreAuditReport,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-sandbox-attestation-delta-patch-store audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(
                out,
                "active: seq={} patch_id={} audit_status={} total_deltas={}",
                report.active_summary.sequence,
                report.active_summary.patch_id,
                report.active_summary.audit_status.as_str(),
                report.active_summary.total_deltas
            );
            let _ = writeln!(
                out,
                "timeline: history_count={} transitions={}",
                report.history_count,
                report.transitions.len()
            );
            let _ = writeln!(out, "policy_gate_passed: {}", report.policy_gate_passed);
            for v in &report.gate_violations {
                let _ = writeln!(out, "gate_violation: {v}");
            }
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"action\": \"audit\",\n");
            let _ = writeln!(
                out,
                "  \"status\": \"{}\",",
                if report.policy_gate_passed {
                    "ok"
                } else {
                    "failed"
                }
            );
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            out.push_str(",\n  \"active_summary\": ");
            write_summary_json(&mut out, &report.active_summary, 2);
            let _ = writeln!(out, ",\n  \"history_count\": {},", report.history_count);
            out.push_str("  \"transitions\": [");
            for (idx, t) in report.transitions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = writeln!(out, "\n    {{");
                let _ = writeln!(out, "      \"from_seq\": {},", t.from_seq);
                let _ = writeln!(out, "      \"to_seq\": {},", t.to_seq);
                out.push_str("      \"from_patch_id\": ");
                write_json_str(&mut out, &t.from_patch_id);
                out.push_str(",\n      \"to_patch_id\": ");
                write_json_str(&mut out, &t.to_patch_id);
                let _ = writeln!(out, ",\n      \"total_changes\": {},", t.total_changes);
                let _ = writeln!(
                    out,
                    "      \"minimum_trust_tier_changed\": {},",
                    t.minimum_trust_tier_changed
                );
                let _ = writeln!(out, "      \"audit_regressed\": {},", t.audit_regressed);
                out.push_str("      \"diff_blake3_hex\": ");
                write_json_str(&mut out, &t.diff_blake3_hex);
                out.push_str("\n    }");
            }
            if !report.transitions.is_empty() {
                out.push_str("\n  ");
            }
            let _ = writeln!(
                out,
                "],\n  \"policy_gate_passed\": {},",
                report.policy_gate_passed
            );
            out.push_str("  \"gate_violations\": ");
            write_json_str_array(&mut out, &report.gate_violations);
            out.push_str(",\n  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    action: \"audit\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n    history_count: {},", report.history_count);
            let _ = writeln!(out, "    transition_count: {},", report.transitions.len());
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
            );
            out.push_str("    gate_violations: ");
            write_ron_str_list(&mut out, &report.gate_violations);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    report: &ModSandboxAttestationDeltaPatchStorePruneReport,
    format: ModSandboxAttestationDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-sandbox-attestation-delta-patch-store prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "dry_run: {}", report.dry_run);
            let _ = writeln!(
                out,
                "limits: max_history={} max_quarantine={}",
                report.max_history, report.max_quarantine
            );
            if let Some(seq) = report.protected_active_seq {
                let _ = writeln!(out, "protected_active_seq: {seq}");
            }
            let _ = writeln!(
                out,
                "pruned: history={} quarantine={} tmp={}",
                report.pruned_history_files.len(),
                report.pruned_quarantine_files.len(),
                report.cleaned_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "retained: history={} quarantine={}",
                report.retained_history_count, report.retained_quarantine_count
            );
            let _ = write!(out, "report_blake3_hex: {}", report.report_blake3_hex);
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            out.push_str("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("  \"command\": \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("  \"action\": \"prune\",\n");
            out.push_str("  \"status\": \"ok\",\n");
            out.push_str("  \"store_dir\": ");
            write_json_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n  \"dry_run\": {},", report.dry_run);
            let _ = writeln!(out, "  \"max_history\": {},", report.max_history);
            let _ = writeln!(out, "  \"max_quarantine\": {},", report.max_quarantine);
            out.push_str("  \"protected_active_seq\": ");
            match report.protected_active_seq {
                Some(seq) => {
                    let _ = write!(out, "{seq}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\n  \"pruned_history_files\": ");
            write_json_str_array(&mut out, &report.pruned_history_files);
            out.push_str(",\n  \"pruned_quarantine_files\": ");
            write_json_str_array(&mut out, &report.pruned_quarantine_files);
            out.push_str(",\n  \"cleaned_tmp_files\": ");
            write_json_str_array(&mut out, &report.cleaned_tmp_files);
            let _ = writeln!(
                out,
                ",\n  \"retained_history_count\": {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "  \"retained_quarantine_count\": {},",
                report.retained_quarantine_count
            );
            out.push_str("  \"report_blake3_hex\": ");
            write_json_str(&mut out, &report.report_blake3_hex);
            out.push_str("\n}");
            out
        }
        ModSandboxAttestationDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_ATTESTATION_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-attestation-delta-patch-store\",\n");
            out.push_str("    action: \"prune\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &report.store_dir);
            let _ = writeln!(out, ",\n    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    max_history: {},", report.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", report.max_quarantine);
            out.push_str("    pruned_history_files: ");
            write_ron_str_list(&mut out, &report.pruned_history_files);
            out.push_str(",\n    pruned_quarantine_files: ");
            write_ron_str_list(&mut out, &report.pruned_quarantine_files);
            out.push_str(",\n    cleaned_tmp_files: ");
            write_ron_str_list(&mut out, &report.cleaned_tmp_files);
            let _ = writeln!(
                out,
                ",\n    retained_history_count: {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                report.retained_quarantine_count
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &report.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn write_summary_json(out: &mut String, s: &ModSandboxAttestationDeltaPatchSummary, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str("{\n");
    let _ = write!(out, "{inner}\"patch_id\": ");
    write_json_str(out, &s.patch_id);
    let _ = writeln!(out, ",\n{inner}\"sequence\": {},", s.sequence);
    let _ = writeln!(
        out,
        "{inner}\"logical_timestamp_ticks\": {},",
        s.logical_timestamp_ticks
    );
    let _ = write!(out, "{inner}\"base_baseline_id\": ");
    write_json_str(out, &s.base_baseline_id);
    let _ = writeln!(
        out,
        ",\n{inner}\"base_baseline_sequence\": {},",
        s.base_baseline_sequence
    );
    let _ = writeln!(
        out,
        "{inner}\"target_baseline_sequence\": {},",
        s.target_baseline_sequence
    );
    let _ = write!(out, "{inner}\"base_minimum_trust_tier\": ");
    write_json_str(out, s.base_minimum_trust_tier.as_str());
    let _ = write!(out, ",\n{inner}\"target_minimum_trust_tier\": ");
    write_json_str(out, s.target_minimum_trust_tier.as_str());
    let _ = writeln!(out, ",\n{inner}\"total_deltas\": {},", s.total_deltas);
    let _ = write!(out, "{inner}\"audit_status\": ");
    write_json_str(out, s.audit_status.as_str());
    let _ = write!(out, ",\n{inner}\"payload_blake3_hex\": ");
    write_json_str(out, &s.payload_blake3_hex);
    let _ = write!(out, ",\n{inner}\"content_blake3_hex\": ");
    write_json_str(out, &s.content_blake3_hex);
    let _ = write!(out, "\n{pad}}}");
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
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

fn write_opt_json_str(out: &mut String, s: Option<&str>) {
    match s {
        Some(v) => write_json_str(out, v),
        None => out.push_str("null"),
    }
}

fn write_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, item);
    }
    out.push(']');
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

fn write_ron_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, item);
    }
    out.push(']');
}

// ============================================================================
// 规范 LF RON 与确定性 JSON 序列化（与 persist 逐字段对齐）
// ============================================================================

/// 将补丁快照序列化为规范 LF 换行 RON 字符串。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_ron(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::new();
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snapshot.schema_version);
    out.push_str("    patch_id: ");
    write_ron_str(&mut out, &snapshot.patch_id);
    let _ = writeln!(out, ",\n    sequence: {},", snapshot.sequence);
    let _ = writeln!(
        out,
        "    logical_timestamp_ticks: {},",
        snapshot.logical_timestamp_ticks
    );
    out.push_str("    base_baseline_id: ");
    write_ron_str(&mut out, &snapshot.base_baseline_id);
    let _ = writeln!(
        out,
        ",\n    base_baseline_sequence: {},",
        snapshot.base_baseline_sequence
    );
    out.push_str("    base_baseline_blake3_hex: ");
    write_ron_str(&mut out, &snapshot.base_baseline_blake3_hex);
    let _ = writeln!(
        out,
        ",\n    base_minimum_trust_tier: {},",
        snapshot.base_minimum_trust_tier.as_str()
    );
    let _ = writeln!(
        out,
        "    target_baseline_sequence: {},",
        snapshot.target_baseline_sequence
    );
    let _ = writeln!(
        out,
        "    target_minimum_trust_tier: {},",
        snapshot.target_minimum_trust_tier.as_str()
    );

    out.push_str("    anchor_deltas: {");
    if !snapshot.anchor_deltas.is_empty() {
        out.push('\n');
        for (k, d) in &snapshot.anchor_deltas {
            out.push_str("        ");
            write_ron_str(&mut out, k);
            out.push_str(": ");
            write_anchor_delta_ron(&mut out, d, 8);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("},\n");

    out.push_str("    attestation_deltas: {");
    if !snapshot.attestation_deltas.is_empty() {
        out.push('\n');
        for (k, d) in &snapshot.attestation_deltas {
            out.push_str("        ");
            write_ron_str(&mut out, k);
            out.push_str(": ");
            write_record_delta_ron(&mut out, d, 8);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("},\n");

    out.push_str("    revocation_deltas: {");
    if !snapshot.revocation_deltas.is_empty() {
        out.push('\n');
        for (k, d) in &snapshot.revocation_deltas {
            out.push_str("        ");
            write_ron_str(&mut out, k);
            out.push_str(": ");
            write_revocation_delta_ron(&mut out, d, 8);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("},\n");

    out.push_str("    stats: (\n");
    let _ = writeln!(
        out,
        "        anchors_added: {},",
        snapshot.stats.anchors_added
    );
    let _ = writeln!(
        out,
        "        anchors_updated: {},",
        snapshot.stats.anchors_updated
    );
    let _ = writeln!(
        out,
        "        anchors_removed: {},",
        snapshot.stats.anchors_removed
    );
    let _ = writeln!(
        out,
        "        attestations_added: {},",
        snapshot.stats.attestations_added
    );
    let _ = writeln!(
        out,
        "        attestations_updated: {},",
        snapshot.stats.attestations_updated
    );
    let _ = writeln!(
        out,
        "        attestations_removed: {},",
        snapshot.stats.attestations_removed
    );
    let _ = writeln!(
        out,
        "        revocations_added: {},",
        snapshot.stats.revocations_added
    );
    let _ = writeln!(
        out,
        "        revocations_updated: {},",
        snapshot.stats.revocations_updated
    );
    let _ = writeln!(
        out,
        "        revocations_removed: {},",
        snapshot.stats.revocations_removed
    );
    let _ = writeln!(
        out,
        "        total_deltas: {},",
        snapshot.stats.total_deltas
    );
    out.push_str("    ),\n");

    out.push_str("    preflight_audit: (\n");
    let _ = writeln!(
        out,
        "        status: {},",
        snapshot.preflight_audit.status.as_str()
    );
    let _ = writeln!(
        out,
        "        protected_anchors_touched: {},",
        snapshot.preflight_audit.protected_anchors_touched
    );
    let _ = writeln!(
        out,
        "        protected_attestations_touched: {},",
        snapshot.preflight_audit.protected_attestations_touched
    );
    let _ = writeln!(
        out,
        "        immutable_items_touched: {},",
        snapshot.preflight_audit.immutable_items_touched
    );
    let _ = writeln!(
        out,
        "        trust_tier_downgrades: {},",
        snapshot.preflight_audit.trust_tier_downgrades
    );
    let _ = writeln!(
        out,
        "        signature_policy_downgrades: {},",
        snapshot.preflight_audit.signature_policy_downgrades
    );
    let _ = writeln!(
        out,
        "        revocation_rollbacks: {},",
        snapshot.preflight_audit.revocation_rollbacks
    );
    let _ = writeln!(
        out,
        "        high_risk_revocation_removals: {},",
        snapshot.preflight_audit.high_risk_revocation_removals
    );
    out.push_str("        findings: [");
    if !snapshot.preflight_audit.findings.is_empty() {
        out.push('\n');
        for f in &snapshot.preflight_audit.findings {
            out.push_str("            (\n                code: ");
            write_ron_str(&mut out, &f.code);
            out.push_str(",\n                target_id: ");
            write_ron_str(&mut out, &f.target_id);
            let _ = writeln!(out, ",\n                blocking: {},", f.blocking);
            out.push_str("                message: ");
            write_ron_str(&mut out, &f.message);
            out.push_str(",\n            ),\n");
        }
        out.push_str("        ");
    }
    out.push_str("],\n    ),\n");

    out.push_str("    notes: ");
    write_ron_str(&mut out, &snapshot.notes);
    out.push_str(",\n    payload_blake3_hex: ");
    write_ron_str(&mut out, &snapshot.payload_blake3_hex);
    out.push_str(",\n    content_blake3_hex: ");
    write_ron_str(&mut out, &snapshot.content_blake3_hex);
    out.push_str(",\n)\n");
    Ok(out)
}

fn write_trust_anchor_ron(
    out: &mut String,
    a: &ModSandboxAttestationDeltaTrustAnchor,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}anchor_id: ");
    write_ron_str(out, &a.anchor_id);
    let _ = write!(out, ",\n{inner}issuer_id: ");
    write_ron_str(out, &a.issuer_id);
    let _ = write!(out, ",\n{inner}public_key_digest_blake3_hex: ");
    write_ron_str(out, &a.public_key_digest_blake3_hex);
    let _ = writeln!(out, ",\n{inner}trust_tier: {},", a.trust_tier.as_str());
    let _ = writeln!(
        out,
        "{inner}signature_policy: {},",
        a.signature_policy.as_str()
    );
    let _ = writeln!(out, "{inner}max_chain_depth: {},", a.max_chain_depth);
    let _ = writeln!(out, "{inner}lock_policy: {},", a.lock_policy.as_str());
    let _ = write!(out, "{inner}allowed_mod_prefixes: [");
    for (idx, p) in a.allowed_mod_prefixes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, p);
    }
    let _ = write!(out, "],\n{inner}notes: ");
    write_ron_str(out, &a.notes);
    let _ = write!(out, ",\n{pad})");
}

fn write_record_ron(out: &mut String, r: &ModSandboxAttestationDeltaRecord, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}mod_id: ");
    write_ron_str(out, &r.mod_id);
    let _ = write!(out, ",\n{inner}issuer_id: ");
    write_ron_str(out, &r.issuer_id);
    let _ = write!(out, ",\n{inner}anchor_id: ");
    write_ron_str(out, &r.anchor_id);
    let _ = write!(out, ",\n{inner}attestation_digest_blake3_hex: ");
    write_ron_str(out, &r.attestation_digest_blake3_hex);
    let _ = write!(out, ",\n{inner}package_digest_blake3_hex: ");
    write_ron_str(out, &r.package_digest_blake3_hex);
    let _ = write!(out, ",\n{inner}policy_digest_blake3_hex: ");
    write_ron_str(out, &r.policy_digest_blake3_hex);
    let _ = writeln!(out, ",\n{inner}issued_epoch: {},", r.issued_epoch);
    let _ = writeln!(out, "{inner}valid_until_epoch: {},", r.valid_until_epoch);
    let _ = writeln!(out, "{inner}trust_tier: {},", r.trust_tier.as_str());
    let _ = writeln!(
        out,
        "{inner}signature_policy: {},",
        r.signature_policy.as_str()
    );
    let _ = writeln!(out, "{inner}lock_policy: {},", r.lock_policy.as_str());
    let _ = write!(out, "{inner}notes: ");
    write_ron_str(out, &r.notes);
    let _ = write!(out, ",\n{pad})");
}

fn write_revocation_entry_ron(
    out: &mut String,
    e: &ModSandboxAttestationDeltaRevocationEntry,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}key: (kind: {}, target: ", e.key.kind.as_str());
    write_ron_str(out, &e.key.target);
    let _ = writeln!(out, "),");
    let _ = writeln!(out, "{inner}severity: {},", e.severity.as_str());
    let _ = writeln!(out, "{inner}revoked_at_epoch: {},", e.revoked_at_epoch);
    let _ = write!(out, "{inner}reason: ");
    write_ron_str(out, &e.reason);
    let _ = write!(out, ",\n{pad})");
}

fn write_anchor_delta_ron(
    out: &mut String,
    d: &ModSandboxAttestationDeltaTrustAnchorDelta,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}anchor_id: ");
    write_ron_str(out, &d.anchor_id);
    let _ = writeln!(out, ",\n{inner}op: {},", d.op.as_str());
    let _ = write!(out, "{inner}before_anchor: ");
    match &d.before_anchor {
        Some(a) => {
            out.push_str("Some(");
            write_trust_anchor_ron(out, a, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}after_anchor: ");
    match &d.after_anchor {
        Some(a) => {
            out.push_str("Some(");
            write_trust_anchor_ron(out, a, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}reason: ");
    write_ron_str(out, &d.reason);
    let _ = write!(out, ",\n{pad})");
}

fn write_record_delta_ron(
    out: &mut String,
    d: &ModSandboxAttestationDeltaRecordDelta,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}mod_id: ");
    write_ron_str(out, &d.mod_id);
    let _ = writeln!(out, ",\n{inner}op: {},", d.op.as_str());
    let _ = write!(out, "{inner}before_record: ");
    match &d.before_record {
        Some(r) => {
            out.push_str("Some(");
            write_record_ron(out, r, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}after_record: ");
    match &d.after_record {
        Some(r) => {
            out.push_str("Some(");
            write_record_ron(out, r, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}reason: ");
    write_ron_str(out, &d.reason);
    let _ = write!(out, ",\n{pad})");
}

fn write_revocation_delta_ron(
    out: &mut String,
    d: &ModSandboxAttestationDeltaRevocationDelta,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str("(\n");
    let _ = write!(out, "{inner}revocation_key: ");
    write_ron_str(out, &d.revocation_key);
    let _ = writeln!(out, ",\n{inner}op: {},", d.op.as_str());
    let _ = write!(out, "{inner}before_entry: ");
    match &d.before_entry {
        Some(e) => {
            out.push_str("Some(");
            write_revocation_entry_ron(out, e, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}after_entry: ");
    match &d.after_entry {
        Some(e) => {
            out.push_str("Some(");
            write_revocation_entry_ron(out, e, indent + 4);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    let _ = write!(out, ",\n{inner}reason: ");
    write_ron_str(out, &d.reason);
    let _ = write!(out, ",\n{pad})");
}

/// 将补丁快照序列化为确定性 LF JSON 字符串。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_json(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"patch_id\": ");
    write_json_str(&mut out, &snapshot.patch_id);
    let _ = writeln!(out, ",\n  \"sequence\": {},", snapshot.sequence);
    let _ = writeln!(
        out,
        "  \"logical_timestamp_ticks\": {},",
        snapshot.logical_timestamp_ticks
    );
    out.push_str("  \"base_baseline_id\": ");
    write_json_str(&mut out, &snapshot.base_baseline_id);
    let _ = writeln!(
        out,
        ",\n  \"base_baseline_sequence\": {},",
        snapshot.base_baseline_sequence
    );
    out.push_str("  \"base_baseline_blake3_hex\": ");
    write_json_str(&mut out, &snapshot.base_baseline_blake3_hex);
    out.push_str(",\n  \"base_minimum_trust_tier\": ");
    write_json_str(&mut out, snapshot.base_minimum_trust_tier.as_str());
    let _ = writeln!(
        out,
        ",\n  \"target_baseline_sequence\": {},",
        snapshot.target_baseline_sequence
    );
    out.push_str("  \"target_minimum_trust_tier\": ");
    write_json_str(&mut out, snapshot.target_minimum_trust_tier.as_str());

    out.push_str(",\n  \"anchor_deltas\": {");
    for (idx, (k, d)) in snapshot.anchor_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    ");
        write_json_str(&mut out, k);
        out.push_str(": ");
        write_anchor_delta_json(&mut out, d);
    }
    if !snapshot.anchor_deltas.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("},\n  \"attestation_deltas\": {");
    for (idx, (k, d)) in snapshot.attestation_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    ");
        write_json_str(&mut out, k);
        out.push_str(": ");
        write_record_delta_json(&mut out, d);
    }
    if !snapshot.attestation_deltas.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("},\n  \"revocation_deltas\": {");
    for (idx, (k, d)) in snapshot.revocation_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("\n    ");
        write_json_str(&mut out, k);
        out.push_str(": ");
        write_revocation_delta_json(&mut out, d);
    }
    if !snapshot.revocation_deltas.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("},\n  \"stats\": {\n");
    let _ = writeln!(
        out,
        "    \"anchors_added\": {},",
        snapshot.stats.anchors_added
    );
    let _ = writeln!(
        out,
        "    \"anchors_updated\": {},",
        snapshot.stats.anchors_updated
    );
    let _ = writeln!(
        out,
        "    \"anchors_removed\": {},",
        snapshot.stats.anchors_removed
    );
    let _ = writeln!(
        out,
        "    \"attestations_added\": {},",
        snapshot.stats.attestations_added
    );
    let _ = writeln!(
        out,
        "    \"attestations_updated\": {},",
        snapshot.stats.attestations_updated
    );
    let _ = writeln!(
        out,
        "    \"attestations_removed\": {},",
        snapshot.stats.attestations_removed
    );
    let _ = writeln!(
        out,
        "    \"revocations_added\": {},",
        snapshot.stats.revocations_added
    );
    let _ = writeln!(
        out,
        "    \"revocations_updated\": {},",
        snapshot.stats.revocations_updated
    );
    let _ = writeln!(
        out,
        "    \"revocations_removed\": {},",
        snapshot.stats.revocations_removed
    );
    let _ = writeln!(out, "    \"total_deltas\": {}", snapshot.stats.total_deltas);
    out.push_str("  },\n  \"preflight_audit\": {\n");
    out.push_str("    \"status\": ");
    write_json_str(&mut out, snapshot.preflight_audit.status.as_str());
    let _ = writeln!(
        out,
        ",\n    \"protected_anchors_touched\": {},",
        snapshot.preflight_audit.protected_anchors_touched
    );
    let _ = writeln!(
        out,
        "    \"protected_attestations_touched\": {},",
        snapshot.preflight_audit.protected_attestations_touched
    );
    let _ = writeln!(
        out,
        "    \"immutable_items_touched\": {},",
        snapshot.preflight_audit.immutable_items_touched
    );
    let _ = writeln!(
        out,
        "    \"trust_tier_downgrades\": {},",
        snapshot.preflight_audit.trust_tier_downgrades
    );
    let _ = writeln!(
        out,
        "    \"signature_policy_downgrades\": {},",
        snapshot.preflight_audit.signature_policy_downgrades
    );
    let _ = writeln!(
        out,
        "    \"revocation_rollbacks\": {},",
        snapshot.preflight_audit.revocation_rollbacks
    );
    let _ = writeln!(
        out,
        "    \"high_risk_revocation_removals\": {},",
        snapshot.preflight_audit.high_risk_revocation_removals
    );
    out.push_str("    \"findings\": [");
    for (idx, f) in snapshot.preflight_audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"code\": ");
        write_json_str(&mut out, &f.code);
        out.push_str(", \"target_id\": ");
        write_json_str(&mut out, &f.target_id);
        let _ = write!(out, ", \"blocking\": {}, \"message\": ", f.blocking);
        write_json_str(&mut out, &f.message);
        out.push('}');
    }
    out.push_str("]\n  },\n  \"notes\": ");
    write_json_str(&mut out, &snapshot.notes);
    out.push_str(",\n  \"payload_blake3_hex\": ");
    write_json_str(&mut out, &snapshot.payload_blake3_hex);
    out.push_str(",\n  \"content_blake3_hex\": ");
    write_json_str(&mut out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(out)
}

fn write_trust_anchor_json(out: &mut String, a: &ModSandboxAttestationDeltaTrustAnchor) {
    out.push_str("{\"anchor_id\": ");
    write_json_str(out, &a.anchor_id);
    out.push_str(", \"issuer_id\": ");
    write_json_str(out, &a.issuer_id);
    out.push_str(", \"public_key_digest_blake3_hex\": ");
    write_json_str(out, &a.public_key_digest_blake3_hex);
    out.push_str(", \"trust_tier\": ");
    write_json_str(out, a.trust_tier.as_str());
    out.push_str(", \"signature_policy\": ");
    write_json_str(out, a.signature_policy.as_str());
    let _ = write!(
        out,
        ", \"max_chain_depth\": {}, \"lock_policy\": ",
        a.max_chain_depth
    );
    write_json_str(out, a.lock_policy.as_str());
    out.push_str(", \"allowed_mod_prefixes\": [");
    for (idx, p) in a.allowed_mod_prefixes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, p);
    }
    out.push_str("], \"notes\": ");
    write_json_str(out, &a.notes);
    out.push('}');
}

fn write_record_json(out: &mut String, r: &ModSandboxAttestationDeltaRecord) {
    out.push_str("{\"mod_id\": ");
    write_json_str(out, &r.mod_id);
    out.push_str(", \"issuer_id\": ");
    write_json_str(out, &r.issuer_id);
    out.push_str(", \"anchor_id\": ");
    write_json_str(out, &r.anchor_id);
    out.push_str(", \"attestation_digest_blake3_hex\": ");
    write_json_str(out, &r.attestation_digest_blake3_hex);
    out.push_str(", \"package_digest_blake3_hex\": ");
    write_json_str(out, &r.package_digest_blake3_hex);
    out.push_str(", \"policy_digest_blake3_hex\": ");
    write_json_str(out, &r.policy_digest_blake3_hex);
    let _ = write!(
        out,
        ", \"issued_epoch\": {}, \"valid_until_epoch\": {}, \"trust_tier\": ",
        r.issued_epoch, r.valid_until_epoch
    );
    write_json_str(out, r.trust_tier.as_str());
    out.push_str(", \"signature_policy\": ");
    write_json_str(out, r.signature_policy.as_str());
    out.push_str(", \"lock_policy\": ");
    write_json_str(out, r.lock_policy.as_str());
    out.push_str(", \"notes\": ");
    write_json_str(out, &r.notes);
    out.push('}');
}

fn write_revocation_entry_json(out: &mut String, e: &ModSandboxAttestationDeltaRevocationEntry) {
    out.push_str("{\"key\": {\"kind\": ");
    write_json_str(out, e.key.kind.as_str());
    out.push_str(", \"target\": ");
    write_json_str(out, &e.key.target);
    out.push_str("}, \"severity\": ");
    write_json_str(out, e.severity.as_str());
    let _ = write!(
        out,
        ", \"revoked_at_epoch\": {}, \"reason\": ",
        e.revoked_at_epoch
    );
    write_json_str(out, &e.reason);
    out.push('}');
}

fn write_anchor_delta_json(out: &mut String, d: &ModSandboxAttestationDeltaTrustAnchorDelta) {
    out.push_str("{\"anchor_id\": ");
    write_json_str(out, &d.anchor_id);
    out.push_str(", \"op\": ");
    write_json_str(out, d.op.as_str());
    out.push_str(", \"before_anchor\": ");
    match &d.before_anchor {
        Some(a) => write_trust_anchor_json(out, a),
        None => out.push_str("null"),
    }
    out.push_str(", \"after_anchor\": ");
    match &d.after_anchor {
        Some(a) => write_trust_anchor_json(out, a),
        None => out.push_str("null"),
    }
    out.push_str(", \"reason\": ");
    write_json_str(out, &d.reason);
    out.push('}');
}

fn write_record_delta_json(out: &mut String, d: &ModSandboxAttestationDeltaRecordDelta) {
    out.push_str("{\"mod_id\": ");
    write_json_str(out, &d.mod_id);
    out.push_str(", \"op\": ");
    write_json_str(out, d.op.as_str());
    out.push_str(", \"before_record\": ");
    match &d.before_record {
        Some(r) => write_record_json(out, r),
        None => out.push_str("null"),
    }
    out.push_str(", \"after_record\": ");
    match &d.after_record {
        Some(r) => write_record_json(out, r),
        None => out.push_str("null"),
    }
    out.push_str(", \"reason\": ");
    write_json_str(out, &d.reason);
    out.push('}');
}

fn write_revocation_delta_json(out: &mut String, d: &ModSandboxAttestationDeltaRevocationDelta) {
    out.push_str("{\"revocation_key\": ");
    write_json_str(out, &d.revocation_key);
    out.push_str(", \"op\": ");
    write_json_str(out, d.op.as_str());
    out.push_str(", \"before_entry\": ");
    match &d.before_entry {
        Some(e) => write_revocation_entry_json(out, e),
        None => out.push_str("null"),
    }
    out.push_str(", \"after_entry\": ");
    match &d.after_entry {
        Some(e) => write_revocation_entry_json(out, e),
        None => out.push_str("null"),
    }
    out.push_str(", \"reason\": ");
    write_json_str(out, &d.reason);
    out.push('}');
}

// ============================================================================
// 严格 RON / JSON 解析器（零新依赖，拒绝未知字段、浮点数与重复键）
// ============================================================================

/// 从 RON 或 JSON 字符串解析并校验补丁快照（CRLF 容错、未知字段/重复键/浮点拒绝、双层 BLAKE3 校验）。
pub fn parse_mod_sandbox_attestation_delta_patch_snapshot_str(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, String> {
    if input.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot payload size {} exceeds max {} bytes",
            input.len(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let normalized = if input.contains('\r') {
        input.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        input.to_owned()
    };
    let trimmed = normalized.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        parse_snapshot_from_json(&normalized)?
    } else {
        let mut parser = StrictRonParser::new(&normalized);
        let value = parser.parse_value(0)?;
        parser.expect_eof()?;
        decode_snapshot_from_ron(&value)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Uint(u64),
    Str(String),
    Ident(String),
    None,
    Some(Box<RonValue>),
    List(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    Struct(BTreeMap<String, RonValue>),
}

struct StrictRonParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> StrictRonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_ascii_whitespace() {
                    self.bump();
                } else {
                    break;
                }
            }
            if self.remaining().starts_with("//") {
                while let Some(ch) = self.bump() {
                    if ch == '\n' {
                        break;
                    }
                }
                continue;
            }
            if self.remaining().starts_with("/*") {
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if self.remaining().starts_with("/*") {
                        self.pos += 2;
                        depth += 1;
                    } else if self.remaining().starts_with("*/") {
                        self.pos += 2;
                        depth -= 1;
                    } else if self.bump().is_none() {
                        return Err(String::from("unterminated RON block comment"));
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn expect_eof(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if self.pos != self.src.len() {
            return Err(format!(
                "unexpected trailing RON tokens at byte {}",
                self.pos
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > MAX_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum {MAX_MOD_SANDBOX_ATTESTATION_DELTA_PATCH_RON_DEPTH}"
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(ch) = self.peek() else {
            return Err(String::from("unexpected EOF while parsing RON value"));
        };
        match ch {
            '(' => self.parse_struct(depth),
            '[' => self.parse_list(depth),
            '{' => self.parse_map(depth),
            '"' => Ok(RonValue::Str(self.parse_string()?)),
            '0'..='9' => self.parse_uint(),
            '-' => Err(String::from(
                "negative numbers are not allowed in attestation delta patch snapshots",
            )),
            c if c.is_ascii_alphabetic() || c == '_' => self.parse_ident_or_named(depth),
            other => Err(format!(
                "unexpected RON character `{other}` at byte {}",
                self.pos
            )),
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.bump() != Some('(') {
            return Err(String::from("expected '('"));
        }
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(')') {
                self.bump();
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.bump() != Some(':') {
                return Err(format!("expected ':' after RON struct field `{key}`"));
            }
            let val = self.parse_value(depth + 1)?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(')') => {
                    self.bump();
                    return Ok(RonValue::Struct(fields));
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ')' after RON field `{key}` at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.bump() != Some('[') {
            return Err(String::from("expected '['"));
        }
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(']') {
                self.bump();
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    return Ok(RonValue::List(items));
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

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.bump() != Some('{') {
            return Err(String::from("expected '{'"));
        }
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some('}') {
                self.bump();
                return Ok(RonValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.bump() != Some(':') {
                return Err(format!("expected ':' after RON map key `{key}`"));
            }
            let val = self.parse_value(depth + 1)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(',') => {
                    self.bump();
                }
                Some('}') => {
                    self.bump();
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

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.bump();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at byte {}", self.pos));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_ident_or_named(&mut self, depth: usize) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            "None" => Ok(RonValue::None),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.bump() != Some('(') {
                    return Err(String::from("expected '(' after RON `Some`"));
                }
                let inner = self.parse_value(depth + 1)?;
                self.skip_ws_and_comments()?;
                if self.bump() != Some(')') {
                    return Err(String::from("expected ')' after RON `Some(...)`"));
                }
                Ok(RonValue::Some(Box::new(inner)))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some('(') {
                    self.parse_struct(depth)
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }

    fn parse_uint(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() || ch == '_' {
                self.bump();
            } else {
                break;
            }
        }
        if matches!(self.peek(), Some('.' | 'e' | 'E')) {
            return Err(format!(
                "floating-point number is forbidden in RON at byte {}",
                self.pos
            ));
        }
        let raw = self.src[start..self.pos].replace('_', "");
        let val = raw
            .parse::<u64>()
            .map_err(|_| format!("invalid RON unsigned integer `{raw}`"))?;
        Ok(RonValue::Uint(val))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        if self.bump() != Some('"') {
            return Err(format!("expected '\"' at byte {}", self.pos));
        }
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| String::from("unterminated RON string escape"))?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        'u' => {
                            if self.bump() != Some('{') {
                                return Err(String::from("expected '{' in RON \\u{...} escape"));
                            }
                            let hex_start = self.pos;
                            while let Some(c) = self.peek() {
                                if c == '}' {
                                    break;
                                }
                                self.bump();
                            }
                            let hex = &self.src[hex_start..self.pos];
                            if self.bump() != Some('}') {
                                return Err(String::from("unterminated RON \\u{...} escape"));
                            }
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid RON unicode escape `{hex}`"))?;
                            let decoded = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode scalar {code:#x}"))?;
                            out.push(decoded);
                        }
                        other => return Err(format!("unsupported RON string escape `\\{other}`")),
                    }
                }
                other => out.push(other),
            }
        }
        Err(String::from("unterminated RON string literal"))
    }
}

fn ron_expect_struct<'a>(
    val: &'a RonValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match val {
        RonValue::Struct(map) => Ok(map),
        _ => Err(format!("expected RON struct for `{ctx}`")),
    }
}

fn ron_reject_unknown_fields(
    map: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown RON field `{key}` in `{ctx}`"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing RON field `{key}` in `{ctx}`"))
}

fn ron_req_str<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected RON string for `{ctx}.{key}`")),
    }
}

fn ron_req_ident<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected RON enum variant for `{ctx}.{key}`")),
    }
}

fn ron_req_u64(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<u64, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Uint(v) => Ok(*v),
        _ => Err(format!("expected RON u64 for `{ctx}.{key}`")),
    }
}

fn ron_req_u32(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<u32, String> {
    let v = ron_req_u64(map, key, ctx)?;
    u32::try_from(v).map_err(|_| format!("u32 overflow for `{ctx}.{key}`: {v}"))
}

fn ron_req_u8(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<u8, String> {
    let v = ron_req_u64(map, key, ctx)?;
    u8::try_from(v).map_err(|_| format!("u8 overflow for `{ctx}.{key}`: {v}"))
}

fn ron_req_bool(map: &BTreeMap<String, RonValue>, key: &str, ctx: &str) -> Result<bool, String> {
    match ron_req(map, key, ctx)? {
        RonValue::Bool(v) => Ok(*v),
        _ => Err(format!("expected RON bool for `{ctx}.{key}`")),
    }
}

fn decode_trust_anchor_ron(
    val: &RonValue,
) -> Result<ModSandboxAttestationDeltaTrustAnchor, String> {
    let m = ron_expect_struct(val, "trust_anchor")?;
    ron_reject_unknown_fields(
        m,
        &[
            "anchor_id",
            "issuer_id",
            "public_key_digest_blake3_hex",
            "trust_tier",
            "signature_policy",
            "max_chain_depth",
            "lock_policy",
            "allowed_mod_prefixes",
            "notes",
        ],
        "trust_anchor",
    )?;
    let prefixes_val = ron_req(m, "allowed_mod_prefixes", "trust_anchor")?;
    let RonValue::List(items) = prefixes_val else {
        return Err(String::from("expected RON list for `allowed_mod_prefixes`"));
    };
    let mut allowed_mod_prefixes = BTreeSet::new();
    for item in items {
        let RonValue::Str(s) = item else {
            return Err(String::from(
                "expected RON string in `allowed_mod_prefixes`",
            ));
        };
        allowed_mod_prefixes.insert(s.clone());
    }
    Ok(ModSandboxAttestationDeltaTrustAnchor {
        anchor_id: ron_req_str(m, "anchor_id", "trust_anchor")?.to_owned(),
        issuer_id: ron_req_str(m, "issuer_id", "trust_anchor")?.to_owned(),
        public_key_digest_blake3_hex: ron_req_str(
            m,
            "public_key_digest_blake3_hex",
            "trust_anchor",
        )?
        .to_owned(),
        trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(ron_req_ident(
            m,
            "trust_tier",
            "trust_anchor",
        )?)?,
        signature_policy: ModSandboxAttestationDeltaSignaturePolicy::parse_str(ron_req_ident(
            m,
            "signature_policy",
            "trust_anchor",
        )?)?,
        max_chain_depth: ron_req_u8(m, "max_chain_depth", "trust_anchor")?,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::parse_str(ron_req_ident(
            m,
            "lock_policy",
            "trust_anchor",
        )?)?,
        allowed_mod_prefixes,
        notes: ron_req_str(m, "notes", "trust_anchor")?.to_owned(),
    })
}

fn decode_record_ron(val: &RonValue) -> Result<ModSandboxAttestationDeltaRecord, String> {
    let m = ron_expect_struct(val, "attestation_record")?;
    ron_reject_unknown_fields(
        m,
        &[
            "mod_id",
            "issuer_id",
            "anchor_id",
            "attestation_digest_blake3_hex",
            "package_digest_blake3_hex",
            "policy_digest_blake3_hex",
            "issued_epoch",
            "valid_until_epoch",
            "trust_tier",
            "signature_policy",
            "lock_policy",
            "notes",
        ],
        "attestation_record",
    )?;
    Ok(ModSandboxAttestationDeltaRecord {
        mod_id: ron_req_str(m, "mod_id", "attestation_record")?.to_owned(),
        issuer_id: ron_req_str(m, "issuer_id", "attestation_record")?.to_owned(),
        anchor_id: ron_req_str(m, "anchor_id", "attestation_record")?.to_owned(),
        attestation_digest_blake3_hex: ron_req_str(
            m,
            "attestation_digest_blake3_hex",
            "attestation_record",
        )?
        .to_owned(),
        package_digest_blake3_hex: ron_req_str(
            m,
            "package_digest_blake3_hex",
            "attestation_record",
        )?
        .to_owned(),
        policy_digest_blake3_hex: ron_req_str(m, "policy_digest_blake3_hex", "attestation_record")?
            .to_owned(),
        issued_epoch: ron_req_u64(m, "issued_epoch", "attestation_record")?,
        valid_until_epoch: ron_req_u64(m, "valid_until_epoch", "attestation_record")?,
        trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(ron_req_ident(
            m,
            "trust_tier",
            "attestation_record",
        )?)?,
        signature_policy: ModSandboxAttestationDeltaSignaturePolicy::parse_str(ron_req_ident(
            m,
            "signature_policy",
            "attestation_record",
        )?)?,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::parse_str(ron_req_ident(
            m,
            "lock_policy",
            "attestation_record",
        )?)?,
        notes: ron_req_str(m, "notes", "attestation_record")?.to_owned(),
    })
}

fn decode_revocation_entry_ron(
    val: &RonValue,
) -> Result<ModSandboxAttestationDeltaRevocationEntry, String> {
    let m = ron_expect_struct(val, "revocation_entry")?;
    ron_reject_unknown_fields(
        m,
        &["key", "severity", "revoked_at_epoch", "reason"],
        "revocation_entry",
    )?;
    let key_m = ron_expect_struct(ron_req(m, "key", "revocation_entry")?, "revocation_key")?;
    ron_reject_unknown_fields(key_m, &["kind", "target"], "revocation_key")?;
    Ok(ModSandboxAttestationDeltaRevocationEntry {
        key: ModSandboxAttestationDeltaRevocationKey {
            kind: ModSandboxAttestationDeltaRevocationTargetKind::parse_str(ron_req_ident(
                key_m,
                "kind",
                "revocation_key",
            )?)?,
            target: ron_req_str(key_m, "target", "revocation_key")?.to_owned(),
        },
        severity: ModSandboxAttestationDeltaRevocationSeverity::parse_str(ron_req_ident(
            m,
            "severity",
            "revocation_entry",
        )?)?,
        revoked_at_epoch: ron_req_u64(m, "revoked_at_epoch", "revocation_entry")?,
        reason: ron_req_str(m, "reason", "revocation_entry")?.to_owned(),
    })
}

fn decode_opt_ron<T>(
    val: &RonValue,
    decode: impl Fn(&RonValue) -> Result<T, String>,
) -> Result<Option<T>, String> {
    match val {
        RonValue::None => Ok(None),
        RonValue::Some(inner) => Ok(Some(decode(inner)?)),
        _ => Err(String::from("expected RON `Some(...)` or `None`")),
    }
}

fn decode_snapshot_from_ron(
    val: &RonValue,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, String> {
    let m = ron_expect_struct(val, "snapshot")?;
    ron_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "logical_timestamp_ticks",
            "base_baseline_id",
            "base_baseline_sequence",
            "base_baseline_blake3_hex",
            "base_minimum_trust_tier",
            "target_baseline_sequence",
            "target_minimum_trust_tier",
            "anchor_deltas",
            "attestation_deltas",
            "revocation_deltas",
            "stats",
            "preflight_audit",
            "notes",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let RonValue::Map(anchor_map) = ron_req(m, "anchor_deltas", "snapshot")? else {
        return Err(String::from("expected RON map for `anchor_deltas`"));
    };
    let mut anchor_deltas = BTreeMap::new();
    for (k, v) in anchor_map {
        let dm = ron_expect_struct(v, "anchor_delta")?;
        ron_reject_unknown_fields(
            dm,
            &["anchor_id", "op", "before_anchor", "after_anchor", "reason"],
            "anchor_delta",
        )?;
        anchor_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaTrustAnchorDelta {
                anchor_id: ron_req_str(dm, "anchor_id", "anchor_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(ron_req_ident(
                    dm,
                    "op",
                    "anchor_delta",
                )?)?,
                before_anchor: decode_opt_ron(
                    ron_req(dm, "before_anchor", "anchor_delta")?,
                    decode_trust_anchor_ron,
                )?,
                after_anchor: decode_opt_ron(
                    ron_req(dm, "after_anchor", "anchor_delta")?,
                    decode_trust_anchor_ron,
                )?,
                reason: ron_req_str(dm, "reason", "anchor_delta")?.to_owned(),
            },
        );
    }

    let RonValue::Map(att_map) = ron_req(m, "attestation_deltas", "snapshot")? else {
        return Err(String::from("expected RON map for `attestation_deltas`"));
    };
    let mut attestation_deltas = BTreeMap::new();
    for (k, v) in att_map {
        let dm = ron_expect_struct(v, "attestation_delta")?;
        ron_reject_unknown_fields(
            dm,
            &["mod_id", "op", "before_record", "after_record", "reason"],
            "attestation_delta",
        )?;
        attestation_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaRecordDelta {
                mod_id: ron_req_str(dm, "mod_id", "attestation_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(ron_req_ident(
                    dm,
                    "op",
                    "attestation_delta",
                )?)?,
                before_record: decode_opt_ron(
                    ron_req(dm, "before_record", "attestation_delta")?,
                    decode_record_ron,
                )?,
                after_record: decode_opt_ron(
                    ron_req(dm, "after_record", "attestation_delta")?,
                    decode_record_ron,
                )?,
                reason: ron_req_str(dm, "reason", "attestation_delta")?.to_owned(),
            },
        );
    }

    let RonValue::Map(rev_map) = ron_req(m, "revocation_deltas", "snapshot")? else {
        return Err(String::from("expected RON map for `revocation_deltas`"));
    };
    let mut revocation_deltas = BTreeMap::new();
    for (k, v) in rev_map {
        let dm = ron_expect_struct(v, "revocation_delta")?;
        ron_reject_unknown_fields(
            dm,
            &[
                "revocation_key",
                "op",
                "before_entry",
                "after_entry",
                "reason",
            ],
            "revocation_delta",
        )?;
        revocation_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaRevocationDelta {
                revocation_key: ron_req_str(dm, "revocation_key", "revocation_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(ron_req_ident(
                    dm,
                    "op",
                    "revocation_delta",
                )?)?,
                before_entry: decode_opt_ron(
                    ron_req(dm, "before_entry", "revocation_delta")?,
                    decode_revocation_entry_ron,
                )?,
                after_entry: decode_opt_ron(
                    ron_req(dm, "after_entry", "revocation_delta")?,
                    decode_revocation_entry_ron,
                )?,
                reason: ron_req_str(dm, "reason", "revocation_delta")?.to_owned(),
            },
        );
    }

    let sm = ron_expect_struct(ron_req(m, "stats", "snapshot")?, "stats")?;
    ron_reject_unknown_fields(
        sm,
        &[
            "anchors_added",
            "anchors_updated",
            "anchors_removed",
            "attestations_added",
            "attestations_updated",
            "attestations_removed",
            "revocations_added",
            "revocations_updated",
            "revocations_removed",
            "total_deltas",
        ],
        "stats",
    )?;
    let stats = ModSandboxAttestationDeltaPatchStats {
        anchors_added: ron_req_u32(sm, "anchors_added", "stats")?,
        anchors_updated: ron_req_u32(sm, "anchors_updated", "stats")?,
        anchors_removed: ron_req_u32(sm, "anchors_removed", "stats")?,
        attestations_added: ron_req_u32(sm, "attestations_added", "stats")?,
        attestations_updated: ron_req_u32(sm, "attestations_updated", "stats")?,
        attestations_removed: ron_req_u32(sm, "attestations_removed", "stats")?,
        revocations_added: ron_req_u32(sm, "revocations_added", "stats")?,
        revocations_updated: ron_req_u32(sm, "revocations_updated", "stats")?,
        revocations_removed: ron_req_u32(sm, "revocations_removed", "stats")?,
        total_deltas: ron_req_u32(sm, "total_deltas", "stats")?,
    };

    let am = ron_expect_struct(
        ron_req(m, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    ron_reject_unknown_fields(
        am,
        &[
            "status",
            "protected_anchors_touched",
            "protected_attestations_touched",
            "immutable_items_touched",
            "trust_tier_downgrades",
            "signature_policy_downgrades",
            "revocation_rollbacks",
            "high_risk_revocation_removals",
            "findings",
        ],
        "preflight_audit",
    )?;
    let RonValue::List(findings_vals) = ron_req(am, "findings", "preflight_audit")? else {
        return Err(String::from("expected RON list for `findings`"));
    };
    let mut findings = Vec::with_capacity(findings_vals.len());
    for fv in findings_vals {
        let fm = ron_expect_struct(fv, "audit_finding")?;
        ron_reject_unknown_fields(
            fm,
            &["code", "target_id", "blocking", "message"],
            "audit_finding",
        )?;
        findings.push(ModSandboxAttestationDeltaAuditFinding {
            code: ron_req_str(fm, "code", "audit_finding")?.to_owned(),
            target_id: ron_req_str(fm, "target_id", "audit_finding")?.to_owned(),
            blocking: ron_req_bool(fm, "blocking", "audit_finding")?,
            message: ron_req_str(fm, "message", "audit_finding")?.to_owned(),
        });
    }
    let preflight_audit = ModSandboxAttestationDeltaPreflightAudit {
        status: ModSandboxAttestationDeltaAuditStatus::parse_str(ron_req_ident(
            am,
            "status",
            "preflight_audit",
        )?)?,
        protected_anchors_touched: ron_req_u32(am, "protected_anchors_touched", "preflight_audit")?,
        protected_attestations_touched: ron_req_u32(
            am,
            "protected_attestations_touched",
            "preflight_audit",
        )?,
        immutable_items_touched: ron_req_u32(am, "immutable_items_touched", "preflight_audit")?,
        trust_tier_downgrades: ron_req_u32(am, "trust_tier_downgrades", "preflight_audit")?,
        signature_policy_downgrades: ron_req_u32(
            am,
            "signature_policy_downgrades",
            "preflight_audit",
        )?,
        revocation_rollbacks: ron_req_u32(am, "revocation_rollbacks", "preflight_audit")?,
        high_risk_revocation_removals: ron_req_u32(
            am,
            "high_risk_revocation_removals",
            "preflight_audit",
        )?,
        findings,
    };

    Ok(ModSandboxAttestationDeltaPatchSnapshot {
        schema_version: ron_req_u32(m, "schema_version", "snapshot")?,
        patch_id: ron_req_str(m, "patch_id", "snapshot")?.to_owned(),
        sequence: ron_req_u64(m, "sequence", "snapshot")?,
        logical_timestamp_ticks: ron_req_u64(m, "logical_timestamp_ticks", "snapshot")?,
        base_baseline_id: ron_req_str(m, "base_baseline_id", "snapshot")?.to_owned(),
        base_baseline_sequence: ron_req_u64(m, "base_baseline_sequence", "snapshot")?,
        base_baseline_blake3_hex: ron_req_str(m, "base_baseline_blake3_hex", "snapshot")?
            .to_owned(),
        base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(ron_req_ident(
            m,
            "base_minimum_trust_tier",
            "snapshot",
        )?)?,
        target_baseline_sequence: ron_req_u64(m, "target_baseline_sequence", "snapshot")?,
        target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(ron_req_ident(
            m,
            "target_minimum_trust_tier",
            "snapshot",
        )?)?,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        stats,
        preflight_audit,
        notes: ron_req_str(m, "notes", "snapshot")?.to_owned(),
        payload_blake3_hex: ron_req_str(m, "payload_blake3_hex", "snapshot")?.to_owned(),
        content_blake3_hex: ron_req_str(m, "content_blake3_hex", "snapshot")?.to_owned(),
    })
}

// ---- Strict JSON Decoder (uses crate::json::ParsedJson which rejects floats & duplicate keys) ----

fn parse_snapshot_from_json(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, String> {
    let parsed = ParsedJson::parse(input)?;
    let root = json_expect_obj(&parsed, "snapshot")?;
    json_reject_unknown_fields(
        root,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "logical_timestamp_ticks",
            "base_baseline_id",
            "base_baseline_sequence",
            "base_baseline_blake3_hex",
            "base_minimum_trust_tier",
            "target_baseline_sequence",
            "target_minimum_trust_tier",
            "anchor_deltas",
            "attestation_deltas",
            "revocation_deltas",
            "stats",
            "preflight_audit",
            "notes",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let mut anchor_deltas = BTreeMap::new();
    for (k, v) in json_expect_obj(
        json_req(root, "anchor_deltas", "snapshot")?,
        "anchor_deltas",
    )? {
        let dm = json_expect_obj(v, "anchor_delta")?;
        json_reject_unknown_fields(
            dm,
            &["anchor_id", "op", "before_anchor", "after_anchor", "reason"],
            "anchor_delta",
        )?;
        anchor_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaTrustAnchorDelta {
                anchor_id: json_req_str(dm, "anchor_id", "anchor_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(json_req_str(
                    dm,
                    "op",
                    "anchor_delta",
                )?)?,
                before_anchor: decode_opt_json(
                    json_req(dm, "before_anchor", "anchor_delta")?,
                    decode_trust_anchor_json,
                )?,
                after_anchor: decode_opt_json(
                    json_req(dm, "after_anchor", "anchor_delta")?,
                    decode_trust_anchor_json,
                )?,
                reason: json_req_str(dm, "reason", "anchor_delta")?.to_owned(),
            },
        );
    }

    let mut attestation_deltas = BTreeMap::new();
    for (k, v) in json_expect_obj(
        json_req(root, "attestation_deltas", "snapshot")?,
        "attestation_deltas",
    )? {
        let dm = json_expect_obj(v, "attestation_delta")?;
        json_reject_unknown_fields(
            dm,
            &["mod_id", "op", "before_record", "after_record", "reason"],
            "attestation_delta",
        )?;
        attestation_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaRecordDelta {
                mod_id: json_req_str(dm, "mod_id", "attestation_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(json_req_str(
                    dm,
                    "op",
                    "attestation_delta",
                )?)?,
                before_record: decode_opt_json(
                    json_req(dm, "before_record", "attestation_delta")?,
                    decode_record_json,
                )?,
                after_record: decode_opt_json(
                    json_req(dm, "after_record", "attestation_delta")?,
                    decode_record_json,
                )?,
                reason: json_req_str(dm, "reason", "attestation_delta")?.to_owned(),
            },
        );
    }

    let mut revocation_deltas = BTreeMap::new();
    for (k, v) in json_expect_obj(
        json_req(root, "revocation_deltas", "snapshot")?,
        "revocation_deltas",
    )? {
        let dm = json_expect_obj(v, "revocation_delta")?;
        json_reject_unknown_fields(
            dm,
            &[
                "revocation_key",
                "op",
                "before_entry",
                "after_entry",
                "reason",
            ],
            "revocation_delta",
        )?;
        revocation_deltas.insert(
            k.clone(),
            ModSandboxAttestationDeltaRevocationDelta {
                revocation_key: json_req_str(dm, "revocation_key", "revocation_delta")?.to_owned(),
                op: ModSandboxAttestationDeltaOpKind::parse_str(json_req_str(
                    dm,
                    "op",
                    "revocation_delta",
                )?)?,
                before_entry: decode_opt_json(
                    json_req(dm, "before_entry", "revocation_delta")?,
                    decode_revocation_entry_json,
                )?,
                after_entry: decode_opt_json(
                    json_req(dm, "after_entry", "revocation_delta")?,
                    decode_revocation_entry_json,
                )?,
                reason: json_req_str(dm, "reason", "revocation_delta")?.to_owned(),
            },
        );
    }

    let sm = json_expect_obj(json_req(root, "stats", "snapshot")?, "stats")?;
    json_reject_unknown_fields(
        sm,
        &[
            "anchors_added",
            "anchors_updated",
            "anchors_removed",
            "attestations_added",
            "attestations_updated",
            "attestations_removed",
            "revocations_added",
            "revocations_updated",
            "revocations_removed",
            "total_deltas",
        ],
        "stats",
    )?;
    let stats = ModSandboxAttestationDeltaPatchStats {
        anchors_added: json_req_u32(sm, "anchors_added", "stats")?,
        anchors_updated: json_req_u32(sm, "anchors_updated", "stats")?,
        anchors_removed: json_req_u32(sm, "anchors_removed", "stats")?,
        attestations_added: json_req_u32(sm, "attestations_added", "stats")?,
        attestations_updated: json_req_u32(sm, "attestations_updated", "stats")?,
        attestations_removed: json_req_u32(sm, "attestations_removed", "stats")?,
        revocations_added: json_req_u32(sm, "revocations_added", "stats")?,
        revocations_updated: json_req_u32(sm, "revocations_updated", "stats")?,
        revocations_removed: json_req_u32(sm, "revocations_removed", "stats")?,
        total_deltas: json_req_u32(sm, "total_deltas", "stats")?,
    };

    let am = json_expect_obj(
        json_req(root, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    json_reject_unknown_fields(
        am,
        &[
            "status",
            "protected_anchors_touched",
            "protected_attestations_touched",
            "immutable_items_touched",
            "trust_tier_downgrades",
            "signature_policy_downgrades",
            "revocation_rollbacks",
            "high_risk_revocation_removals",
            "findings",
        ],
        "preflight_audit",
    )?;
    let ParsedJson::Array(findings_vals) = json_req(am, "findings", "preflight_audit")? else {
        return Err(String::from("expected JSON array for `findings`"));
    };
    let mut findings = Vec::with_capacity(findings_vals.len());
    for fv in findings_vals {
        let fm = json_expect_obj(fv, "audit_finding")?;
        json_reject_unknown_fields(
            fm,
            &["code", "target_id", "blocking", "message"],
            "audit_finding",
        )?;
        findings.push(ModSandboxAttestationDeltaAuditFinding {
            code: json_req_str(fm, "code", "audit_finding")?.to_owned(),
            target_id: json_req_str(fm, "target_id", "audit_finding")?.to_owned(),
            blocking: json_req_bool(fm, "blocking", "audit_finding")?,
            message: json_req_str(fm, "message", "audit_finding")?.to_owned(),
        });
    }
    let preflight_audit = ModSandboxAttestationDeltaPreflightAudit {
        status: ModSandboxAttestationDeltaAuditStatus::parse_str(json_req_str(
            am,
            "status",
            "preflight_audit",
        )?)?,
        protected_anchors_touched: json_req_u32(
            am,
            "protected_anchors_touched",
            "preflight_audit",
        )?,
        protected_attestations_touched: json_req_u32(
            am,
            "protected_attestations_touched",
            "preflight_audit",
        )?,
        immutable_items_touched: json_req_u32(am, "immutable_items_touched", "preflight_audit")?,
        trust_tier_downgrades: json_req_u32(am, "trust_tier_downgrades", "preflight_audit")?,
        signature_policy_downgrades: json_req_u32(
            am,
            "signature_policy_downgrades",
            "preflight_audit",
        )?,
        revocation_rollbacks: json_req_u32(am, "revocation_rollbacks", "preflight_audit")?,
        high_risk_revocation_removals: json_req_u32(
            am,
            "high_risk_revocation_removals",
            "preflight_audit",
        )?,
        findings,
    };

    Ok(ModSandboxAttestationDeltaPatchSnapshot {
        schema_version: json_req_u32(root, "schema_version", "snapshot")?,
        patch_id: json_req_str(root, "patch_id", "snapshot")?.to_owned(),
        sequence: json_req_u64(root, "sequence", "snapshot")?,
        logical_timestamp_ticks: json_req_u64(root, "logical_timestamp_ticks", "snapshot")?,
        base_baseline_id: json_req_str(root, "base_baseline_id", "snapshot")?.to_owned(),
        base_baseline_sequence: json_req_u64(root, "base_baseline_sequence", "snapshot")?,
        base_baseline_blake3_hex: json_req_str(root, "base_baseline_blake3_hex", "snapshot")?
            .to_owned(),
        base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(json_req_str(
            root,
            "base_minimum_trust_tier",
            "snapshot",
        )?)?,
        target_baseline_sequence: json_req_u64(root, "target_baseline_sequence", "snapshot")?,
        target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(json_req_str(
            root,
            "target_minimum_trust_tier",
            "snapshot",
        )?)?,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        stats,
        preflight_audit,
        notes: json_req_str(root, "notes", "snapshot")?.to_owned(),
        payload_blake3_hex: json_req_str(root, "payload_blake3_hex", "snapshot")?.to_owned(),
        content_blake3_hex: json_req_str(root, "content_blake3_hex", "snapshot")?.to_owned(),
    })
}

fn json_expect_obj<'a>(
    val: &'a ParsedJson,
    ctx: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, String> {
    match val {
        ParsedJson::Object(m) => Ok(m),
        _ => Err(format!("expected JSON object for `{ctx}`")),
    }
}

fn json_reject_unknown_fields(
    map: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown JSON field `{key}` in `{ctx}`"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(key)
        .ok_or_else(|| format!("missing JSON field `{key}` in `{ctx}`"))
}

fn json_req_str<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    match json_req(map, key, ctx)? {
        ParsedJson::String(s) => Ok(s.as_str()),
        _ => Err(format!("expected JSON string for `{ctx}.{key}`")),
    }
}

fn json_req_u64(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<u64, String> {
    match json_req(map, key, ctx)? {
        ParsedJson::Number(raw) => {
            if raw.contains('.') || raw.contains('e') || raw.contains('E') {
                return Err(format!(
                    "floating-point JSON number is forbidden for `{ctx}.{key}`: {raw}"
                ));
            }
            if raw.starts_with('-') {
                return Err(format!("negative JSON integer for `{ctx}.{key}`: {raw}"));
            }
            raw.parse::<u64>()
                .map_err(|_| format!("invalid JSON u64 for `{ctx}.{key}`: {raw}"))
        }
        _ => Err(format!(
            "expected non-negative JSON integer for `{ctx}.{key}`"
        )),
    }
}

fn json_req_u32(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<u32, String> {
    let v = json_req_u64(map, key, ctx)?;
    u32::try_from(v).map_err(|_| format!("u32 overflow for `{ctx}.{key}`: {v}"))
}

fn json_req_u8(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<u8, String> {
    let v = json_req_u64(map, key, ctx)?;
    u8::try_from(v).map_err(|_| format!("u8 overflow for `{ctx}.{key}`: {v}"))
}

fn json_req_bool(map: &BTreeMap<String, ParsedJson>, key: &str, ctx: &str) -> Result<bool, String> {
    match json_req(map, key, ctx)? {
        ParsedJson::Bool(v) => Ok(*v),
        _ => Err(format!("expected JSON bool for `{ctx}.{key}`")),
    }
}

fn decode_opt_json<T>(
    val: &ParsedJson,
    decode: impl Fn(&ParsedJson) -> Result<T, String>,
) -> Result<Option<T>, String> {
    match val {
        ParsedJson::Null => Ok(None),
        other => Ok(Some(decode(other)?)),
    }
}

fn decode_trust_anchor_json(
    val: &ParsedJson,
) -> Result<ModSandboxAttestationDeltaTrustAnchor, String> {
    let m = json_expect_obj(val, "trust_anchor")?;
    json_reject_unknown_fields(
        m,
        &[
            "anchor_id",
            "issuer_id",
            "public_key_digest_blake3_hex",
            "trust_tier",
            "signature_policy",
            "max_chain_depth",
            "lock_policy",
            "allowed_mod_prefixes",
            "notes",
        ],
        "trust_anchor",
    )?;
    let ParsedJson::Array(items) = json_req(m, "allowed_mod_prefixes", "trust_anchor")? else {
        return Err(String::from(
            "expected JSON array for `allowed_mod_prefixes`",
        ));
    };
    let mut allowed_mod_prefixes = BTreeSet::new();
    for item in items {
        let ParsedJson::String(s) = item else {
            return Err(String::from(
                "expected JSON string in `allowed_mod_prefixes`",
            ));
        };
        allowed_mod_prefixes.insert(s.clone());
    }
    Ok(ModSandboxAttestationDeltaTrustAnchor {
        anchor_id: json_req_str(m, "anchor_id", "trust_anchor")?.to_owned(),
        issuer_id: json_req_str(m, "issuer_id", "trust_anchor")?.to_owned(),
        public_key_digest_blake3_hex: json_req_str(
            m,
            "public_key_digest_blake3_hex",
            "trust_anchor",
        )?
        .to_owned(),
        trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(json_req_str(
            m,
            "trust_tier",
            "trust_anchor",
        )?)?,
        signature_policy: ModSandboxAttestationDeltaSignaturePolicy::parse_str(json_req_str(
            m,
            "signature_policy",
            "trust_anchor",
        )?)?,
        max_chain_depth: json_req_u8(m, "max_chain_depth", "trust_anchor")?,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::parse_str(json_req_str(
            m,
            "lock_policy",
            "trust_anchor",
        )?)?,
        allowed_mod_prefixes,
        notes: json_req_str(m, "notes", "trust_anchor")?.to_owned(),
    })
}

fn decode_record_json(val: &ParsedJson) -> Result<ModSandboxAttestationDeltaRecord, String> {
    let m = json_expect_obj(val, "attestation_record")?;
    json_reject_unknown_fields(
        m,
        &[
            "mod_id",
            "issuer_id",
            "anchor_id",
            "attestation_digest_blake3_hex",
            "package_digest_blake3_hex",
            "policy_digest_blake3_hex",
            "issued_epoch",
            "valid_until_epoch",
            "trust_tier",
            "signature_policy",
            "lock_policy",
            "notes",
        ],
        "attestation_record",
    )?;
    Ok(ModSandboxAttestationDeltaRecord {
        mod_id: json_req_str(m, "mod_id", "attestation_record")?.to_owned(),
        issuer_id: json_req_str(m, "issuer_id", "attestation_record")?.to_owned(),
        anchor_id: json_req_str(m, "anchor_id", "attestation_record")?.to_owned(),
        attestation_digest_blake3_hex: json_req_str(
            m,
            "attestation_digest_blake3_hex",
            "attestation_record",
        )?
        .to_owned(),
        package_digest_blake3_hex: json_req_str(
            m,
            "package_digest_blake3_hex",
            "attestation_record",
        )?
        .to_owned(),
        policy_digest_blake3_hex: json_req_str(
            m,
            "policy_digest_blake3_hex",
            "attestation_record",
        )?
        .to_owned(),
        issued_epoch: json_req_u64(m, "issued_epoch", "attestation_record")?,
        valid_until_epoch: json_req_u64(m, "valid_until_epoch", "attestation_record")?,
        trust_tier: ModSandboxAttestationDeltaTrustTier::parse_str(json_req_str(
            m,
            "trust_tier",
            "attestation_record",
        )?)?,
        signature_policy: ModSandboxAttestationDeltaSignaturePolicy::parse_str(json_req_str(
            m,
            "signature_policy",
            "attestation_record",
        )?)?,
        lock_policy: ModSandboxAttestationDeltaLockPolicy::parse_str(json_req_str(
            m,
            "lock_policy",
            "attestation_record",
        )?)?,
        notes: json_req_str(m, "notes", "attestation_record")?.to_owned(),
    })
}

fn decode_revocation_entry_json(
    val: &ParsedJson,
) -> Result<ModSandboxAttestationDeltaRevocationEntry, String> {
    let m = json_expect_obj(val, "revocation_entry")?;
    json_reject_unknown_fields(
        m,
        &["key", "severity", "revoked_at_epoch", "reason"],
        "revocation_entry",
    )?;
    let key_m = json_expect_obj(json_req(m, "key", "revocation_entry")?, "revocation_key")?;
    json_reject_unknown_fields(key_m, &["kind", "target"], "revocation_key")?;
    Ok(ModSandboxAttestationDeltaRevocationEntry {
        key: ModSandboxAttestationDeltaRevocationKey {
            kind: ModSandboxAttestationDeltaRevocationTargetKind::parse_str(json_req_str(
                key_m,
                "kind",
                "revocation_key",
            )?)?,
            target: json_req_str(key_m, "target", "revocation_key")?.to_owned(),
        },
        severity: ModSandboxAttestationDeltaRevocationSeverity::parse_str(json_req_str(
            m,
            "severity",
            "revocation_entry",
        )?)?,
        revoked_at_epoch: json_req_u64(m, "revoked_at_epoch", "revocation_entry")?,
        reason: json_req_str(m, "reason", "revocation_entry")?.to_owned(),
    })
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_anchor(id: &str) -> ModSandboxAttestationDeltaTrustAnchor {
        let mut prefixes = BTreeSet::new();
        prefixes.insert(String::from("core."));
        ModSandboxAttestationDeltaTrustAnchor {
            anchor_id: id.to_owned(),
            issuer_id: String::from("unbound-official-ca"),
            public_key_digest_blake3_hex: hex_digest('a'),
            trust_tier: ModSandboxAttestationDeltaTrustTier::Official,
            signature_policy: ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
            max_chain_depth: 3,
            lock_policy: ModSandboxAttestationDeltaLockPolicy::Protected,
            allowed_mod_prefixes: prefixes,
            notes: String::from("official root anchor"),
        }
    }

    fn sample_record(mod_id: &str, anchor_id: &str) -> ModSandboxAttestationDeltaRecord {
        ModSandboxAttestationDeltaRecord {
            mod_id: mod_id.to_owned(),
            issuer_id: String::from("unbound-official-ca"),
            anchor_id: anchor_id.to_owned(),
            attestation_digest_blake3_hex: hex_digest('b'),
            package_digest_blake3_hex: hex_digest('c'),
            policy_digest_blake3_hex: hex_digest('d'),
            issued_epoch: 100,
            valid_until_epoch: 500,
            trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
            signature_policy: ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
            lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
            notes: String::from("verified mod attestation"),
        }
    }

    fn sample_snapshot(seq: u64, patch_id: &str) -> ModSandboxAttestationDeltaPatchSnapshot {
        let mut anchor_deltas = BTreeMap::new();
        anchor_deltas.insert(
            String::from("anchor-root-1"),
            ModSandboxAttestationDeltaTrustAnchorDelta {
                anchor_id: String::from("anchor-root-1"),
                op: ModSandboxAttestationDeltaOpKind::Add,
                before_anchor: None,
                after_anchor: Some(sample_anchor("anchor-root-1")),
                reason: String::from("register root anchor"),
            },
        );
        let mut attestation_deltas = BTreeMap::new();
        attestation_deltas.insert(
            String::from("core.physics"),
            ModSandboxAttestationDeltaRecordDelta {
                mod_id: String::from("core.physics"),
                op: ModSandboxAttestationDeltaOpKind::Add,
                before_record: None,
                after_record: Some(sample_record("core.physics", "anchor-root-1")),
                reason: String::from("add physics attestation"),
            },
        );
        let mut revocation_deltas = BTreeMap::new();
        let rev_entry = ModSandboxAttestationDeltaRevocationEntry {
            key: ModSandboxAttestationDeltaRevocationKey {
                kind: ModSandboxAttestationDeltaRevocationTargetKind::ModId,
                target: String::from("bad.mod"),
            },
            severity: ModSandboxAttestationDeltaRevocationSeverity::High,
            revoked_at_epoch: 120,
            reason: String::from("compromised package"),
        };
        revocation_deltas.insert(
            rev_entry.key.canonical_key(),
            ModSandboxAttestationDeltaRevocationDelta {
                revocation_key: rev_entry.key.canonical_key(),
                op: ModSandboxAttestationDeltaOpKind::Add,
                before_entry: None,
                after_entry: Some(rev_entry),
                reason: String::from("revoke compromised mod"),
            },
        );

        ModSandboxAttestationDeltaPatchSnapshot::build(ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence: seq,
            logical_timestamp_ticks: seq * 1000,
            base_baseline_id: String::from("baseline-prod"),
            base_baseline_sequence: seq - 1,
            base_baseline_blake3_hex: hex_digest('1'),
            base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Community,
            target_baseline_sequence: seq,
            target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
            anchor_deltas,
            attestation_deltas,
            revocation_deltas,
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: String::from("unit test patch"),
        })
        .expect("build sample snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_and_dual_layer_digest_stability() {
        let snap = sample_snapshot(1, "patch-alpha-01");
        let ron_text = to_canonical_mod_sandbox_attestation_delta_patch_ron(&snap)
            .expect("encode canonical RON");
        assert!(!ron_text.contains('\r'));
        let parsed_ron = parse_mod_sandbox_attestation_delta_patch_snapshot_str(&ron_text)
            .expect("parse canonical RON");
        assert_eq!(parsed_ron, snap);

        let crlf_ron = ron_text.replace('\n', "\r\n");
        let parsed_crlf = parse_mod_sandbox_attestation_delta_patch_snapshot_str(&crlf_ron)
            .expect("CRLF tolerant RON parse");
        assert_eq!(parsed_crlf, snap);

        let json_text = to_canonical_mod_sandbox_attestation_delta_patch_json(&snap)
            .expect("encode canonical JSON");
        let parsed_json = parse_mod_sandbox_attestation_delta_patch_snapshot_str(&json_text)
            .expect("parse canonical JSON");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_unknown_fields_floats_and_tampered_digests() {
        let snap = sample_snapshot(1, "patch-alpha-01");
        let ron_text = to_canonical_mod_sandbox_attestation_delta_patch_ron(&snap)
            .expect("encode canonical RON");

        let unknown_ron = ron_text.replacen("notes:", "unknown_extra: 1,\n    notes:", 1);
        assert!(parse_mod_sandbox_attestation_delta_patch_snapshot_str(&unknown_ron).is_err());

        let float_ron = ron_text.replacen("sequence: 1,", "sequence: 1.5,", 1);
        assert!(parse_mod_sandbox_attestation_delta_patch_snapshot_str(&float_ron).is_err());

        let tampered_ron = ron_text.replacen("unit test patch", "tampered patch!", 1);
        let err = parse_mod_sandbox_attestation_delta_patch_snapshot_str(&tampered_ron)
            .expect_err("must reject tampered content digest");
        assert!(err.contains("content_blake3_hex mismatch"), "{err}");

        let json_text = to_canonical_mod_sandbox_attestation_delta_patch_json(&snap)
            .expect("encode canonical JSON");
        let float_json = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.25,", 1);
        assert!(parse_mod_sandbox_attestation_delta_patch_snapshot_str(&float_json).is_err());
    }

    #[test]
    fn history_filename_parse_matches_persist_convention() {
        let name = mod_sandbox_attestation_delta_patch_history_file_name(42, "patch-sec-01");
        assert_eq!(name, "seq_00000000000000000042_patch-sec-01.ron");
        assert_eq!(
            parse_mod_sandbox_attestation_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_sandbox_attestation_delta_patch_history_sequence(
                "seq_00000000000000000000_x.ron"
            ),
            None
        );
        assert_eq!(
            parse_mod_sandbox_attestation_delta_patch_history_sequence("invalid.ron"),
            None
        );
    }

    #[test]
    fn diff_digest_is_deterministic_across_runs() {
        let s1 = sample_snapshot(1, "patch-01");
        let mut s2 = sample_snapshot(2, "patch-02");
        s2.target_minimum_trust_tier = ModSandboxAttestationDeltaTrustTier::Official;
        s2.payload_blake3_hex = s2.compute_payload_blake3_hex();
        s2.content_blake3_hex = s2.compute_content_blake3_hex();

        let d1 = compute_mod_sandbox_attestation_delta_patch_diff(&s1, &s2).expect("diff 1");
        let d2 = compute_mod_sandbox_attestation_delta_patch_diff(&s1, &s2).expect("diff 2");
        assert_eq!(d1, d2);
        assert!(d1.minimum_trust_tier_changed);
        assert_eq!(d1.diff_blake3_hex.len(), 64);
    }
}

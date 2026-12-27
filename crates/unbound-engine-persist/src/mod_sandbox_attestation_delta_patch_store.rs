//! Mod 沙箱安全证明与信任基线增量补丁原子存储引擎（Spec #293 Persist 轨道）。
//!
//! 本模块提供面向 Mod 沙箱安全证明与信任基线的确定性增量补丁持久化引擎：
//! - 强类型确定性模型：覆盖信任锚（`TrustAnchor`）、安全证明记录（`AttestationRecord`）、
//!   签名/证书信任链约束、撤销条目（`RevocationEntry`）、最低信任等级策略、
//!   受保护锁定策略（`Unlocked` / `Protected` / `Immutable`）、预检审计与有界历史环；
//!   全量使用 `BTreeMap` / `BTreeSet`、零浮点、零墙钟、`#[serde(deny_unknown_fields)]`。
//! - 双层域分离 BLAKE3 校验：`payload_blake3_hex`（业务增量载荷）与 `content_blake3_hex`（完整快照封装）。
//! - 增量应用门禁：校验基线摘要、合法标识、信任等级/签名策略/撤销列表防非法降级与越权修改审批门禁，
//!   非法输入零副作用拒绝。
//! - 原子落盘与故障注入回滚：`.tmp` + `sync_all` + `.bak` + 原子替换 + 回读校验，
//!   支持 `FailBeforeReplace`、`FailDuringReplaceRollback`、`SimulateHalfWriteCrash`
//!   以及多级隔离自愈恢复（`recover` / `load_active_safe` / `recover_from_backup_strict`）。
//! - 规范 LF RON 与手写确定性 JSON 往返（零 `serde_json` 新增依赖）、`*_into(&mut String)` 缓冲复用、
//!   CRLF 容错读取，严格拒绝未知字段、JSON 浮点数与重复键。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id};

/// Mod 沙箱安全证明增量补丁快照 Schema 版本号。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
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
/// 基线快照 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_baseline.v1";
/// 增量补丁业务载荷 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.payload.v1";
/// 增量补丁封装快照 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.snapshot.v1";
/// 双快照结构化差异 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_sandbox_attestation_delta_patch.diff.v1";

/// Mod 沙箱信任等级（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Untrusted" => Some(Self::Untrusted),
            "Community" => Some(Self::Community),
            "Verified" => Some(Self::Verified),
            "Official" => Some(Self::Official),
            "CoreSystem" => Some(Self::CoreSystem),
            _ => None,
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaTrustTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 签名与证书链强度策略（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "DigestOnly" => Some(Self::DigestOnly),
            "Ed25519" => Some(Self::Ed25519),
            "Ed25519MultiSig" => Some(Self::Ed25519MultiSig),
            "HardwareRooted" => Some(Self::HardwareRooted),
            _ => None,
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaSignaturePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 信任锚与安全证明条目的受保护锁定策略（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Unlocked" => Some(Self::Unlocked),
            "Protected" => Some(Self::Protected),
            "Immutable" => Some(Self::Immutable),
            _ => None,
        }
    }
}

impl fmt::Display for ModSandboxAttestationDeltaLockPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 撤销目标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "AttestationDigest" => Some(Self::AttestationDigest),
            "PackageDigest" => Some(Self::PackageDigest),
            "ModId" => Some(Self::ModId),
            "IssuerId" => Some(Self::IssuerId),
            _ => None,
        }
    }
}

/// 撤销严重级别（严格单调递增序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Advisory" => Some(Self::Advisory),
            "High" => Some(Self::High),
            "Critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 信任锚定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// 证明授予的信任等级（须 `<= anchor.trust_tier`）。
    pub trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 证明使用的签名策略（须 `>= anchor.signature_policy`）。
    pub signature_policy: ModSandboxAttestationDeltaSignaturePolicy,
    /// 锁定保护策略。
    pub lock_policy: ModSandboxAttestationDeltaLockPolicy,
    /// 审计备注。
    pub notes: String,
}

/// 撤销定位键。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// 信任基线完整快照（用于校验与增量应用目标）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationBaselineSnapshot {
    /// 基线唯一标识。
    pub baseline_id: String,
    /// 基线单调序号。
    pub sequence: u64,
    /// 沙箱最低信任等级策略。
    pub minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 信任锚表（按 `anchor_id` 确定性排序）。
    pub trust_anchors: BTreeMap<String, ModSandboxAttestationDeltaTrustAnchor>,
    /// 安全证明表（按 `mod_id` 确定性排序）。
    pub attestations: BTreeMap<String, ModSandboxAttestationDeltaRecord>,
    /// 撤销列表（按规范 `revocation_key` 确定性排序）。
    pub revocations: BTreeMap<String, ModSandboxAttestationDeltaRevocationEntry>,
    /// 基线内容 BLAKE3 摘要（64 位小写十六进制）。
    pub baseline_blake3_hex: String,
}

impl ModSandboxAttestationBaselineSnapshot {
    /// 构造并校验基线快照，自动计算 `baseline_blake3_hex`。
    pub fn new(
        baseline_id: impl Into<String>,
        sequence: u64,
        minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
        trust_anchors: BTreeMap<String, ModSandboxAttestationDeltaTrustAnchor>,
        attestations: BTreeMap<String, ModSandboxAttestationDeltaRecord>,
        revocations: BTreeMap<String, ModSandboxAttestationDeltaRevocationEntry>,
    ) -> Result<Self, ModSandboxAttestationDeltaPatchStoreError> {
        let mut snapshot = Self {
            baseline_id: baseline_id.into(),
            sequence,
            minimum_trust_tier,
            trust_anchors,
            attestations,
            revocations,
            baseline_blake3_hex: String::new(),
        };
        snapshot.baseline_blake3_hex = snapshot.compute_baseline_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算域分离基线摘要。
    #[must_use]
    pub fn compute_baseline_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BASELINE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.baseline_id);
        hasher.update(&self.sequence.to_le_bytes());
        hash_str(&mut hasher, self.minimum_trust_tier.as_str());

        hasher.update(&(self.trust_anchors.len() as u64).to_le_bytes());
        for (key, anchor) in &self.trust_anchors {
            hash_str(&mut hasher, key);
            hash_trust_anchor(&mut hasher, anchor);
        }

        hasher.update(&(self.attestations.len() as u64).to_le_bytes());
        for (key, record) in &self.attestations {
            hash_str(&mut hasher, key);
            hash_attestation_record(&mut hasher, record);
        }

        hasher.update(&(self.revocations.len() as u64).to_le_bytes());
        for (key, entry) in &self.revocations {
            hash_str(&mut hasher, key);
            hash_revocation_entry(&mut hasher, entry);
        }

        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验基线快照结构合法性、信任链一致性与摘要完整性。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
        validate_mod_sandbox_attestation_baseline_id(&self.baseline_id)?;
        for (key, anchor) in &self.trust_anchors {
            if key != &anchor.anchor_id {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "trust_anchors key '{key}' does not match anchor_id '{}'",
                        anchor.anchor_id
                    ),
                });
            }
            validate_trust_anchor(anchor)?;
        }
        for (key, record) in &self.attestations {
            if key != &record.mod_id {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "attestations key '{key}' does not match mod_id '{}'",
                        record.mod_id
                    ),
                });
            }
            validate_attestation_record(record)?;
            validate_attestation_against_anchors(record, &self.trust_anchors)?;
        }
        for (key, entry) in &self.revocations {
            validate_revocation_entry(entry)?;
            let expected_key = entry.key.canonical_key();
            if key != &expected_key {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocations key '{key}' does not match canonical key '{expected_key}'"
                    ),
                });
            }
        }
        validate_digest_hex("baseline_blake3_hex", &self.baseline_blake3_hex)?;
        let expected = self.compute_baseline_blake3_hex();
        if self.baseline_blake3_hex != expected {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::BaselineDigestMismatch {
                    expected,
                    actual: self.baseline_blake3_hex.clone(),
                },
            );
        }
        Ok(())
    }
}

/// 预检审计单条发现。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// 增量应用审批与越权放行门禁选项（默认全严格拦截）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaApprovalOptions {
    /// 是否允许目标基线序号回退。
    pub allow_sequence_regression: bool,
    /// 是否允许最低信任等级或锚点/证明信任等级降级。
    pub allow_trust_tier_downgrade: bool,
    /// 是否允许签名策略降级。
    pub allow_signature_policy_downgrade: bool,
    /// 是否全局允许修改/删除 `Protected` 锁定条目。
    pub allow_protected_mutation: bool,
    /// 是否允许修改/删除 `Immutable` 锁定条目。
    pub allow_immutable_mutation: bool,
    /// 是否允许回滚/移除低危（`Advisory`）撤销条目或回退撤销纪元。
    pub allow_revocation_rollback: bool,
    /// 是否允许移除或降级高危（`High`/`Critical`）撤销条目。
    pub allow_high_risk_revocation_removal: bool,
    /// 白名单放行的受保护信任锚 ID 集合。
    pub approved_protected_anchors: BTreeSet<String>,
    /// 白名单放行的受保护 Mod ID 集合。
    pub approved_protected_mods: BTreeSet<String>,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

impl ModSandboxAttestationDeltaPatchSnapshot {
    /// 根据参数构造并校验补丁快照，自动计算统计与双层 BLAKE3 摘要。
    pub fn build(
        params: ModSandboxAttestationDeltaPatchBuildParams,
    ) -> Result<Self, ModSandboxAttestationDeltaPatchStoreError> {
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

    /// 计算内层业务载荷 BLAKE3 摘要。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.base_baseline_id);
        hasher.update(&self.base_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.base_baseline_blake3_hex);
        hash_str(&mut hasher, self.base_minimum_trust_tier.as_str());
        hasher.update(&self.target_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, self.target_minimum_trust_tier.as_str());

        hasher.update(&(self.anchor_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.anchor_deltas {
            hash_str(&mut hasher, key);
            hash_anchor_delta(&mut hasher, delta);
        }

        hasher.update(&(self.attestation_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.attestation_deltas {
            hash_str(&mut hasher, key);
            hash_record_delta(&mut hasher, delta);
        }

        hasher.update(&(self.revocation_deltas.len() as u64).to_le_bytes());
        for (key, delta) in &self.revocation_deltas {
            hash_str(&mut hasher, key);
            hash_revocation_delta(&mut hasher, delta);
        }

        hash_stats(&mut hasher, &self.stats);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算外层快照封装 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.update(&self.sequence.to_le_bytes());
        hasher.update(&self.logical_timestamp_ticks.to_le_bytes());
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hash_str(&mut hasher, &self.notes);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 严格校验快照所有约束与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::UnsupportedSchemaVersion {
                    expected: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        validate_mod_sandbox_attestation_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: String::from("sequence must be >= 1"),
            });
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
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!(
                    "delta count {total_deltas} exceeds maximum {}",
                    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_DELTAS
                ),
            });
        }

        for (key, delta) in &self.anchor_deltas {
            if key != &delta.anchor_id {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "anchor_deltas key '{key}' does not match anchor_id '{}'",
                        delta.anchor_id
                    ),
                });
            }
            validate_anchor_delta(delta)?;
        }

        for (key, delta) in &self.attestation_deltas {
            if key != &delta.mod_id {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "attestation_deltas key '{key}' does not match mod_id '{}'",
                        delta.mod_id
                    ),
                });
            }
            validate_record_delta(delta)?;
        }

        for (key, delta) in &self.revocation_deltas {
            if key != &delta.revocation_key {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocation_deltas key '{key}' does not match revocation_key '{}'",
                        delta.revocation_key
                    ),
                });
            }
            validate_revocation_delta(delta)?;
        }

        let expected_stats = compute_patch_stats(
            &self.anchor_deltas,
            &self.attestation_deltas,
            &self.revocation_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: String::from("stats does not match actual delta entries"),
            });
        }

        validate_preflight_audit(&self.preflight_audit)?;

        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::PayloadDigestMismatch {
                    expected: expected_payload,
                    actual: self.payload_blake3_hex.clone(),
                },
            );
        }

        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::ContentDigestMismatch {
                    expected: expected_content,
                    actual: self.content_blake3_hex.clone(),
                },
            );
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

/// 存储引擎配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchStoreConfig {
    /// 历史环最大保留条数。
    pub max_history: usize,
    /// 隔离区最大保留条数。
    pub max_quarantine: usize,
    /// 单文件最大载荷字节数。
    pub max_payload_bytes: usize,
    /// 读取时是否强制严格校验。
    pub strict_verify_on_load: bool,
}

impl Default for ModSandboxAttestationDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            strict_verify_on_load: true,
        }
    }
}

/// 原子写盘故障注入模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchFaultInjection {
    /// 不注入故障。
    None,
    /// 写入临时文件并 `sync_all` 后、替换活跃文件前失败。
    FailBeforeReplace,
    /// 备份并准备替换阶段触发失败并回滚恢复旧活跃文件。
    FailDuringReplaceRollback,
    /// 模拟半写崩溃（在目标活跃文件写入截断损坏内容并保留有效 `.bak`）。
    SimulateHalfWriteCrash,
}

/// 恢复数据来源层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchRecoverySource {
    /// 活跃主文件。
    Active,
    /// 活跃备份文件（`.bak`）。
    Backup,
    /// 有界历史环最新有效快照。
    History,
}

/// 隔离区损坏文件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchQuarantineRecord {
    /// 原损坏路径。
    pub original_path: PathBuf,
    /// 隔离后路径。
    pub quarantined_path: PathBuf,
    /// 触发隔离的原因。
    pub reason: String,
}

/// 原子保存结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchSaveReport {
    /// 补丁标识。
    pub patch_id: String,
    /// 序号。
    pub sequence: u64,
    /// 活跃快照路径。
    pub active_path: PathBuf,
    /// 备份快照路径。
    pub backup_path: PathBuf,
    /// 历史环归档路径。
    pub history_path: PathBuf,
    /// 写入字节数。
    pub bytes_written: usize,
    /// 裁剪移除的历史条数。
    pub pruned_history_count: usize,
    /// 内层载荷摘要。
    pub payload_blake3_hex: String,
    /// 外层封装摘要。
    pub content_blake3_hex: String,
}

/// 自愈恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchRecoveryReport {
    /// 恢复后的快照（若全部为空则返回 `None`）。
    pub recovered_snapshot: Option<ModSandboxAttestationDeltaPatchSnapshot>,
    /// 恢复来源层级。
    pub source: Option<ModSandboxAttestationDeltaPatchRecoverySource>,
    /// 清理的残留临时文件数。
    pub cleaned_temp_files: usize,
    /// 隔离的损坏文件清单。
    pub quarantined_files: Vec<ModSandboxAttestationDeltaPatchQuarantineRecord>,
    /// 隔离区裁剪移除数。
    pub pruned_quarantine_count: usize,
}

/// 安全加载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchSafeLoadOutcome {
    /// 加载或恢复出的有效快照。
    pub snapshot: ModSandboxAttestationDeltaPatchSnapshot,
    /// 实际读取来源。
    pub source: ModSandboxAttestationDeltaPatchRecoverySource,
    /// 期间触发隔离的损坏文件。
    pub quarantined_files: Vec<ModSandboxAttestationDeltaPatchQuarantineRecord>,
}

/// 回滚报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchRollbackReport {
    /// 回滚目标补丁标识。
    pub target_patch_id: String,
    /// 回滚目标序号。
    pub target_sequence: u64,
    /// 回滚前的活跃补丁标识。
    pub previous_patch_id: Option<String>,
    /// 回滚前的活跃序号。
    pub previous_sequence: Option<u64>,
    /// 回滚后活跃快照外层摘要。
    pub content_blake3_hex: String,
}

/// Mod 沙箱安全证明增量补丁存储错误分层。
#[derive(Debug)]
pub enum ModSandboxAttestationDeltaPatchStoreError {
    /// 文件系统 I/O 错误。
    Io {
        /// 操作描述。
        operation: &'static str,
        /// 目标路径。
        path: PathBuf,
        /// 底层错误。
        source: std::io::Error,
    },
    /// 配置参数非法。
    InvalidConfig {
        /// 原因说明。
        reason: String,
    },
    /// 标识格式非法。
    InvalidIdentifier {
        /// 字段名。
        field: &'static str,
        /// 非法值。
        value: String,
        /// 原因说明。
        reason: String,
    },
    /// 不支持的 Schema 版本。
    UnsupportedSchemaVersion {
        /// 期望版本。
        expected: u32,
        /// 实际版本。
        actual: u32,
    },
    /// 快照语义校验失败。
    InvalidSnapshot {
        /// 原因说明。
        reason: String,
    },
    /// 载荷超过体积上限。
    PayloadTooLarge {
        /// 实际字节数。
        actual_bytes: usize,
        /// 最大字节数。
        max_bytes: usize,
    },
    /// RON 编解码或安全检查失败。
    RonCodec {
        /// 原因说明。
        reason: String,
    },
    /// JSON 编解码失败（含未知字段、浮点或重复键拒绝）。
    JsonCodec {
        /// 原因说明。
        reason: String,
    },
    /// 基线摘要不匹配。
    BaselineDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 内层载荷 BLAKE3 摘要不匹配。
    PayloadDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 外层封装 BLAKE3 摘要不匹配。
    ContentDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 补丁预检或安全门禁阻断应用（零副作用拒绝）。
    ApplyBlocked {
        /// 阻断原因。
        reason: String,
    },
    /// 活跃快照不存在。
    ActiveSnapshotNotFound {
        /// 活跃路径。
        path: PathBuf,
    },
    /// 严格备份恢复时备份缺失或无效。
    BackupUnavailable {
        /// 备份路径。
        path: PathBuf,
        /// 原因说明。
        reason: String,
    },
    /// 历史环中未找到指定序号。
    HistorySequenceNotFound {
        /// 请求序号。
        sequence: u64,
    },
    /// 历史环中未找到指定补丁 ID。
    PatchIdNotFound {
        /// 请求补丁 ID。
        patch_id: String,
    },
    /// 注入故障命中。
    FaultInjected {
        /// 注入模式。
        fault: ModSandboxAttestationDeltaPatchFaultInjection,
        /// 详细说明。
        detail: String,
    },
    /// 所有恢复层级均无有效快照。
    RecoveryExhausted {
        /// 原因说明。
        reason: String,
    },
}

impl fmt::Display for ModSandboxAttestationDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                f,
                "I/O error during {operation} at '{}': {source}",
                path.display()
            ),
            Self::InvalidConfig { reason } => write!(f, "invalid store config: {reason}"),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} '{value}': {reason}"),
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported schema version: expected {expected}, got {actual}"
                )
            }
            Self::InvalidSnapshot { reason } => write!(f, "invalid snapshot: {reason}"),
            Self::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "payload size {actual_bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::RonCodec { reason } => write!(f, "RON codec error: {reason}"),
            Self::JsonCodec { reason } => write!(f, "JSON codec error: {reason}"),
            Self::BaselineDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "baseline digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PayloadDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "payload digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ContentDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "content digest mismatch: expected {expected}, got {actual}"
                )
            }
            Self::ApplyBlocked { reason } => write!(f, "delta patch apply blocked: {reason}"),
            Self::ActiveSnapshotNotFound { path } => {
                write!(f, "active snapshot not found at '{}'", path.display())
            }
            Self::BackupUnavailable { path, reason } => {
                write!(
                    f,
                    "backup snapshot unavailable at '{}': {reason}",
                    path.display()
                )
            }
            Self::HistorySequenceNotFound { sequence } => {
                write!(f, "history snapshot not found for sequence {sequence}")
            }
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "history snapshot not found for patch_id '{patch_id}'")
            }
            Self::FaultInjected { fault, detail } => {
                write!(f, "fault injected ({fault:?}): {detail}")
            }
            Self::RecoveryExhausted { reason } => write!(f, "recovery exhausted: {reason}"),
        }
    }
}

impl std::error::Error for ModSandboxAttestationDeltaPatchStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// 校验增量补丁标识合法性。
pub fn validate_mod_sandbox_attestation_delta_patch_id(
    patch_id: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_slug_identifier("patch_id", patch_id)
}

/// 校验基线标识合法性。
pub fn validate_mod_sandbox_attestation_baseline_id(
    baseline_id: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_slug_identifier("baseline_id", baseline_id)
}

fn validate_slug_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    let len = value.len();
    if !(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN
        ..=MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN)
        .contains(&len)
    {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: value.to_owned(),
                reason: format!(
                    "length must be in {}..={}",
                    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MIN_PATCH_ID_LEN,
                    MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PATCH_ID_LEN
                ),
            },
        );
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: value.to_owned(),
                reason: String::from("must start with an ASCII alphanumeric character"),
            },
        );
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                    field,
                    value: value.to_owned(),
                    reason: String::from(
                        "only lowercase ASCII alphanumeric, '-', '_', and '.' are allowed",
                    ),
                },
            );
        }
    }
    if value.contains("..") {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: value.to_owned(),
                reason: String::from("must not contain '..'"),
            },
        );
    }
    Ok(())
}

fn validate_issuer_id(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    if value.is_empty() || value.len() > 128 || value.trim() != value {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: value.to_owned(),
                reason: String::from(
                    "must be non-empty, <= 128 bytes, with no leading/trailing space",
                ),
            },
        );
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: value.to_owned(),
                reason: String::from("must not contain control characters"),
            },
        );
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    digest: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    if digest.len() != DIGEST_HEX_LEN
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                field,
                value: digest.to_owned(),
                reason: format!("must be {DIGEST_HEX_LEN}-char lowercase hex"),
            },
        );
    }
    Ok(())
}

fn validate_bounded_text(
    field: &'static str,
    text: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    if text.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!(
                "{field} length {} exceeds max {}",
                text.len(),
                MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_TEXT_LEN
            ),
        });
    }
    if text.bytes().any(|b| b == 0) {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!("{field} must not contain NUL bytes"),
        });
    }
    Ok(())
}

fn validate_trust_anchor(
    anchor: &ModSandboxAttestationDeltaTrustAnchor,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_slug_identifier("anchor_id", &anchor.anchor_id)?;
    validate_issuer_id("issuer_id", &anchor.issuer_id)?;
    validate_digest_hex(
        "public_key_digest_blake3_hex",
        &anchor.public_key_digest_blake3_hex,
    )?;
    if anchor.max_chain_depth == 0
        || anchor.max_chain_depth > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!(
                "anchor '{}' max_chain_depth {} must be in 1..={}",
                anchor.anchor_id,
                anchor.max_chain_depth,
                MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_CHAIN_DEPTH
            ),
        });
    }
    for prefix in &anchor.allowed_mod_prefixes {
        if prefix.is_empty()
            || prefix.len() > 64
            || !prefix.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                    field: "allowed_mod_prefixes",
                    value: prefix.clone(),
                    reason: String::from("invalid mod prefix"),
                },
            );
        }
    }
    validate_bounded_text("anchor.notes", &anchor.notes)?;
    Ok(())
}

fn validate_attestation_record(
    record: &ModSandboxAttestationDeltaRecord,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_mod_id(&record.mod_id).map_err(|err| {
        ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
            field: "mod_id",
            value: record.mod_id.clone(),
            reason: err.to_string(),
        }
    })?;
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
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!(
                "attestation '{}' valid_until_epoch {} < issued_epoch {}",
                record.mod_id, record.valid_until_epoch, record.issued_epoch
            ),
        });
    }
    validate_bounded_text("attestation.notes", &record.notes)?;
    Ok(())
}

fn validate_attestation_against_anchors(
    record: &ModSandboxAttestationDeltaRecord,
    anchors: &BTreeMap<String, ModSandboxAttestationDeltaTrustAnchor>,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    let Some(anchor) = anchors.get(&record.anchor_id) else {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "attestation '{}' references unknown trust anchor '{}'",
                record.mod_id, record.anchor_id
            ),
        });
    };
    if record.issuer_id != anchor.issuer_id {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "attestation '{}' issuer '{}' does not match anchor '{}' issuer '{}'",
                record.mod_id, record.issuer_id, anchor.anchor_id, anchor.issuer_id
            ),
        });
    }
    if record.trust_tier > anchor.trust_tier {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "attestation '{}' trust tier {} exceeds anchor '{}' ceiling {}",
                record.mod_id, record.trust_tier, anchor.anchor_id, anchor.trust_tier
            ),
        });
    }
    if record.signature_policy < anchor.signature_policy {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "attestation '{}' signature policy {} is weaker than anchor '{}' minimum {}",
                record.mod_id, record.signature_policy, anchor.anchor_id, anchor.signature_policy
            ),
        });
    }
    if !anchor.allowed_mod_prefixes.is_empty()
        && !anchor
            .allowed_mod_prefixes
            .iter()
            .any(|prefix| record.mod_id.starts_with(prefix))
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "attestation '{}' mod_id is outside anchor '{}' allowed_mod_prefixes",
                record.mod_id, anchor.anchor_id
            ),
        });
    }
    Ok(())
}

fn validate_revocation_key(
    key: &ModSandboxAttestationDeltaRevocationKey,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    match key.kind {
        ModSandboxAttestationDeltaRevocationTargetKind::AttestationDigest
        | ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest => {
            validate_digest_hex("revocation.target", &key.target)
        }
        ModSandboxAttestationDeltaRevocationTargetKind::ModId => validate_mod_id(&key.target)
            .map_err(
                |err| ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
                    field: "revocation.target",
                    value: key.target.clone(),
                    reason: err.to_string(),
                },
            ),
        ModSandboxAttestationDeltaRevocationTargetKind::IssuerId => {
            validate_issuer_id("revocation.target", &key.target)
        }
    }
}

fn validate_revocation_entry(
    entry: &ModSandboxAttestationDeltaRevocationEntry,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_revocation_key(&entry.key)?;
    if entry.reason.trim().is_empty() {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!(
                "revocation '{}' reason must not be empty",
                entry.key.canonical_key()
            ),
        });
    }
    validate_bounded_text("revocation.reason", &entry.reason)?;
    Ok(())
}

fn validate_anchor_delta(
    delta: &ModSandboxAttestationDeltaTrustAnchorDelta,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_slug_identifier("anchor_id", &delta.anchor_id)?;
    validate_bounded_text("anchor_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_anchor.is_some() || delta.after_anchor.is_none() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "anchor Add delta '{}' requires only after_anchor",
                        delta.anchor_id
                    ),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_anchor, &delta.after_anchor) else {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "anchor Update delta '{}' requires both before_anchor and after_anchor",
                        delta.anchor_id
                    ),
                });
            };
            if before == after {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!("anchor Update delta '{}' is a no-op", delta.anchor_id),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_anchor.is_none() || delta.after_anchor.is_some() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "anchor Remove delta '{}' requires only before_anchor",
                        delta.anchor_id
                    ),
                });
            }
        }
    }
    if let Some(before) = &delta.before_anchor {
        if before.anchor_id != delta.anchor_id {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!("before_anchor.anchor_id mismatch for '{}'", delta.anchor_id),
            });
        }
        validate_trust_anchor(before)?;
    }
    if let Some(after) = &delta.after_anchor {
        if after.anchor_id != delta.anchor_id {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!("after_anchor.anchor_id mismatch for '{}'", delta.anchor_id),
            });
        }
        validate_trust_anchor(after)?;
    }
    Ok(())
}

fn validate_record_delta(
    delta: &ModSandboxAttestationDeltaRecordDelta,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_mod_id(&delta.mod_id).map_err(|err| {
        ModSandboxAttestationDeltaPatchStoreError::InvalidIdentifier {
            field: "mod_id",
            value: delta.mod_id.clone(),
            reason: err.to_string(),
        }
    })?;
    validate_bounded_text("attestation_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_record.is_some() || delta.after_record.is_none() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "attestation Add delta '{}' requires only after_record",
                        delta.mod_id
                    ),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_record, &delta.after_record) else {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "attestation Update delta '{}' requires both before_record and after_record",
                        delta.mod_id
                    ),
                });
            };
            if before == after {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!("attestation Update delta '{}' is a no-op", delta.mod_id),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_record.is_none() || delta.after_record.is_some() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "attestation Remove delta '{}' requires only before_record",
                        delta.mod_id
                    ),
                });
            }
        }
    }
    if let Some(before) = &delta.before_record {
        if before.mod_id != delta.mod_id {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!("before_record.mod_id mismatch for '{}'", delta.mod_id),
            });
        }
        validate_attestation_record(before)?;
    }
    if let Some(after) = &delta.after_record {
        if after.mod_id != delta.mod_id {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!("after_record.mod_id mismatch for '{}'", delta.mod_id),
            });
        }
        validate_attestation_record(after)?;
    }
    Ok(())
}

fn validate_revocation_delta(
    delta: &ModSandboxAttestationDeltaRevocationDelta,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    validate_bounded_text("revocation_delta.reason", &delta.reason)?;
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            if delta.before_entry.is_some() || delta.after_entry.is_none() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocation Add delta '{}' requires only after_entry",
                        delta.revocation_key
                    ),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Update => {
            let (Some(before), Some(after)) = (&delta.before_entry, &delta.after_entry) else {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocation Update delta '{}' requires both before_entry and after_entry",
                        delta.revocation_key
                    ),
                });
            };
            if before == after {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocation Update delta '{}' is a no-op",
                        delta.revocation_key
                    ),
                });
            }
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            if delta.before_entry.is_none() || delta.after_entry.is_some() {
                return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                    reason: format!(
                        "revocation Remove delta '{}' requires only before_entry",
                        delta.revocation_key
                    ),
                });
            }
        }
    }
    if let Some(before) = &delta.before_entry {
        validate_revocation_entry(before)?;
        if before.key.canonical_key() != delta.revocation_key {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!(
                    "before_entry canonical key mismatch for '{}'",
                    delta.revocation_key
                ),
            });
        }
    }
    if let Some(after) = &delta.after_entry {
        validate_revocation_entry(after)?;
        if after.key.canonical_key() != delta.revocation_key {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: format!(
                    "after_entry canonical key mismatch for '{}'",
                    delta.revocation_key
                ),
            });
        }
    }
    Ok(())
}

fn validate_preflight_audit(
    audit: &ModSandboxAttestationDeltaPreflightAudit,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    if audit.findings.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
            reason: format!(
                "preflight audit findings {} exceeds max {}",
                audit.findings.len(),
                MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_AUDIT_FINDINGS
            ),
        });
    }
    for finding in &audit.findings {
        if finding.code.trim().is_empty() || finding.target_id.trim().is_empty() {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: String::from(
                    "preflight audit finding code and target_id must be non-empty",
                ),
            });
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

/// 将增量补丁按默认严格安全策略应用到基线快照（零副作用）。
pub fn apply_mod_sandbox_attestation_delta_patch_to_baseline(
    baseline: &ModSandboxAttestationBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
        baseline,
        patch,
        &ModSandboxAttestationDeltaApprovalOptions::default(),
    )
}

/// 将增量补丁按指定审批门禁选项应用到基线快照（非法输入零副作用拒绝）。
pub fn apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
    baseline: &ModSandboxAttestationBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatchSnapshot,
    options: &ModSandboxAttestationDeltaApprovalOptions,
) -> Result<ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    baseline.validate()?;
    patch.validate()?;

    if patch.preflight_audit.status == ModSandboxAttestationDeltaAuditStatus::Blocked {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "patch '{}' preflight audit status is Blocked",
                patch.patch_id
            ),
        });
    }
    if baseline.baseline_id != patch.base_baseline_id {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "baseline_id mismatch: baseline '{}' != patch base '{}'",
                baseline.baseline_id, patch.base_baseline_id
            ),
        });
    }
    if baseline.sequence != patch.base_baseline_sequence {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "baseline sequence mismatch: baseline {} != patch base {}",
                baseline.sequence, patch.base_baseline_sequence
            ),
        });
    }
    if baseline.minimum_trust_tier != patch.base_minimum_trust_tier {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "baseline minimum_trust_tier mismatch: baseline {} != patch base {}",
                baseline.minimum_trust_tier, patch.base_minimum_trust_tier
            ),
        });
    }
    if baseline.baseline_blake3_hex != patch.base_baseline_blake3_hex {
        return Err(
            ModSandboxAttestationDeltaPatchStoreError::BaselineDigestMismatch {
                expected: patch.base_baseline_blake3_hex.clone(),
                actual: baseline.baseline_blake3_hex.clone(),
            },
        );
    }
    if patch.target_baseline_sequence < patch.base_baseline_sequence
        && !options.allow_sequence_regression
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "target baseline sequence {} regresses below {}",
                patch.target_baseline_sequence, patch.base_baseline_sequence
            ),
        });
    }
    if patch.target_minimum_trust_tier < baseline.minimum_trust_tier
        && !options.allow_trust_tier_downgrade
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
            reason: format!(
                "minimum_trust_tier downgrade {} -> {} requires allow_trust_tier_downgrade",
                baseline.minimum_trust_tier, patch.target_minimum_trust_tier
            ),
        });
    }

    let mut next_anchors = baseline.trust_anchors.clone();
    for (anchor_id, delta) in &patch.anchor_deltas {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if next_anchors.contains_key(anchor_id) {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("trust anchor '{anchor_id}' already exists"),
                    });
                }
                let Some(after) = &delta.after_anchor else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("anchor Add '{anchor_id}' missing after_anchor"),
                    });
                };
                next_anchors.insert(anchor_id.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Update => {
                let Some(current) = next_anchors.get(anchor_id) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("trust anchor '{anchor_id}' not found for Update"),
                    });
                };
                let (Some(before), Some(after)) = (&delta.before_anchor, &delta.after_anchor)
                else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("anchor Update '{anchor_id}' missing before/after"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("trust anchor '{anchor_id}' before state mismatch"),
                    });
                }
                enforce_anchor_lock_gate(current, Some(after), options)?;
                if after.trust_tier < current.trust_tier && !options.allow_trust_tier_downgrade {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "trust anchor '{anchor_id}' trust_tier downgrade {} -> {} blocked",
                            current.trust_tier, after.trust_tier
                        ),
                    });
                }
                if after.signature_policy < current.signature_policy
                    && !options.allow_signature_policy_downgrade
                {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "trust anchor '{anchor_id}' signature_policy downgrade {} -> {} blocked",
                            current.signature_policy, after.signature_policy
                        ),
                    });
                }
                next_anchors.insert(anchor_id.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let Some(current) = next_anchors.get(anchor_id) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("trust anchor '{anchor_id}' not found for Remove"),
                    });
                };
                let Some(before) = &delta.before_anchor else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("anchor Remove '{anchor_id}' missing before_anchor"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("trust anchor '{anchor_id}' before state mismatch"),
                    });
                }
                enforce_anchor_lock_gate(current, None, options)?;
                next_anchors.remove(anchor_id);
            }
        }
    }

    let mut next_attestations = baseline.attestations.clone();
    for (mod_id, delta) in &patch.attestation_deltas {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if next_attestations.contains_key(mod_id) {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("attestation '{mod_id}' already exists"),
                    });
                }
                let Some(after) = &delta.after_record else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("attestation Add '{mod_id}' missing after_record"),
                    });
                };
                next_attestations.insert(mod_id.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Update => {
                let Some(current) = next_attestations.get(mod_id) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("attestation '{mod_id}' not found for Update"),
                    });
                };
                let (Some(before), Some(after)) = (&delta.before_record, &delta.after_record)
                else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("attestation Update '{mod_id}' missing before/after"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("attestation '{mod_id}' before state mismatch"),
                    });
                }
                enforce_attestation_lock_gate(current, Some(after), options)?;
                if after.trust_tier < current.trust_tier && !options.allow_trust_tier_downgrade {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "attestation '{mod_id}' trust_tier downgrade {} -> {} blocked",
                            current.trust_tier, after.trust_tier
                        ),
                    });
                }
                if after.signature_policy < current.signature_policy
                    && !options.allow_signature_policy_downgrade
                {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "attestation '{mod_id}' signature_policy downgrade {} -> {} blocked",
                            current.signature_policy, after.signature_policy
                        ),
                    });
                }
                next_attestations.insert(mod_id.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let Some(current) = next_attestations.get(mod_id) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("attestation '{mod_id}' not found for Remove"),
                    });
                };
                let Some(before) = &delta.before_record else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("attestation Remove '{mod_id}' missing before_record"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("attestation '{mod_id}' before state mismatch"),
                    });
                }
                enforce_attestation_lock_gate(current, None, options)?;
                next_attestations.remove(mod_id);
            }
        }
    }

    let mut next_revocations = baseline.revocations.clone();
    for (rev_key, delta) in &patch.revocation_deltas {
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if next_revocations.contains_key(rev_key) {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("revocation '{rev_key}' already exists"),
                    });
                }
                let Some(after) = &delta.after_entry else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("revocation Add '{rev_key}' missing after_entry"),
                    });
                };
                next_revocations.insert(rev_key.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Update => {
                let Some(current) = next_revocations.get(rev_key) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("revocation '{rev_key}' not found for Update"),
                    });
                };
                let (Some(before), Some(after)) = (&delta.before_entry, &delta.after_entry) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("revocation Update '{rev_key}' missing before/after"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("revocation '{rev_key}' before state mismatch"),
                    });
                }
                if after.severity < current.severity {
                    if current.severity.is_high_risk() {
                        if !options.allow_high_risk_revocation_removal {
                            return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                                reason: format!(
                                    "high-risk revocation '{rev_key}' severity downgrade blocked"
                                ),
                            });
                        }
                    } else if !options.allow_revocation_rollback {
                        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                            reason: format!("revocation '{rev_key}' severity downgrade blocked"),
                        });
                    }
                }
                if after.revoked_at_epoch < current.revoked_at_epoch
                    && !options.allow_revocation_rollback
                {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "revocation '{rev_key}' revoked_at_epoch rollback {} -> {} blocked",
                            current.revoked_at_epoch, after.revoked_at_epoch
                        ),
                    });
                }
                next_revocations.insert(rev_key.clone(), after.clone());
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let Some(current) = next_revocations.get(rev_key) else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("revocation '{rev_key}' not found for Remove"),
                    });
                };
                let Some(before) = &delta.before_entry else {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                        reason: format!("revocation Remove '{rev_key}' missing before_entry"),
                    });
                };
                if current != before {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!("revocation '{rev_key}' before state mismatch"),
                    });
                }
                if current.severity.is_high_risk() {
                    if !options.allow_high_risk_revocation_removal {
                        return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                            reason: format!(
                                "high-risk revocation '{rev_key}' removal requires allow_high_risk_revocation_removal"
                            ),
                        });
                    }
                } else if !options.allow_revocation_rollback {
                    return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                        reason: format!(
                            "revocation '{rev_key}' removal requires allow_revocation_rollback"
                        ),
                    });
                }
                next_revocations.remove(rev_key);
            }
        }
    }

    ModSandboxAttestationBaselineSnapshot::new(
        baseline.baseline_id.clone(),
        patch.target_baseline_sequence,
        patch.target_minimum_trust_tier,
        next_anchors,
        next_attestations,
        next_revocations,
    )
}

fn enforce_anchor_lock_gate(
    current: &ModSandboxAttestationDeltaTrustAnchor,
    after: Option<&ModSandboxAttestationDeltaTrustAnchor>,
    options: &ModSandboxAttestationDeltaApprovalOptions,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    match current.lock_policy {
        ModSandboxAttestationDeltaLockPolicy::Unlocked => Ok(()),
        ModSandboxAttestationDeltaLockPolicy::Protected => {
            let allowed = options.allow_protected_mutation
                || options
                    .approved_protected_anchors
                    .contains(&current.anchor_id);
            if !allowed {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "protected trust anchor '{}' mutation requires approval",
                        current.anchor_id
                    ),
                });
            }
            if let Some(next) = after
                && next.lock_policy < current.lock_policy
                && !options.allow_protected_mutation
            {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "protected trust anchor '{}' lock_policy downgrade requires allow_protected_mutation",
                        current.anchor_id
                    ),
                });
            }
            Ok(())
        }
        ModSandboxAttestationDeltaLockPolicy::Immutable => {
            if !options.allow_immutable_mutation {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "immutable trust anchor '{}' mutation requires allow_immutable_mutation",
                        current.anchor_id
                    ),
                });
            }
            Ok(())
        }
    }
}

fn enforce_attestation_lock_gate(
    current: &ModSandboxAttestationDeltaRecord,
    after: Option<&ModSandboxAttestationDeltaRecord>,
    options: &ModSandboxAttestationDeltaApprovalOptions,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    match current.lock_policy {
        ModSandboxAttestationDeltaLockPolicy::Unlocked => Ok(()),
        ModSandboxAttestationDeltaLockPolicy::Protected => {
            let allowed = options.allow_protected_mutation
                || options.approved_protected_mods.contains(&current.mod_id);
            if !allowed {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "protected attestation '{}' mutation requires approval",
                        current.mod_id
                    ),
                });
            }
            if let Some(next) = after
                && next.lock_policy < current.lock_policy
                && !options.allow_protected_mutation
            {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "protected attestation '{}' lock_policy downgrade requires allow_protected_mutation",
                        current.mod_id
                    ),
                });
            }
            Ok(())
        }
        ModSandboxAttestationDeltaLockPolicy::Immutable => {
            if !options.allow_immutable_mutation {
                return Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked {
                    reason: format!(
                        "immutable attestation '{}' mutation requires allow_immutable_mutation",
                        current.mod_id
                    ),
                });
            }
            Ok(())
        }
    }
}

/// 计算任意两版增量补丁快照之间的结构化差异与确定性 `diff_blake3_hex`。
pub fn diff_mod_sandbox_attestation_delta_patch_snapshots(
    from: &ModSandboxAttestationDeltaPatchSnapshot,
    to: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<ModSandboxAttestationDeltaPatchDiff, ModSandboxAttestationDeltaPatchStoreError> {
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

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.update(&from.sequence.to_le_bytes());
    hasher.update(&to.sequence.to_le_bytes());
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_str(&mut hasher, &from.content_blake3_hex);
    hash_str(&mut hasher, &to.content_blake3_hex);
    hasher.update(&[u8::from(minimum_trust_tier_changed)]);
    hasher.update(&(entries.len() as u64).to_le_bytes());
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
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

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

/// 原子持久化存储引擎。
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationDeltaPatchStore {
    root_dir: PathBuf,
    config: ModSandboxAttestationDeltaPatchStoreConfig,
}

impl ModSandboxAttestationDeltaPatchStore {
    /// 使用默认配置打开存储目录。
    pub fn open(
        root_dir: impl AsRef<Path>,
    ) -> Result<Self, ModSandboxAttestationDeltaPatchStoreError> {
        Self::open_with_config(
            root_dir,
            ModSandboxAttestationDeltaPatchStoreConfig::default(),
        )
    }

    /// 使用自定义配置打开并初始化存储目录结构。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: ModSandboxAttestationDeltaPatchStoreConfig,
    ) -> Result<Self, ModSandboxAttestationDeltaPatchStoreError> {
        validate_store_config(&config)?;
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir, config };
        ensure_dir_all(&store.root_dir)?;
        ensure_dir_all(&store.history_dir())?;
        ensure_dir_all(&store.quarantine_dir())?;
        Ok(store)
    }

    /// 返回存储根目录。
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回当前活跃快照文件路径。
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回当前活跃备份文件路径（`.bak`）。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        PathBuf::from(format!(
            "{}{}",
            self.active_path().display(),
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_BACKUP_SUFFIX
        ))
    }

    /// 返回历史环目录。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离目录。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前配置引用。
    #[must_use]
    pub const fn config(&self) -> &ModSandboxAttestationDeltaPatchStoreConfig {
        &self.config
    }

    /// 原子保存补丁快照并写入有界历史环。
    pub fn save_snapshot(
        &self,
        snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
    ) -> Result<ModSandboxAttestationDeltaPatchSaveReport, ModSandboxAttestationDeltaPatchStoreError>
    {
        self.save_snapshot_with_fault(
            snapshot,
            ModSandboxAttestationDeltaPatchFaultInjection::None,
        )
    }

    /// 带故障注入的原子保存（`.tmp` + `sync_all` + `.bak` + 原子替换 + 回读校验）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
        fault: ModSandboxAttestationDeltaPatchFaultInjection,
    ) -> Result<ModSandboxAttestationDeltaPatchSaveReport, ModSandboxAttestationDeltaPatchStoreError>
    {
        snapshot.validate()?;
        let canonical = to_canonical_mod_sandbox_attestation_delta_patch_ron(snapshot)?;
        if canonical.len() > self.config.max_payload_bytes {
            return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
                actual_bytes: canonical.len(),
                max_bytes: self.config.max_payload_bytes,
            });
        }

        let active_path = self.active_path();
        let backup_path = self.active_backup_path();
        let history_path = self.history_file_path(snapshot.sequence, &snapshot.patch_id);

        let had_previous_active = active_path.exists();
        let previous_active_bytes = if had_previous_active {
            Some(read_file_bytes(&active_path)?)
        } else {
            None
        };

        let tmp_file = create_synced_temp_file(&self.root_dir, canonical.as_bytes())?;

        if fault == ModSandboxAttestationDeltaPatchFaultInjection::FailBeforeReplace {
            let tmp_path = tmp_file.path().to_path_buf();
            let _ = tmp_file.close();
            let _ = fs::remove_file(&tmp_path);
            return Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected {
                fault,
                detail: String::from("aborted before replacing active snapshot"),
            });
        }

        if let Some(prev_bytes) = &previous_active_bytes {
            atomic_write_bytes(&self.root_dir, &backup_path, prev_bytes)?;
        }

        if fault == ModSandboxAttestationDeltaPatchFaultInjection::FailDuringReplaceRollback {
            let tmp_path = tmp_file.path().to_path_buf();
            let _ = tmp_file.close();
            let _ = fs::remove_file(&tmp_path);
            if let Some(prev_bytes) = &previous_active_bytes {
                atomic_write_bytes(&self.root_dir, &active_path, prev_bytes)?;
            }
            return Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected {
                fault,
                detail: String::from("rolled back active snapshot during replace failure"),
            });
        }

        if fault == ModSandboxAttestationDeltaPatchFaultInjection::SimulateHalfWriteCrash {
            let tmp_path = tmp_file.path().to_path_buf();
            let _ = tmp_file.close();
            let _ = fs::remove_file(&tmp_path);
            let cut = (canonical.len() / 2).max(1);
            fs::write(&active_path, &canonical.as_bytes()[..cut]).map_err(|source| {
                ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "simulate half-write crash",
                    path: active_path.clone(),
                    source,
                }
            })?;
            return Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected {
                fault,
                detail: String::from("simulated truncated half-write crash on active snapshot"),
            });
        }

        persist_temp_file_atomic(tmp_file, &active_path)?;
        atomic_write_bytes(&self.history_dir(), &history_path, canonical.as_bytes())?;

        let readback = self.load_snapshot_from_path(&active_path)?;
        if &readback != snapshot {
            return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidSnapshot {
                reason: String::from("readback verification mismatch after atomic save"),
            });
        }

        let pruned_history_count = self.prune_history()?;

        Ok(ModSandboxAttestationDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            sequence: snapshot.sequence,
            active_path,
            backup_path,
            history_path,
            bytes_written: canonical.len(),
            pruned_history_count,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        })
    }

    /// 严格读取当前活跃补丁快照（不做回退自愈）。
    pub fn load_active(
        &self,
    ) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        let path = self.active_path();
        if !path.exists() {
            return Err(ModSandboxAttestationDeltaPatchStoreError::ActiveSnapshotNotFound { path });
        }
        self.load_snapshot_from_path(&path)
    }

    /// 安全加载活跃补丁快照：若主文件损坏则自动隔离并按 `.bak` -> `history` 级联自愈。
    pub fn load_active_safe(
        &self,
    ) -> Result<
        ModSandboxAttestationDeltaPatchSafeLoadOutcome,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let active_path = self.active_path();
        if active_path.exists()
            && let Ok(snapshot) = self.load_snapshot_from_path(&active_path)
        {
            return Ok(ModSandboxAttestationDeltaPatchSafeLoadOutcome {
                snapshot,
                source: ModSandboxAttestationDeltaPatchRecoverySource::Active,
                quarantined_files: Vec::new(),
            });
        }

        let report = self.recover()?;
        match (report.recovered_snapshot, report.source) {
            (Some(snapshot), Some(source)) => Ok(ModSandboxAttestationDeltaPatchSafeLoadOutcome {
                snapshot,
                source,
                quarantined_files: report.quarantined_files,
            }),
            _ => Err(
                ModSandboxAttestationDeltaPatchStoreError::RecoveryExhausted {
                    reason: String::from(
                        "no valid snapshot available in active, backup, or history",
                    ),
                },
            ),
        }
    }

    /// 严格仅从 `.bak` 备份恢复活跃快照（禁止静默回退到历史环）。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<
        ModSandboxAttestationDeltaPatchRecoveryReport,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let backup_path = self.active_backup_path();
        if !backup_path.exists() {
            return Err(
                ModSandboxAttestationDeltaPatchStoreError::BackupUnavailable {
                    path: backup_path,
                    reason: String::from("backup file does not exist"),
                },
            );
        }

        let snapshot = self.load_snapshot_from_path(&backup_path).map_err(|err| {
            ModSandboxAttestationDeltaPatchStoreError::BackupUnavailable {
                path: backup_path.clone(),
                reason: err.to_string(),
            }
        })?;

        let mut quarantined_files = Vec::new();
        let active_path = self.active_path();
        if active_path.exists()
            && let Err(err) = self.load_snapshot_from_path(&active_path)
            && let Some(rec) = self.quarantine_corrupt_file(&active_path, &err.to_string())?
        {
            quarantined_files.push(rec);
        }

        let canonical = to_canonical_mod_sandbox_attestation_delta_patch_ron(&snapshot)?;
        atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
        let cleaned_temp_files = self.cleanup_stale_temps()?;
        let pruned_quarantine_count = self.prune_quarantine()?;

        Ok(ModSandboxAttestationDeltaPatchRecoveryReport {
            recovered_snapshot: Some(snapshot),
            source: Some(ModSandboxAttestationDeltaPatchRecoverySource::Backup),
            cleaned_temp_files,
            quarantined_files,
            pruned_quarantine_count,
        })
    }

    /// 全量多级隔离自愈恢复：`active` -> `.bak` -> `history`（最新有效序号）。
    pub fn recover(
        &self,
    ) -> Result<
        ModSandboxAttestationDeltaPatchRecoveryReport,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let cleaned_temp_files = self.cleanup_stale_temps()?;
        let mut quarantined_files = Vec::new();

        let active_path = self.active_path();
        if active_path.exists() {
            match self.load_snapshot_from_path(&active_path) {
                Ok(snapshot) => {
                    let pruned_quarantine_count = self.prune_quarantine()?;
                    return Ok(ModSandboxAttestationDeltaPatchRecoveryReport {
                        recovered_snapshot: Some(snapshot),
                        source: Some(ModSandboxAttestationDeltaPatchRecoverySource::Active),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_count,
                    });
                }
                Err(err) => {
                    if let Some(rec) =
                        self.quarantine_corrupt_file(&active_path, &err.to_string())?
                    {
                        quarantined_files.push(rec);
                    }
                }
            }
        }

        let backup_path = self.active_backup_path();
        if backup_path.exists() {
            match self.load_snapshot_from_path(&backup_path) {
                Ok(snapshot) => {
                    let canonical =
                        to_canonical_mod_sandbox_attestation_delta_patch_ron(&snapshot)?;
                    atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
                    let pruned_quarantine_count = self.prune_quarantine()?;
                    return Ok(ModSandboxAttestationDeltaPatchRecoveryReport {
                        recovered_snapshot: Some(snapshot),
                        source: Some(ModSandboxAttestationDeltaPatchRecoverySource::Backup),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_count,
                    });
                }
                Err(err) => {
                    if let Some(rec) =
                        self.quarantine_corrupt_file(&backup_path, &err.to_string())?
                    {
                        quarantined_files.push(rec);
                    }
                }
            }
        }

        let mut valid_history: Vec<(u64, ModSandboxAttestationDeltaPatchSnapshot)> = Vec::new();
        for path in self.collect_history_paths()? {
            match self.load_snapshot_from_path(&path) {
                Ok(snapshot) => valid_history.push((snapshot.sequence, snapshot)),
                Err(err) => {
                    if let Some(rec) = self.quarantine_corrupt_file(&path, &err.to_string())? {
                        quarantined_files.push(rec);
                    }
                }
            }
        }
        valid_history.sort_by_key(|(seq, _)| *seq);

        if let Some((_, latest)) = valid_history.pop() {
            let canonical = to_canonical_mod_sandbox_attestation_delta_patch_ron(&latest)?;
            atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
            let pruned_quarantine_count = self.prune_quarantine()?;
            return Ok(ModSandboxAttestationDeltaPatchRecoveryReport {
                recovered_snapshot: Some(latest),
                source: Some(ModSandboxAttestationDeltaPatchRecoverySource::History),
                cleaned_temp_files,
                quarantined_files,
                pruned_quarantine_count,
            });
        }

        let pruned_quarantine_count = self.prune_quarantine()?;
        Ok(ModSandboxAttestationDeltaPatchRecoveryReport {
            recovered_snapshot: None,
            source: None,
            cleaned_temp_files,
            quarantined_files,
            pruned_quarantine_count,
        })
    }

    /// 列出历史环中所有有效快照摘要（按 `sequence` 升序）。
    pub fn list_history(
        &self,
    ) -> Result<
        Vec<ModSandboxAttestationDeltaPatchSummary>,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let mut summaries = Vec::new();
        for path in self.collect_history_paths()? {
            if let Ok(snapshot) = self.load_snapshot_from_path(&path) {
                summaries.push(snapshot.summary());
            }
        }
        summaries.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        });
        Ok(summaries)
    }

    /// 按序号加载历史环快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        for path in self.collect_history_paths()? {
            if let Ok(snapshot) = self.load_snapshot_from_path(&path)
                && snapshot.sequence == sequence
            {
                return Ok(snapshot);
            }
        }
        Err(ModSandboxAttestationDeltaPatchStoreError::HistorySequenceNotFound { sequence })
    }

    /// 按 `patch_id` 加载历史环快照。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        validate_mod_sandbox_attestation_delta_patch_id(patch_id)?;
        for path in self.collect_history_paths()? {
            if let Ok(snapshot) = self.load_snapshot_from_path(&path)
                && snapshot.patch_id == patch_id
            {
                return Ok(snapshot);
            }
        }
        Err(ModSandboxAttestationDeltaPatchStoreError::PatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 按序号精确回滚活跃快照。
    pub fn rollback_to_sequence(
        &self,
        sequence: u64,
    ) -> Result<
        ModSandboxAttestationDeltaPatchRollbackReport,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let target = self.load_history_sequence(sequence)?;
        self.apply_rollback_target(&target)
    }

    /// 按 `patch_id` 精确回滚活跃快照。
    pub fn rollback_to_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<
        ModSandboxAttestationDeltaPatchRollbackReport,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let target = self.load_by_patch_id(patch_id)?;
        self.apply_rollback_target(&target)
    }

    /// 计算历史环中任意两版序号快照之间的结构化差异。
    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModSandboxAttestationDeltaPatchDiff, ModSandboxAttestationDeltaPatchStoreError>
    {
        let from = self.load_history_sequence(from_sequence)?;
        let to = self.load_history_sequence(to_sequence)?;
        diff_mod_sandbox_attestation_delta_patch_snapshots(&from, &to)
    }

    /// 使用默认严格门禁将当前活跃补丁应用到基线快照。
    pub fn apply_active_to_baseline_snapshot(
        &self,
        baseline: &ModSandboxAttestationBaselineSnapshot,
    ) -> Result<ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        let active = self.load_active()?;
        apply_mod_sandbox_attestation_delta_patch_to_baseline(baseline, &active)
    }

    /// 使用指定审批门禁选项将当前活跃补丁应用到基线快照。
    pub fn apply_active_to_baseline_snapshot_with_options(
        &self,
        baseline: &ModSandboxAttestationBaselineSnapshot,
        options: &ModSandboxAttestationDeltaApprovalOptions,
    ) -> Result<ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        let active = self.load_active()?;
        apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            baseline, &active, options,
        )
    }

    fn apply_rollback_target(
        &self,
        target: &ModSandboxAttestationDeltaPatchSnapshot,
    ) -> Result<
        ModSandboxAttestationDeltaPatchRollbackReport,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        let previous = self.load_active().ok();
        let active_path = self.active_path();
        if active_path.exists() {
            let prev_bytes = read_file_bytes(&active_path)?;
            atomic_write_bytes(&self.root_dir, &self.active_backup_path(), &prev_bytes)?;
        }
        let canonical = to_canonical_mod_sandbox_attestation_delta_patch_ron(target)?;
        atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
        Ok(ModSandboxAttestationDeltaPatchRollbackReport {
            target_patch_id: target.patch_id.clone(),
            target_sequence: target.sequence,
            previous_patch_id: previous.as_ref().map(|s| s.patch_id.clone()),
            previous_sequence: previous.map(|s| s.sequence),
            content_blake3_hex: target.content_blake3_hex.clone(),
        })
    }

    fn history_file_path(&self, sequence: u64, patch_id: &str) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}_{patch_id}.{}",
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION
        ))
    }

    fn collect_history_paths(
        &self,
    ) -> Result<Vec<PathBuf>, ModSandboxAttestationDeltaPatchStoreError> {
        let dir = self.history_dir();
        let mut paths = Vec::new();
        let entries =
            fs::read_dir(&dir).map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
                operation: "read history directory",
                path: dir.clone(),
                source,
            })?;
        for entry_res in entries {
            let entry =
                entry_res.map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "iterate history directory",
                    path: dir.clone(),
                    source,
                })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == MOD_SANDBOX_ATTESTATION_DELTA_PATCH_FILE_EXTENSION)
            {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn load_snapshot_from_path(
        &self,
        path: &Path,
    ) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError>
    {
        let bytes = read_file_bytes(path)?;
        if bytes.len() > self.config.max_payload_bytes {
            return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: self.config.max_payload_bytes,
            });
        }
        let snapshot = parse_mod_sandbox_attestation_delta_patch_ron_bytes(&bytes)?;
        if self.config.strict_verify_on_load {
            snapshot.validate()?;
        }
        Ok(snapshot)
    }

    fn prune_history(&self) -> Result<usize, ModSandboxAttestationDeltaPatchStoreError> {
        let mut entries: Vec<(u64, PathBuf)> = Vec::new();
        for path in self.collect_history_paths()? {
            let seq = self
                .load_snapshot_from_path(&path)
                .map(|s| s.sequence)
                .unwrap_or(0);
            entries.push((seq, path));
        }
        if entries.len() <= self.config.max_history {
            return Ok(0);
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let remove_count = entries.len() - self.config.max_history;
        for (_, path) in entries.into_iter().take(remove_count) {
            fs::remove_file(&path).map_err(|source| {
                ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "prune history snapshot",
                    path,
                    source,
                }
            })?;
        }
        Ok(remove_count)
    }

    fn quarantine_corrupt_file(
        &self,
        corrupt_path: &Path,
        reason: &str,
    ) -> Result<
        Option<ModSandboxAttestationDeltaPatchQuarantineRecord>,
        ModSandboxAttestationDeltaPatchStoreError,
    > {
        if !corrupt_path.exists() {
            return Ok(None);
        }
        let bytes = read_file_bytes(corrupt_path)?;
        let digest = encode_hex(blake3::hash(&bytes).as_bytes());
        let short_digest = &digest[..16];
        let base_name = corrupt_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let existing_count = self.collect_quarantine_paths()?.len();
        let target_name = format!(
            "q_{existing_count:06}_{base_name}_{short_digest}{}",
            MOD_SANDBOX_ATTESTATION_DELTA_PATCH_QUARANTINE_SUFFIX
        );
        let quarantined_path = self.quarantine_dir().join(target_name);
        fs::rename(corrupt_path, &quarantined_path).map_err(|source| {
            ModSandboxAttestationDeltaPatchStoreError::Io {
                operation: "quarantine corrupt file",
                path: corrupt_path.to_path_buf(),
                source,
            }
        })?;
        Ok(Some(ModSandboxAttestationDeltaPatchQuarantineRecord {
            original_path: corrupt_path.to_path_buf(),
            quarantined_path,
            reason: reason.to_owned(),
        }))
    }

    fn collect_quarantine_paths(
        &self,
    ) -> Result<Vec<PathBuf>, ModSandboxAttestationDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        let mut paths = Vec::new();
        let entries =
            fs::read_dir(&dir).map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
                operation: "read quarantine directory",
                path: dir.clone(),
                source,
            })?;
        for entry_res in entries {
            let entry =
                entry_res.map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "iterate quarantine directory",
                    path: dir.clone(),
                    source,
                })?;
            let path = entry.path();
            if path.is_file() {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn prune_quarantine(&self) -> Result<usize, ModSandboxAttestationDeltaPatchStoreError> {
        let paths = self.collect_quarantine_paths()?;
        if paths.len() <= self.config.max_quarantine {
            return Ok(0);
        }
        let remove_count = paths.len() - self.config.max_quarantine;
        for path in paths.into_iter().take(remove_count) {
            fs::remove_file(&path).map_err(|source| {
                ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "prune quarantine file",
                    path,
                    source,
                }
            })?;
        }
        Ok(remove_count)
    }

    fn cleanup_stale_temps(&self) -> Result<usize, ModSandboxAttestationDeltaPatchStoreError> {
        let mut cleaned = 0usize;
        for dir in [self.root_dir.clone(), self.history_dir()] {
            let entries = fs::read_dir(&dir).map_err(|source| {
                ModSandboxAttestationDeltaPatchStoreError::Io {
                    operation: "scan stale temp files",
                    path: dir.clone(),
                    source,
                }
            })?;
            for entry_res in entries {
                let entry =
                    entry_res.map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
                        operation: "iterate directory for stale temps",
                        path: dir.clone(),
                        source,
                    })?;
                let path = entry.path();
                if path.is_file()
                    && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.ends_with(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX)
                    })
                {
                    fs::remove_file(&path).map_err(|source| {
                        ModSandboxAttestationDeltaPatchStoreError::Io {
                            operation: "remove stale temp file",
                            path,
                            source,
                        }
                    })?;
                    cleaned += 1;
                }
            }
        }
        Ok(cleaned)
    }
}

fn validate_store_config(
    config: &ModSandboxAttestationDeltaPatchStoreConfig,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    if config.max_history == 0
        || config.max_history > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_history {} must be in 1..={}",
                config.max_history, MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_HISTORY_LIMIT
            ),
        });
    }
    if config.max_quarantine == 0
        || config.max_quarantine > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_quarantine {} must be in 1..={}",
                config.max_quarantine, MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_QUARANTINE_LIMIT
            ),
        });
    }
    if config.max_payload_bytes < 1024
        || config.max_payload_bytes > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES
    {
        return Err(ModSandboxAttestationDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_payload_bytes {} must be in 1024..={}",
                config.max_payload_bytes, MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES
            ),
        });
    }
    Ok(())
}

fn ensure_dir_all(dir: &Path) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    fs::create_dir_all(dir).map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
        operation: "create directory",
        path: dir.to_path_buf(),
        source,
    })
}

fn read_file_bytes(path: &Path) -> Result<Vec<u8>, ModSandboxAttestationDeltaPatchStoreError> {
    fs::read(path).map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
        operation: "read file",
        path: path.to_path_buf(),
        source,
    })
}

fn create_synced_temp_file(
    dir: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModSandboxAttestationDeltaPatchStoreError> {
    let mut tmp = Builder::new()
        .prefix(".mod_attestation_delta_")
        .suffix(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(dir)
        .map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
            operation: "create temp file",
            path: dir.to_path_buf(),
            source,
        })?;
    tmp.write_all(bytes)
        .map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
            operation: "write temp file",
            path: tmp.path().to_path_buf(),
            source,
        })?;
    tmp.as_file()
        .sync_all()
        .map_err(|source| ModSandboxAttestationDeltaPatchStoreError::Io {
            operation: "sync temp file",
            path: tmp.path().to_path_buf(),
            source,
        })?;
    Ok(tmp)
}

fn persist_temp_file_atomic(
    tmp: NamedTempFile,
    target: &Path,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    tmp.persist(target)
        .map_err(|err| ModSandboxAttestationDeltaPatchStoreError::Io {
            operation: "atomic replace target file",
            path: target.to_path_buf(),
            source: err.error,
        })?;
    Ok(())
}

fn atomic_write_bytes(
    dir: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    let tmp = create_synced_temp_file(dir, bytes)?;
    persist_temp_file_atomic(tmp, target)
}

/// 序列化为规范 LF 换行 RON 文本。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_ron(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<String, ModSandboxAttestationDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_sandbox_attestation_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 序列化为规范 LF 换行 RON 文本并复用输出缓冲。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_ron_into(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModSandboxAttestationDeltaPatchStoreError::RonCodec {
                reason: err.to_string(),
            }
        })?;
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 从 RON 字符串解析补丁快照（CRLF 容错、深度限制、未知字段拒绝、双层摘要校验）。
pub fn parse_mod_sandbox_attestation_delta_patch_ron_str(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    if input.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = normalize_crlf_to_lf(input);
    validate_ron_text_safety(
        &normalized,
        "mod_sandbox_attestation_delta_patch.ron",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(
        |err: PersistError| ModSandboxAttestationDeltaPatchStoreError::RonCodec {
            reason: err.to_string(),
        },
    )?;
    let snapshot: ModSandboxAttestationDeltaPatchSnapshot =
        ron::from_str(&normalized).map_err(|err| {
            ModSandboxAttestationDeltaPatchStoreError::RonCodec {
                reason: err.to_string(),
            }
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 RON UTF-8 字节解析补丁快照。
pub fn parse_mod_sandbox_attestation_delta_patch_ron_bytes(
    bytes: &[u8],
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    if bytes.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: bytes.len(),
            max_bytes: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModSandboxAttestationDeltaPatchStoreError::RonCodec {
            reason: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_mod_sandbox_attestation_delta_patch_ron_str(text)
}

/// 序列化为手写确定性 LF JSON 字符串（零 `serde_json` 依赖）。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_json(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
) -> Result<String, ModSandboxAttestationDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_sandbox_attestation_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 序列化为手写确定性 LF JSON 并复用输出缓冲。
pub fn to_canonical_mod_sandbox_attestation_delta_patch_json_into(
    snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    Ok(())
}

/// 从确定性 JSON 字符串解析补丁快照（严格拒绝未知字段、浮点数与重复键）。
pub fn parse_mod_sandbox_attestation_delta_patch_json_str(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    if input.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = normalize_crlf_to_lf(input);
    let mut parser = StrictJsonParser::new(&normalized);
    let value = parser.parse_value(0)?;
    parser.expect_eof()?;
    let snapshot = decode_snapshot_from_json(&value)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从确定性 JSON UTF-8 字节解析补丁快照。
pub fn parse_mod_sandbox_attestation_delta_patch_json_bytes(
    bytes: &[u8],
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    if bytes.len() > MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: bytes.len(),
            max_bytes: MOD_SANDBOX_ATTESTATION_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModSandboxAttestationDeltaPatchStoreError::JsonCodec {
            reason: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_mod_sandbox_attestation_delta_patch_json_str(text)
}

fn normalize_crlf_to_lf(input: &str) -> String {
    if input.contains('\r') {
        input.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        input.to_owned()
    }
}

// ============================================================================
// Deterministic BLAKE3 Hashing Helpers
// ============================================================================

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_trust_anchor(hasher: &mut blake3::Hasher, a: &ModSandboxAttestationDeltaTrustAnchor) {
    hash_str(hasher, &a.anchor_id);
    hash_str(hasher, &a.issuer_id);
    hash_str(hasher, &a.public_key_digest_blake3_hex);
    hash_str(hasher, a.trust_tier.as_str());
    hash_str(hasher, a.signature_policy.as_str());
    hasher.update(&[a.max_chain_depth]);
    hash_str(hasher, a.lock_policy.as_str());
    hasher.update(&(a.allowed_mod_prefixes.len() as u64).to_le_bytes());
    for prefix in &a.allowed_mod_prefixes {
        hash_str(hasher, prefix);
    }
    hash_str(hasher, &a.notes);
}

fn hash_attestation_record(hasher: &mut blake3::Hasher, r: &ModSandboxAttestationDeltaRecord) {
    hash_str(hasher, &r.mod_id);
    hash_str(hasher, &r.issuer_id);
    hash_str(hasher, &r.anchor_id);
    hash_str(hasher, &r.attestation_digest_blake3_hex);
    hash_str(hasher, &r.package_digest_blake3_hex);
    hash_str(hasher, &r.policy_digest_blake3_hex);
    hasher.update(&r.issued_epoch.to_le_bytes());
    hasher.update(&r.valid_until_epoch.to_le_bytes());
    hash_str(hasher, r.trust_tier.as_str());
    hash_str(hasher, r.signature_policy.as_str());
    hash_str(hasher, r.lock_policy.as_str());
    hash_str(hasher, &r.notes);
}

fn hash_revocation_entry(
    hasher: &mut blake3::Hasher,
    e: &ModSandboxAttestationDeltaRevocationEntry,
) {
    hash_str(hasher, e.key.kind.as_str());
    hash_str(hasher, &e.key.target);
    hash_str(hasher, e.severity.as_str());
    hasher.update(&e.revoked_at_epoch.to_le_bytes());
    hash_str(hasher, &e.reason);
}

fn hash_anchor_delta(hasher: &mut blake3::Hasher, d: &ModSandboxAttestationDeltaTrustAnchorDelta) {
    hash_str(hasher, &d.anchor_id);
    hash_str(hasher, d.op.as_str());
    match &d.before_anchor {
        Some(a) => {
            hasher.update(&[1]);
            hash_trust_anchor(hasher, a);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &d.after_anchor {
        Some(a) => {
            hasher.update(&[1]);
            hash_trust_anchor(hasher, a);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_record_delta(hasher: &mut blake3::Hasher, d: &ModSandboxAttestationDeltaRecordDelta) {
    hash_str(hasher, &d.mod_id);
    hash_str(hasher, d.op.as_str());
    match &d.before_record {
        Some(r) => {
            hasher.update(&[1]);
            hash_attestation_record(hasher, r);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &d.after_record {
        Some(r) => {
            hasher.update(&[1]);
            hash_attestation_record(hasher, r);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_revocation_delta(
    hasher: &mut blake3::Hasher,
    d: &ModSandboxAttestationDeltaRevocationDelta,
) {
    hash_str(hasher, &d.revocation_key);
    hash_str(hasher, d.op.as_str());
    match &d.before_entry {
        Some(e) => {
            hasher.update(&[1]);
            hash_revocation_entry(hasher, e);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &d.after_entry {
        Some(e) => {
            hasher.update(&[1]);
            hash_revocation_entry(hasher, e);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &ModSandboxAttestationDeltaPatchStats) {
    hasher.update(&s.anchors_added.to_le_bytes());
    hasher.update(&s.anchors_updated.to_le_bytes());
    hasher.update(&s.anchors_removed.to_le_bytes());
    hasher.update(&s.attestations_added.to_le_bytes());
    hasher.update(&s.attestations_updated.to_le_bytes());
    hasher.update(&s.attestations_removed.to_le_bytes());
    hasher.update(&s.revocations_added.to_le_bytes());
    hasher.update(&s.revocations_updated.to_le_bytes());
    hasher.update(&s.revocations_removed.to_le_bytes());
    hasher.update(&s.total_deltas.to_le_bytes());
}

fn hash_preflight_audit(hasher: &mut blake3::Hasher, a: &ModSandboxAttestationDeltaPreflightAudit) {
    hash_str(hasher, a.status.as_str());
    hasher.update(&a.protected_anchors_touched.to_le_bytes());
    hasher.update(&a.protected_attestations_touched.to_le_bytes());
    hasher.update(&a.immutable_items_touched.to_le_bytes());
    hasher.update(&a.trust_tier_downgrades.to_le_bytes());
    hasher.update(&a.signature_policy_downgrades.to_le_bytes());
    hasher.update(&a.revocation_rollbacks.to_le_bytes());
    hasher.update(&a.high_risk_revocation_removals.to_le_bytes());
    hasher.update(&(a.findings.len() as u64).to_le_bytes());
    for finding in &a.findings {
        hash_str(hasher, &finding.code);
        hash_str(hasher, &finding.target_id);
        hasher.update(&[u8::from(finding.blocking)]);
        hash_str(hasher, &finding.message);
    }
}

// ============================================================================
// Handwritten Deterministic JSON Serializer (Zero serde_json Dependency)
// ============================================================================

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

fn write_snapshot_json(s: &ModSandboxAttestationDeltaPatchSnapshot, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", s.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(out, &s.patch_id);
    out.push_str(",\"sequence\":");
    let _ = write!(out, "{}", s.sequence);
    out.push_str(",\"logical_timestamp_ticks\":");
    let _ = write!(out, "{}", s.logical_timestamp_ticks);
    out.push_str(",\"base_baseline_id\":");
    write_json_str(out, &s.base_baseline_id);
    out.push_str(",\"base_baseline_sequence\":");
    let _ = write!(out, "{}", s.base_baseline_sequence);
    out.push_str(",\"base_baseline_blake3_hex\":");
    write_json_str(out, &s.base_baseline_blake3_hex);
    out.push_str(",\"base_minimum_trust_tier\":");
    write_json_str(out, s.base_minimum_trust_tier.as_str());
    out.push_str(",\"target_baseline_sequence\":");
    let _ = write!(out, "{}", s.target_baseline_sequence);
    out.push_str(",\"target_minimum_trust_tier\":");
    write_json_str(out, s.target_minimum_trust_tier.as_str());

    out.push_str(",\"anchor_deltas\":{");
    for (idx, (k, v)) in s.anchor_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        write_anchor_delta_json(v, out);
    }
    out.push('}');

    out.push_str(",\"attestation_deltas\":{");
    for (idx, (k, v)) in s.attestation_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        write_record_delta_json(v, out);
    }
    out.push('}');

    out.push_str(",\"revocation_deltas\":{");
    for (idx, (k, v)) in s.revocation_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push(':');
        write_revocation_delta_json(v, out);
    }
    out.push('}');

    out.push_str(",\"stats\":");
    write_stats_json(&s.stats, out);
    out.push_str(",\"preflight_audit\":");
    write_preflight_audit_json(&s.preflight_audit, out);
    out.push_str(",\"notes\":");
    write_json_str(out, &s.notes);
    out.push_str(",\"payload_blake3_hex\":");
    write_json_str(out, &s.payload_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(out, &s.content_blake3_hex);
    out.push('}');
}

fn write_trust_anchor_json(a: &ModSandboxAttestationDeltaTrustAnchor, out: &mut String) {
    out.push('{');
    out.push_str("\"anchor_id\":");
    write_json_str(out, &a.anchor_id);
    out.push_str(",\"issuer_id\":");
    write_json_str(out, &a.issuer_id);
    out.push_str(",\"public_key_digest_blake3_hex\":");
    write_json_str(out, &a.public_key_digest_blake3_hex);
    out.push_str(",\"trust_tier\":");
    write_json_str(out, a.trust_tier.as_str());
    out.push_str(",\"signature_policy\":");
    write_json_str(out, a.signature_policy.as_str());
    out.push_str(",\"max_chain_depth\":");
    let _ = write!(out, "{}", a.max_chain_depth);
    out.push_str(",\"lock_policy\":");
    write_json_str(out, a.lock_policy.as_str());
    out.push_str(",\"allowed_mod_prefixes\":[");
    for (idx, prefix) in a.allowed_mod_prefixes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, prefix);
    }
    out.push_str("],\"notes\":");
    write_json_str(out, &a.notes);
    out.push('}');
}

fn write_attestation_record_json(r: &ModSandboxAttestationDeltaRecord, out: &mut String) {
    out.push('{');
    out.push_str("\"mod_id\":");
    write_json_str(out, &r.mod_id);
    out.push_str(",\"issuer_id\":");
    write_json_str(out, &r.issuer_id);
    out.push_str(",\"anchor_id\":");
    write_json_str(out, &r.anchor_id);
    out.push_str(",\"attestation_digest_blake3_hex\":");
    write_json_str(out, &r.attestation_digest_blake3_hex);
    out.push_str(",\"package_digest_blake3_hex\":");
    write_json_str(out, &r.package_digest_blake3_hex);
    out.push_str(",\"policy_digest_blake3_hex\":");
    write_json_str(out, &r.policy_digest_blake3_hex);
    out.push_str(",\"issued_epoch\":");
    let _ = write!(out, "{}", r.issued_epoch);
    out.push_str(",\"valid_until_epoch\":");
    let _ = write!(out, "{}", r.valid_until_epoch);
    out.push_str(",\"trust_tier\":");
    write_json_str(out, r.trust_tier.as_str());
    out.push_str(",\"signature_policy\":");
    write_json_str(out, r.signature_policy.as_str());
    out.push_str(",\"lock_policy\":");
    write_json_str(out, r.lock_policy.as_str());
    out.push_str(",\"notes\":");
    write_json_str(out, &r.notes);
    out.push('}');
}

fn write_revocation_entry_json(e: &ModSandboxAttestationDeltaRevocationEntry, out: &mut String) {
    out.push('{');
    out.push_str("\"key\":{\"kind\":");
    write_json_str(out, e.key.kind.as_str());
    out.push_str(",\"target\":");
    write_json_str(out, &e.key.target);
    out.push_str("},\"severity\":");
    write_json_str(out, e.severity.as_str());
    out.push_str(",\"revoked_at_epoch\":");
    let _ = write!(out, "{}", e.revoked_at_epoch);
    out.push_str(",\"reason\":");
    write_json_str(out, &e.reason);
    out.push('}');
}

fn write_anchor_delta_json(d: &ModSandboxAttestationDeltaTrustAnchorDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"anchor_id\":");
    write_json_str(out, &d.anchor_id);
    out.push_str(",\"op\":");
    write_json_str(out, d.op.as_str());
    out.push_str(",\"before_anchor\":");
    match &d.before_anchor {
        Some(a) => write_trust_anchor_json(a, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after_anchor\":");
    match &d.after_anchor {
        Some(a) => write_trust_anchor_json(a, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"reason\":");
    write_json_str(out, &d.reason);
    out.push('}');
}

fn write_record_delta_json(d: &ModSandboxAttestationDeltaRecordDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"mod_id\":");
    write_json_str(out, &d.mod_id);
    out.push_str(",\"op\":");
    write_json_str(out, d.op.as_str());
    out.push_str(",\"before_record\":");
    match &d.before_record {
        Some(r) => write_attestation_record_json(r, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after_record\":");
    match &d.after_record {
        Some(r) => write_attestation_record_json(r, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"reason\":");
    write_json_str(out, &d.reason);
    out.push('}');
}

fn write_revocation_delta_json(d: &ModSandboxAttestationDeltaRevocationDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"revocation_key\":");
    write_json_str(out, &d.revocation_key);
    out.push_str(",\"op\":");
    write_json_str(out, d.op.as_str());
    out.push_str(",\"before_entry\":");
    match &d.before_entry {
        Some(e) => write_revocation_entry_json(e, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after_entry\":");
    match &d.after_entry {
        Some(e) => write_revocation_entry_json(e, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"reason\":");
    write_json_str(out, &d.reason);
    out.push('}');
}

fn write_stats_json(s: &ModSandboxAttestationDeltaPatchStats, out: &mut String) {
    let _ = write!(
        out,
        "{{\"anchors_added\":{},\"anchors_updated\":{},\"anchors_removed\":{},\"attestations_added\":{},\"attestations_updated\":{},\"attestations_removed\":{},\"revocations_added\":{},\"revocations_updated\":{},\"revocations_removed\":{},\"total_deltas\":{}}}",
        s.anchors_added,
        s.anchors_updated,
        s.anchors_removed,
        s.attestations_added,
        s.attestations_updated,
        s.attestations_removed,
        s.revocations_added,
        s.revocations_updated,
        s.revocations_removed,
        s.total_deltas,
    );
}

fn write_preflight_audit_json(a: &ModSandboxAttestationDeltaPreflightAudit, out: &mut String) {
    out.push('{');
    out.push_str("\"status\":");
    write_json_str(out, a.status.as_str());
    let _ = write!(
        out,
        ",\"protected_anchors_touched\":{},\"protected_attestations_touched\":{},\"immutable_items_touched\":{},\"trust_tier_downgrades\":{},\"signature_policy_downgrades\":{},\"revocation_rollbacks\":{},\"high_risk_revocation_removals\":{},\"findings\":[",
        a.protected_anchors_touched,
        a.protected_attestations_touched,
        a.immutable_items_touched,
        a.trust_tier_downgrades,
        a.signature_policy_downgrades,
        a.revocation_rollbacks,
        a.high_risk_revocation_removals,
    );
    for (idx, f) in a.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"code\":");
        write_json_str(out, &f.code);
        out.push_str(",\"target_id\":");
        write_json_str(out, &f.target_id);
        let _ = write!(out, ",\"blocking\":{},\"message\":", f.blocking);
        write_json_str(out, &f.message);
        out.push('}');
    }
    out.push_str("]}");
}

// ============================================================================
// Handwritten Strict JSON Parser (Rejects Unknown Fields, Floats, Duplicate Keys)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> ModSandboxAttestationDeltaPatchStoreError {
        ModSandboxAttestationDeltaPatchStoreError::JsonCodec {
            reason: format!("at byte {}: {}", self.pos, msg.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\t' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters"));
        }
        Ok(())
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, ModSandboxAttestationDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b't') => {
                self.consume_literal(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.consume_literal(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.consume_literal(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-') => Err(self.err("negative numbers are not allowed")),
            Some(b) if b.is_ascii_digit() => Ok(JsonVal::U64(self.parse_u64()?)),
            Some(other) => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
            None => Err(self.err("unexpected EOF")),
        }
    }

    fn consume_literal(
        &mut self,
        lit: &[u8],
    ) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModSandboxAttestationDeltaPatchStoreError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if let Some(b) = self.peek()
            && matches!(b, b'.' | b'e' | b'E')
        {
            return Err(self.err("floating-point numbers are strictly forbidden"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(self.err("leading zeros are not allowed in JSON integer"));
        }
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 integer '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\u escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| self.err("invalid \\u escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            self.pos += 4;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("unsupported escape sequence")),
                    }
                }
                c if c < 0x20 => return Err(self.err("unescaped control character in string")),
                _ => {
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    let Some(ch) = rest.chars().next() else {
                        return Err(self.err("unexpected EOF in string"));
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, ModSandboxAttestationDeltaPatchStoreError> {
        self.pos += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, ModSandboxAttestationDeltaPatchStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate object key '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

fn json_err(reason: impl Into<String>) -> ModSandboxAttestationDeltaPatchStoreError {
    ModSandboxAttestationDeltaPatchStoreError::JsonCodec {
        reason: reason.into(),
    }
}

fn as_obj<'a>(
    v: &'a JsonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, JsonVal>, ModSandboxAttestationDeltaPatchStoreError> {
    match v {
        JsonVal::Obj(m) => Ok(m),
        _ => Err(json_err(format!("{ctx}: expected JSON object"))),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), ModSandboxAttestationDeltaPatchStoreError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(format!("{ctx}: unknown field '{key}'")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonVal, ModSandboxAttestationDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(format!("{ctx}: missing required field '{key}'")))
}

fn req_str(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<String, ModSandboxAttestationDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Str(s) => Ok(s.clone()),
        _ => Err(json_err(format!("{ctx}.{key}: expected string"))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u64, ModSandboxAttestationDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::U64(n) => Ok(*n),
        _ => Err(json_err(format!("{ctx}.{key}: expected unsigned integer"))),
    }
}

fn req_u32(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u32, ModSandboxAttestationDeltaPatchStoreError> {
    let n = req_u64(obj, key, ctx)?;
    u32::try_from(n).map_err(|_| json_err(format!("{ctx}.{key}: u32 overflow ({n})")))
}

fn req_u8(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u8, ModSandboxAttestationDeltaPatchStoreError> {
    let n = req_u64(obj, key, ctx)?;
    u8::try_from(n).map_err(|_| json_err(format!("{ctx}.{key}: u8 overflow ({n})")))
}

fn req_bool(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<bool, ModSandboxAttestationDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("{ctx}.{key}: expected boolean"))),
    }
}

fn decode_snapshot_from_json(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "snapshot")?;
    check_allowed_keys(
        obj,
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

    let base_tier_str = req_str(obj, "base_minimum_trust_tier", "snapshot")?;
    let base_minimum_trust_tier =
        ModSandboxAttestationDeltaTrustTier::from_exact_str(&base_tier_str)
            .ok_or_else(|| json_err(format!("invalid trust tier '{base_tier_str}'")))?;
    let target_tier_str = req_str(obj, "target_minimum_trust_tier", "snapshot")?;
    let target_minimum_trust_tier =
        ModSandboxAttestationDeltaTrustTier::from_exact_str(&target_tier_str)
            .ok_or_else(|| json_err(format!("invalid trust tier '{target_tier_str}'")))?;

    let mut anchor_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "anchor_deltas", "snapshot")?,
        "anchor_deltas",
    )? {
        anchor_deltas.insert(k.clone(), decode_anchor_delta(v)?);
    }

    let mut attestation_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "attestation_deltas", "snapshot")?,
        "attestation_deltas",
    )? {
        attestation_deltas.insert(k.clone(), decode_record_delta(v)?);
    }

    let mut revocation_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "revocation_deltas", "snapshot")?,
        "revocation_deltas",
    )? {
        revocation_deltas.insert(k.clone(), decode_revocation_delta(v)?);
    }

    Ok(ModSandboxAttestationDeltaPatchSnapshot {
        schema_version: req_u32(obj, "schema_version", "snapshot")?,
        patch_id: req_str(obj, "patch_id", "snapshot")?,
        sequence: req_u64(obj, "sequence", "snapshot")?,
        logical_timestamp_ticks: req_u64(obj, "logical_timestamp_ticks", "snapshot")?,
        base_baseline_id: req_str(obj, "base_baseline_id", "snapshot")?,
        base_baseline_sequence: req_u64(obj, "base_baseline_sequence", "snapshot")?,
        base_baseline_blake3_hex: req_str(obj, "base_baseline_blake3_hex", "snapshot")?,
        base_minimum_trust_tier,
        target_baseline_sequence: req_u64(obj, "target_baseline_sequence", "snapshot")?,
        target_minimum_trust_tier,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        stats: decode_stats(req_field(obj, "stats", "snapshot")?)?,
        preflight_audit: decode_preflight_audit(req_field(obj, "preflight_audit", "snapshot")?)?,
        notes: req_str(obj, "notes", "snapshot")?,
        payload_blake3_hex: req_str(obj, "payload_blake3_hex", "snapshot")?,
        content_blake3_hex: req_str(obj, "content_blake3_hex", "snapshot")?,
    })
}

fn decode_trust_anchor(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaTrustAnchor, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "trust_anchor")?;
    check_allowed_keys(
        obj,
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
    let tier_str = req_str(obj, "trust_tier", "trust_anchor")?;
    let trust_tier = ModSandboxAttestationDeltaTrustTier::from_exact_str(&tier_str)
        .ok_or_else(|| json_err(format!("invalid trust_tier '{tier_str}'")))?;
    let sig_str = req_str(obj, "signature_policy", "trust_anchor")?;
    let signature_policy = ModSandboxAttestationDeltaSignaturePolicy::from_exact_str(&sig_str)
        .ok_or_else(|| json_err(format!("invalid signature_policy '{sig_str}'")))?;
    let lock_str = req_str(obj, "lock_policy", "trust_anchor")?;
    let lock_policy = ModSandboxAttestationDeltaLockPolicy::from_exact_str(&lock_str)
        .ok_or_else(|| json_err(format!("invalid lock_policy '{lock_str}'")))?;

    let mut allowed_mod_prefixes = BTreeSet::new();
    match req_field(obj, "allowed_mod_prefixes", "trust_anchor")? {
        JsonVal::Arr(items) => {
            for item in items {
                match item {
                    JsonVal::Str(s) => {
                        allowed_mod_prefixes.insert(s.clone());
                    }
                    _ => return Err(json_err("allowed_mod_prefixes item must be string")),
                }
            }
        }
        _ => return Err(json_err("allowed_mod_prefixes must be array")),
    }

    Ok(ModSandboxAttestationDeltaTrustAnchor {
        anchor_id: req_str(obj, "anchor_id", "trust_anchor")?,
        issuer_id: req_str(obj, "issuer_id", "trust_anchor")?,
        public_key_digest_blake3_hex: req_str(obj, "public_key_digest_blake3_hex", "trust_anchor")?,
        trust_tier,
        signature_policy,
        max_chain_depth: req_u8(obj, "max_chain_depth", "trust_anchor")?,
        lock_policy,
        allowed_mod_prefixes,
        notes: req_str(obj, "notes", "trust_anchor")?,
    })
}

fn decode_attestation_record(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaRecord, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "attestation_record")?;
    check_allowed_keys(
        obj,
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
    let tier_str = req_str(obj, "trust_tier", "attestation_record")?;
    let trust_tier = ModSandboxAttestationDeltaTrustTier::from_exact_str(&tier_str)
        .ok_or_else(|| json_err(format!("invalid trust_tier '{tier_str}'")))?;
    let sig_str = req_str(obj, "signature_policy", "attestation_record")?;
    let signature_policy = ModSandboxAttestationDeltaSignaturePolicy::from_exact_str(&sig_str)
        .ok_or_else(|| json_err(format!("invalid signature_policy '{sig_str}'")))?;
    let lock_str = req_str(obj, "lock_policy", "attestation_record")?;
    let lock_policy = ModSandboxAttestationDeltaLockPolicy::from_exact_str(&lock_str)
        .ok_or_else(|| json_err(format!("invalid lock_policy '{lock_str}'")))?;

    Ok(ModSandboxAttestationDeltaRecord {
        mod_id: req_str(obj, "mod_id", "attestation_record")?,
        issuer_id: req_str(obj, "issuer_id", "attestation_record")?,
        anchor_id: req_str(obj, "anchor_id", "attestation_record")?,
        attestation_digest_blake3_hex: req_str(
            obj,
            "attestation_digest_blake3_hex",
            "attestation_record",
        )?,
        package_digest_blake3_hex: req_str(obj, "package_digest_blake3_hex", "attestation_record")?,
        policy_digest_blake3_hex: req_str(obj, "policy_digest_blake3_hex", "attestation_record")?,
        issued_epoch: req_u64(obj, "issued_epoch", "attestation_record")?,
        valid_until_epoch: req_u64(obj, "valid_until_epoch", "attestation_record")?,
        trust_tier,
        signature_policy,
        lock_policy,
        notes: req_str(obj, "notes", "attestation_record")?,
    })
}

fn decode_revocation_entry(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaRevocationEntry, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "revocation_entry")?;
    check_allowed_keys(
        obj,
        &["key", "severity", "revoked_at_epoch", "reason"],
        "revocation_entry",
    )?;
    let key_obj = as_obj(req_field(obj, "key", "revocation_entry")?, "revocation_key")?;
    check_allowed_keys(key_obj, &["kind", "target"], "revocation_key")?;
    let kind_str = req_str(key_obj, "kind", "revocation_key")?;
    let kind = ModSandboxAttestationDeltaRevocationTargetKind::from_exact_str(&kind_str)
        .ok_or_else(|| json_err(format!("invalid revocation target kind '{kind_str}'")))?;
    let sev_str = req_str(obj, "severity", "revocation_entry")?;
    let severity = ModSandboxAttestationDeltaRevocationSeverity::from_exact_str(&sev_str)
        .ok_or_else(|| json_err(format!("invalid revocation severity '{sev_str}'")))?;

    Ok(ModSandboxAttestationDeltaRevocationEntry {
        key: ModSandboxAttestationDeltaRevocationKey {
            kind,
            target: req_str(key_obj, "target", "revocation_key")?,
        },
        severity,
        revoked_at_epoch: req_u64(obj, "revoked_at_epoch", "revocation_entry")?,
        reason: req_str(obj, "reason", "revocation_entry")?,
    })
}

fn decode_anchor_delta(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaTrustAnchorDelta, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "anchor_delta")?;
    check_allowed_keys(
        obj,
        &["anchor_id", "op", "before_anchor", "after_anchor", "reason"],
        "anchor_delta",
    )?;
    let op_str = req_str(obj, "op", "anchor_delta")?;
    let op = ModSandboxAttestationDeltaOpKind::from_exact_str(&op_str)
        .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
    let before_anchor = match req_field(obj, "before_anchor", "anchor_delta")? {
        JsonVal::Null => None,
        other => Some(decode_trust_anchor(other)?),
    };
    let after_anchor = match req_field(obj, "after_anchor", "anchor_delta")? {
        JsonVal::Null => None,
        other => Some(decode_trust_anchor(other)?),
    };
    Ok(ModSandboxAttestationDeltaTrustAnchorDelta {
        anchor_id: req_str(obj, "anchor_id", "anchor_delta")?,
        op,
        before_anchor,
        after_anchor,
        reason: req_str(obj, "reason", "anchor_delta")?,
    })
}

fn decode_record_delta(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaRecordDelta, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "record_delta")?;
    check_allowed_keys(
        obj,
        &["mod_id", "op", "before_record", "after_record", "reason"],
        "record_delta",
    )?;
    let op_str = req_str(obj, "op", "record_delta")?;
    let op = ModSandboxAttestationDeltaOpKind::from_exact_str(&op_str)
        .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
    let before_record = match req_field(obj, "before_record", "record_delta")? {
        JsonVal::Null => None,
        other => Some(decode_attestation_record(other)?),
    };
    let after_record = match req_field(obj, "after_record", "record_delta")? {
        JsonVal::Null => None,
        other => Some(decode_attestation_record(other)?),
    };
    Ok(ModSandboxAttestationDeltaRecordDelta {
        mod_id: req_str(obj, "mod_id", "record_delta")?,
        op,
        before_record,
        after_record,
        reason: req_str(obj, "reason", "record_delta")?,
    })
}

fn decode_revocation_delta(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaRevocationDelta, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "revocation_delta")?;
    check_allowed_keys(
        obj,
        &[
            "revocation_key",
            "op",
            "before_entry",
            "after_entry",
            "reason",
        ],
        "revocation_delta",
    )?;
    let op_str = req_str(obj, "op", "revocation_delta")?;
    let op = ModSandboxAttestationDeltaOpKind::from_exact_str(&op_str)
        .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
    let before_entry = match req_field(obj, "before_entry", "revocation_delta")? {
        JsonVal::Null => None,
        other => Some(decode_revocation_entry(other)?),
    };
    let after_entry = match req_field(obj, "after_entry", "revocation_delta")? {
        JsonVal::Null => None,
        other => Some(decode_revocation_entry(other)?),
    };
    Ok(ModSandboxAttestationDeltaRevocationDelta {
        revocation_key: req_str(obj, "revocation_key", "revocation_delta")?,
        op,
        before_entry,
        after_entry,
        reason: req_str(obj, "reason", "revocation_delta")?,
    })
}

fn decode_stats(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaPatchStats, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "stats")?;
    check_allowed_keys(
        obj,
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
    Ok(ModSandboxAttestationDeltaPatchStats {
        anchors_added: req_u32(obj, "anchors_added", "stats")?,
        anchors_updated: req_u32(obj, "anchors_updated", "stats")?,
        anchors_removed: req_u32(obj, "anchors_removed", "stats")?,
        attestations_added: req_u32(obj, "attestations_added", "stats")?,
        attestations_updated: req_u32(obj, "attestations_updated", "stats")?,
        attestations_removed: req_u32(obj, "attestations_removed", "stats")?,
        revocations_added: req_u32(obj, "revocations_added", "stats")?,
        revocations_updated: req_u32(obj, "revocations_updated", "stats")?,
        revocations_removed: req_u32(obj, "revocations_removed", "stats")?,
        total_deltas: req_u32(obj, "total_deltas", "stats")?,
    })
}

fn decode_preflight_audit(
    val: &JsonVal,
) -> Result<ModSandboxAttestationDeltaPreflightAudit, ModSandboxAttestationDeltaPatchStoreError> {
    let obj = as_obj(val, "preflight_audit")?;
    check_allowed_keys(
        obj,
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
    let status_str = req_str(obj, "status", "preflight_audit")?;
    let status = ModSandboxAttestationDeltaAuditStatus::from_exact_str(&status_str)
        .ok_or_else(|| json_err(format!("invalid audit status '{status_str}'")))?;

    let mut findings = Vec::new();
    match req_field(obj, "findings", "preflight_audit")? {
        JsonVal::Arr(items) => {
            for item in items {
                let fobj = as_obj(item, "audit_finding")?;
                check_allowed_keys(
                    fobj,
                    &["code", "target_id", "blocking", "message"],
                    "audit_finding",
                )?;
                findings.push(ModSandboxAttestationDeltaAuditFinding {
                    code: req_str(fobj, "code", "audit_finding")?,
                    target_id: req_str(fobj, "target_id", "audit_finding")?,
                    blocking: req_bool(fobj, "blocking", "audit_finding")?,
                    message: req_str(fobj, "message", "audit_finding")?,
                });
            }
        }
        _ => return Err(json_err("preflight_audit.findings must be array")),
    }

    Ok(ModSandboxAttestationDeltaPreflightAudit {
        status,
        protected_anchors_touched: req_u32(obj, "protected_anchors_touched", "preflight_audit")?,
        protected_attestations_touched: req_u32(
            obj,
            "protected_attestations_touched",
            "preflight_audit",
        )?,
        immutable_items_touched: req_u32(obj, "immutable_items_touched", "preflight_audit")?,
        trust_tier_downgrades: req_u32(obj, "trust_tier_downgrades", "preflight_audit")?,
        signature_policy_downgrades: req_u32(
            obj,
            "signature_policy_downgrades",
            "preflight_audit",
        )?,
        revocation_rollbacks: req_u32(obj, "revocation_rollbacks", "preflight_audit")?,
        high_risk_revocation_removals: req_u32(
            obj,
            "high_risk_revocation_removals",
            "preflight_audit",
        )?,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_anchor(
        id: &str,
        issuer: &str,
        tier: ModSandboxAttestationDeltaTrustTier,
        sig: ModSandboxAttestationDeltaSignaturePolicy,
        lock: ModSandboxAttestationDeltaLockPolicy,
    ) -> ModSandboxAttestationDeltaTrustAnchor {
        let mut prefixes = BTreeSet::new();
        prefixes.insert(String::from("mod."));
        ModSandboxAttestationDeltaTrustAnchor {
            anchor_id: id.to_owned(),
            issuer_id: issuer.to_owned(),
            public_key_digest_blake3_hex: hex64('a'),
            trust_tier: tier,
            signature_policy: sig,
            max_chain_depth: 4,
            lock_policy: lock,
            allowed_mod_prefixes: prefixes,
            notes: String::from("root anchor"),
        }
    }

    fn sample_record(
        mod_id: &str,
        issuer: &str,
        anchor_id: &str,
        tier: ModSandboxAttestationDeltaTrustTier,
        sig: ModSandboxAttestationDeltaSignaturePolicy,
        lock: ModSandboxAttestationDeltaLockPolicy,
    ) -> ModSandboxAttestationDeltaRecord {
        ModSandboxAttestationDeltaRecord {
            mod_id: mod_id.to_owned(),
            issuer_id: issuer.to_owned(),
            anchor_id: anchor_id.to_owned(),
            attestation_digest_blake3_hex: hex64('b'),
            package_digest_blake3_hex: hex64('c'),
            policy_digest_blake3_hex: hex64('d'),
            issued_epoch: 100,
            valid_until_epoch: 500,
            trust_tier: tier,
            signature_policy: sig,
            lock_policy: lock,
            notes: String::from("verified mod"),
        }
    }

    fn sample_baseline() -> ModSandboxAttestationBaselineSnapshot {
        let mut anchors = BTreeMap::new();
        anchors.insert(
            String::from("anchor-official"),
            sample_anchor(
                "anchor-official",
                "issuer.unbound.official",
                ModSandboxAttestationDeltaTrustTier::Official,
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
                ModSandboxAttestationDeltaLockPolicy::Protected,
            ),
        );
        let mut attestations = BTreeMap::new();
        attestations.insert(
            String::from("mod.core.ui"),
            sample_record(
                "mod.core.ui",
                "issuer.unbound.official",
                "anchor-official",
                ModSandboxAttestationDeltaTrustTier::Verified,
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
                ModSandboxAttestationDeltaLockPolicy::Unlocked,
            ),
        );
        let mut revocations = BTreeMap::new();
        let rev_key = ModSandboxAttestationDeltaRevocationKey {
            kind: ModSandboxAttestationDeltaRevocationTargetKind::ModId,
            target: String::from("mod.bad.actor"),
        };
        revocations.insert(
            rev_key.canonical_key(),
            ModSandboxAttestationDeltaRevocationEntry {
                key: rev_key,
                severity: ModSandboxAttestationDeltaRevocationSeverity::Critical,
                revoked_at_epoch: 120,
                reason: String::from("compromised key"),
            },
        );
        ModSandboxAttestationBaselineSnapshot::new(
            "baseline-main",
            10,
            ModSandboxAttestationDeltaTrustTier::Community,
            anchors,
            attestations,
            revocations,
        )
        .expect("baseline must be valid")
    }

    fn sample_patch(
        baseline: &ModSandboxAttestationBaselineSnapshot,
        patch_id: &str,
        sequence: u64,
    ) -> ModSandboxAttestationDeltaPatchSnapshot {
        let mut attestation_deltas = BTreeMap::new();
        let added = sample_record(
            "mod.extra.pack",
            "issuer.unbound.official",
            "anchor-official",
            ModSandboxAttestationDeltaTrustTier::Verified,
            ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig,
            ModSandboxAttestationDeltaLockPolicy::Unlocked,
        );
        attestation_deltas.insert(
            added.mod_id.clone(),
            ModSandboxAttestationDeltaRecordDelta {
                mod_id: added.mod_id.clone(),
                op: ModSandboxAttestationDeltaOpKind::Add,
                before_record: None,
                after_record: Some(added),
                reason: String::from("add verified pack"),
            },
        );
        ModSandboxAttestationDeltaPatchSnapshot::build(ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence,
            logical_timestamp_ticks: 1000 + sequence,
            base_baseline_id: baseline.baseline_id.clone(),
            base_baseline_sequence: baseline.sequence,
            base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: baseline.minimum_trust_tier,
            target_baseline_sequence: baseline.sequence + 1,
            target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
            anchor_deltas: BTreeMap::new(),
            attestation_deltas,
            revocation_deltas: BTreeMap::new(),
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: String::from("upgrade baseline trust"),
        })
        .expect("patch must build")
    }

    #[test]
    fn canonical_ron_and_json_roundtrip_and_strict_rejections() {
        let baseline = sample_baseline();
        let patch = sample_patch(&baseline, "patch-alpha-01", 1);

        let mut ron_buf = String::from("stale");
        to_canonical_mod_sandbox_attestation_delta_patch_ron_into(&patch, &mut ron_buf)
            .expect("ron_into");
        assert!(!ron_buf.contains('\r'));
        let crlf_ron = ron_buf.replace('\n', "\r\n");
        let parsed_ron =
            parse_mod_sandbox_attestation_delta_patch_ron_str(&crlf_ron).expect("parse crlf ron");
        assert_eq!(parsed_ron, patch);

        let mut json_buf = String::from("stale");
        to_canonical_mod_sandbox_attestation_delta_patch_json_into(&patch, &mut json_buf)
            .expect("json_into");
        assert!(!json_buf.contains('\r'));
        let parsed_json =
            parse_mod_sandbox_attestation_delta_patch_json_str(&json_buf).expect("parse json");
        assert_eq!(parsed_json, patch);

        // Reject float in JSON
        let float_json = json_buf.replacen("\"sequence\":1", "\"sequence\":1.5", 1);
        assert!(matches!(
            parse_mod_sandbox_attestation_delta_patch_json_str(&float_json),
            Err(ModSandboxAttestationDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Reject duplicate key in JSON
        let dup_json = json_buf.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1",
            1,
        );
        assert!(matches!(
            parse_mod_sandbox_attestation_delta_patch_json_str(&dup_json),
            Err(ModSandboxAttestationDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Reject unknown field in JSON
        let unknown_json = json_buf.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"rogue_field\":42",
            1,
        );
        assert!(matches!(
            parse_mod_sandbox_attestation_delta_patch_json_str(&unknown_json),
            Err(ModSandboxAttestationDeltaPatchStoreError::JsonCodec { .. })
        ));

        // Detect tampered payload digest
        let mut tampered = patch.clone();
        tampered.notes = String::from("tampered note");
        assert!(matches!(
            tampered.validate(),
            Err(ModSandboxAttestationDeltaPatchStoreError::ContentDigestMismatch { .. })
        ));
    }

    #[test]
    fn apply_gates_block_downgrades_and_protected_mutations_until_approved() {
        let baseline = sample_baseline();
        let mut updated_anchor = baseline
            .trust_anchors
            .get("anchor-official")
            .expect("anchor exists")
            .clone();
        updated_anchor.trust_tier = ModSandboxAttestationDeltaTrustTier::Community;

        let mut anchor_deltas = BTreeMap::new();
        anchor_deltas.insert(
            String::from("anchor-official"),
            ModSandboxAttestationDeltaTrustAnchorDelta {
                anchor_id: String::from("anchor-official"),
                op: ModSandboxAttestationDeltaOpKind::Update,
                before_anchor: baseline.trust_anchors.get("anchor-official").cloned(),
                after_anchor: Some(updated_anchor),
                reason: String::from("test downgrade"),
            },
        );
        let patch = ModSandboxAttestationDeltaPatchSnapshot::build(
            ModSandboxAttestationDeltaPatchBuildParams {
                patch_id: String::from("patch-downgrade-01"),
                sequence: 1,
                logical_timestamp_ticks: 2000,
                base_baseline_id: baseline.baseline_id.clone(),
                base_baseline_sequence: baseline.sequence,
                base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
                base_minimum_trust_tier: baseline.minimum_trust_tier,
                target_baseline_sequence: baseline.sequence + 1,
                target_minimum_trust_tier: baseline.minimum_trust_tier,
                anchor_deltas,
                attestation_deltas: BTreeMap::new(),
                revocation_deltas: BTreeMap::new(),
                preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
                notes: String::from("downgrade anchor"),
            },
        )
        .expect("patch builds");

        assert!(matches!(
            apply_mod_sandbox_attestation_delta_patch_to_baseline(&baseline, &patch),
            Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
        ));

        let mut opts = ModSandboxAttestationDeltaApprovalOptions::default();
        opts.approved_protected_anchors
            .insert(String::from("anchor-official"));
        opts.allow_trust_tier_downgrade = true;
        // Still blocked because existing attestation mod.core.ui has Verified > Community!
        assert!(matches!(
            apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
                &baseline, &patch, &opts
            ),
            Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
        ));
    }
}

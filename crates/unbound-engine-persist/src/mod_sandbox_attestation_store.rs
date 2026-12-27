//! Mod 沙箱合规证据包与吊销清单原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、抗崩溃的 Mod 沙箱合规证据包（Attestation Bundle）与
//! 吊销清单（Revocation List / Tombstone）持久化、版本化历史环、防重放/防篡改摘要核验、
//! 故障注入回滚、损坏文件隔离恢复与两版差异审计能力，字段语义与
//! `unbound_engine_assets::mod_sandbox_attestation` 对齐：
//! - 严格快照模式（[`ModSandboxAttestationSnapshot`]、[`ModSandboxAttestationRecord`]、
//!   [`ModSandboxRevocationEntry`]），强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、
//!   单调逻辑序号 `snapshot_seq` 与单调吊销纪元 `revocation_epoch`（防重放、零墙钟）；
//! - 分层域分离 BLAKE3 摘要保护：单条证据包记录摘要（`record_blake3_hex`）、单条吊销墓碑摘要
//!   （`tombstone_blake3_hex`）、吊销清单摘要（`revocation_list_blake3_hex`）、目录摘要
//!   （`catalog_blake3_hex`）与整档封装摘要（`content_blake3_hex`）；
//! - 原子落盘与有界历史版本环（[`ModSandboxAttestationStore`]），采用临时文件写入 + `sync_all` +
//!   `.bak` 备份 + 原子替换 + 读回校验机制，超出 `max_history` 上限时按最旧逻辑序号确定性淘汰；
//! - 支持吊销原因与生效策略校验（[`ModSandboxAttestationSnapshot::evaluate_bundle_at_epoch`]）、
//!   故障注入回滚、损坏/篡改文件按内容哈希隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 ->
//!   安全空状态降级恢复，以及任意两版快照的证据包与吊销清单差异审计
//!   （[`diff_mod_sandbox_attestation_snapshots`]）；
//! - 规范 LF 结尾 RON / JSON 往返编解码及零重分配 `*_into(&mut String)` 缓冲复用接口。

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
use crate::mod_sandbox_audit_store::{
    ModSandboxPackageKind, ModSandboxPolicyPreset, ModSandboxVerdict,
};

/// Mod 沙箱合规证据包与吊销清单快照当前支持的模式版本号。
pub const MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_SANDBOX_ATTESTATION_STORE_DIR_NAME: &str = "mod_sandbox_attestations";

/// 当前生效激活快照文件名。
pub const MOD_SANDBOX_ATTESTATION_ACTIVE_FILE_NAME: &str =
    "active_sandbox_attestation_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_SANDBOX_ATTESTATION_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_SANDBOX_ATTESTATION_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_SANDBOX_ATTESTATION_FILE_EXTENSION: &str = ".sandbox_attestation.ron";

/// 原子替换备份文件后缀。
pub const MOD_SANDBOX_ATTESTATION_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_SANDBOX_ATTESTATION_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_SANDBOX_ATTESTATION_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 单条证据包持久化记录 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_BUNDLE_RECORD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-bundle-record:v1\0";

/// 单条吊销墓碑条目 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_TOMBSTONE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-tombstone:v1\0";

/// 吊销清单整体内容 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_REVOCATION_LIST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-revocation-list:v1\0";

/// 证据包与吊销清单目录内容 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-catalog:v1\0";

/// 快照整档封装完整性 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-snapshot:v1\0";

/// 两版快照差异审计报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-attestation-diff:v1\0";

/// 单份快照允许的最大证据包条目数。
pub const MOD_SANDBOX_ATTESTATION_MAX_BUNDLES: usize = 4096;

/// 单份快照允许的最大吊销清单条目数。
pub const MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS: usize = 4096;

/// 默认有界历史版本保留上限。
pub const MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_SANDBOX_ATTESTATION_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_SANDBOX_ATTESTATION_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const MAX_ISSUER_ID_LEN: usize = 128;
const MAX_REVOKED_BY_LEN: usize = 128;
const MAX_REVOCATION_DETAIL_LEN: usize = 512;
const MAX_AUDITED_PATHS_PER_BUNDLE: usize = 4096;
const MAX_AUDITED_PATH_LEN: usize = 256;
const MAX_BUNDLE_TAGS: usize = 64;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 沙箱合规证据包与吊销清单原子存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型标识。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 逻辑快照序号非法（必须 >= 1）。
    InvalidSequence {
        /// 非法序号值。
        sequence: u64,
    },
    /// 新保存的逻辑快照序号未严格递增。
    NonMonotonicSequence {
        /// 当前磁盘上的逻辑序号。
        current: u64,
        /// 提议保存的新逻辑序号。
        proposed: u64,
    },
    /// 检测到吊销清单纪元回退（防重放保护）。
    RevocationEpochReplay {
        /// 当前激活快照的吊销纪元。
        current_epoch: u64,
        /// 提议保存快照的吊销纪元。
        proposed_epoch: u64,
    },
    /// Mod 标识符非法。
    InvalidModId {
        /// 原始非法 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 证据包记录字段非法。
    InvalidBundleRecord {
        /// 对应 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 吊销清单条目字段非法。
    InvalidRevocationEntry {
        /// 吊销目标值。
        target: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 同一 `attestation_blake3_hex` 证据包记录重复。
    DuplicateBundleRecord {
        /// 重复的证据包摘要。
        attestation_blake3_hex: String,
    },
    /// 同一 `(target_kind, target_value)` 吊销条目重复。
    DuplicateRevocationEntry {
        /// 重复的目标类别。
        target_kind: &'static str,
        /// 重复的目标值。
        target_value: String,
    },
    /// 列表未按规范升序排列。
    EntriesNotCanonical {
        /// 列表名称。
        list_name: &'static str,
        /// 前一项键描述。
        previous: String,
        /// 乱序项键描述。
        out_of_order: String,
    },
    /// 条目数、集合规模或载荷大小超出上限。
    LimitExceeded {
        /// 字段或约束名称。
        field: &'static str,
        /// 实际大小或数量。
        actual: usize,
        /// 允许的最大值。
        max_allowed: usize,
    },
    /// 标签或扩展元数据字段非法。
    InvalidMetadataField {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 域分离 BLAKE3 摘要或结构完整性校验失败。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望摘要或状态。
        expected: String,
        /// 实际计算摘要或状态。
        actual: String,
    },
    /// 目标逻辑序号对应的快照不存在。
    SnapshotNotFound {
        /// 目标逻辑序号。
        sequence: u64,
    },
    /// 存储配置参数非法。
    InvalidStoreConfig {
        /// 参数字段名。
        field: &'static str,
        /// 请求配置值。
        value: usize,
        /// 允许的最大值。
        max_allowed: usize,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 上下文或路径。
        context: String,
        /// 合法 UTF-8 前缀字节数。
        valid_up_to: usize,
        /// 错误详情。
        message: String,
    },
    /// 文档嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际深度。
        depth: usize,
        /// 允许最大深度。
        max_depth: usize,
    },
    /// RON 编码或解码失败。
    RonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// JSON 编码或解码失败。
    JsonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// 事务执行期间注入或遇到故障，已自动回滚至原状态。
    RolledBack {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 故障注入模拟了进程半写崩溃，残留损坏目标与 `.bak` 备份等待恢复。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 模拟崩溃原因。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// I/O 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl ModSandboxAttestationStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    /// 返回机器可判定的稳定错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "MOD_SANDBOX_ATTESTATION_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_SANDBOX_ATTESTATION_NON_MONOTONIC_SEQUENCE",
            Self::RevocationEpochReplay { .. } => "MOD_SANDBOX_ATTESTATION_REVOCATION_EPOCH_REPLAY",
            Self::InvalidModId { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_MOD_ID",
            Self::InvalidBundleRecord { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_BUNDLE_RECORD",
            Self::InvalidRevocationEntry { .. } => {
                "MOD_SANDBOX_ATTESTATION_INVALID_REVOCATION_ENTRY"
            }
            Self::InvalidDigestHex { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_DIGEST_HEX",
            Self::DuplicateBundleRecord { .. } => "MOD_SANDBOX_ATTESTATION_DUPLICATE_BUNDLE",
            Self::DuplicateRevocationEntry { .. } => "MOD_SANDBOX_ATTESTATION_DUPLICATE_REVOCATION",
            Self::EntriesNotCanonical { .. } => "MOD_SANDBOX_ATTESTATION_ENTRIES_NOT_CANONICAL",
            Self::LimitExceeded { .. } => "MOD_SANDBOX_ATTESTATION_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "MOD_SANDBOX_ATTESTATION_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "MOD_SANDBOX_ATTESTATION_SNAPSHOT_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "MOD_SANDBOX_ATTESTATION_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_SANDBOX_ATTESTATION_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_SANDBOX_ATTESTATION_RON_CODEC",
            Self::JsonCodec { .. } => "MOD_SANDBOX_ATTESTATION_JSON_CODEC",
            Self::RolledBack { .. } => "MOD_SANDBOX_ATTESTATION_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_SANDBOX_ATTESTATION_CRASH_SIMULATED",
            Self::Io { .. } => "MOD_SANDBOX_ATTESTATION_IO",
        }
    }
}

impl fmt::Display for ModSandboxAttestationStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                found,
                expected,
            } => write!(
                f,
                "unsupported {kind} schema_version {found} (expected {expected})"
            ),
            Self::InvalidSequence { sequence } => {
                write!(f, "invalid snapshot sequence {sequence} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "snapshot sequence must strictly increase: current {current}, proposed {proposed}"
            ),
            Self::RevocationEpochReplay {
                current_epoch,
                proposed_epoch,
            } => write!(
                f,
                "revocation epoch replay detected: current {current_epoch}, proposed {proposed_epoch}"
            ),
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidBundleRecord { mod_id, reason } => {
                write!(
                    f,
                    "invalid attestation bundle record for `{mod_id}`: {reason}"
                )
            }
            Self::InvalidRevocationEntry { target, reason } => {
                write!(f, "invalid revocation entry for `{target}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
            ),
            Self::DuplicateBundleRecord {
                attestation_blake3_hex,
            } => write!(
                f,
                "duplicate attestation bundle record for digest `{attestation_blake3_hex}`"
            ),
            Self::DuplicateRevocationEntry {
                target_kind,
                target_value,
            } => write!(
                f,
                "duplicate revocation entry for {target_kind} `{target_value}`"
            ),
            Self::EntriesNotCanonical {
                list_name,
                previous,
                out_of_order,
            } => write!(
                f,
                "{list_name} entries are not in canonical ascending order: `{previous}` precedes `{out_of_order}`"
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field `{field}`: {reason}")
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, actual {actual}"
            ),
            Self::SnapshotNotFound { sequence } => write!(
                f,
                "mod sandbox attestation snapshot sequence {sequence} not found"
            ),
            Self::InvalidStoreConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config `{field}` = {value} (must be in 1..={max_allowed})"
            ),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => write!(
                f,
                "document nesting depth {depth} exceeds maximum allowed {max_depth}"
            ),
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => write!(
                f,
                "atomic operation `{operation}` on `{path}` rolled back: {reason}"
            ),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(
                f,
                "simulated half-write crash during `{operation}` on `{path}`: {reason}"
            ),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during `{operation}` on `{path}`: {message}"),
        }
    }
}

impl std::error::Error for ModSandboxAttestationStoreError {}

/// 吊销条目命中的目标主体类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxRevocationTargetKind {
    /// 按单份合规证据包 BLAKE3 摘要吊销。
    AttestationDigest,
    /// 按 Mod 资产包内容 BLAKE3 摘要吊销。
    PackageDigest,
    /// 按 Mod 标识符全局吊销。
    ModId,
    /// 按签发者标识符吊销。
    IssuerId,
}

impl ModSandboxRevocationTargetKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "AttestationDigest",
            Self::PackageDigest => "PackageDigest",
            Self::ModId => "ModId",
            Self::IssuerId => "IssuerId",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::AttestationDigest => 1,
            Self::PackageDigest => 2,
            Self::ModId => 3,
            Self::IssuerId => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAttestationStoreError> {
        match raw {
            "AttestationDigest" => Ok(Self::AttestationDigest),
            "PackageDigest" => Ok(Self::PackageDigest),
            "ModId" => Ok(Self::ModId),
            "IssuerId" => Ok(Self::IssuerId),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxRevocationTargetKind `{other}`"),
            )),
        }
    }
}

/// 吊销/墓碑原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxRevocationReason {
    /// 发现高危安全漏洞或沙箱逃逸风险。
    SecurityVulnerability,
    /// 违反沙箱配额或安全合规策略。
    PolicyViolation,
    /// 签发者凭据或签名链泄漏。
    KeyCompromise,
    /// 已被更高版本证据包替代。
    Superseded,
    /// 检测到资产包或证据包被篡改。
    TamperingDetected,
    /// 运营/维护者手动下线墓碑。
    OperatorTombstone,
}

impl ModSandboxRevocationReason {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecurityVulnerability => "SecurityVulnerability",
            Self::PolicyViolation => "PolicyViolation",
            Self::KeyCompromise => "KeyCompromise",
            Self::Superseded => "Superseded",
            Self::TamperingDetected => "TamperingDetected",
            Self::OperatorTombstone => "OperatorTombstone",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::SecurityVulnerability => 1,
            Self::PolicyViolation => 2,
            Self::KeyCompromise => 3,
            Self::Superseded => 4,
            Self::TamperingDetected => 5,
            Self::OperatorTombstone => 6,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAttestationStoreError> {
        match raw {
            "SecurityVulnerability" => Ok(Self::SecurityVulnerability),
            "PolicyViolation" => Ok(Self::PolicyViolation),
            "KeyCompromise" => Ok(Self::KeyCompromise),
            "Superseded" => Ok(Self::Superseded),
            "TamperingDetected" => Ok(Self::TamperingDetected),
            "OperatorTombstone" => Ok(Self::OperatorTombstone),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxRevocationReason `{other}`"),
            )),
        }
    }
}

/// 吊销条目生效策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxRevocationEnforcement {
    /// 立即硬阻断加载。
    HardDeny,
    /// 硬阻断加载并要求隔离本地 Mod 资产包。
    QuarantineAndDeny,
    /// 软告警提示，不阻断加载。
    WarnOnly,
}

impl ModSandboxRevocationEnforcement {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardDeny => "HardDeny",
            Self::QuarantineAndDeny => "QuarantineAndDeny",
            Self::WarnOnly => "WarnOnly",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::HardDeny => 1,
            Self::QuarantineAndDeny => 2,
            Self::WarnOnly => 3,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAttestationStoreError> {
        match raw {
            "HardDeny" => Ok(Self::HardDeny),
            "QuarantineAndDeny" => Ok(Self::QuarantineAndDeny),
            "WarnOnly" => Ok(Self::WarnOnly),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxRevocationEnforcement `{other}`"),
            )),
        }
    }
}

/// 证据包在给定逻辑纪元下的综合合规评估裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationComplianceDecision {
    /// 校验通过且无告警或吊销命中，允许加载。
    Allow,
    /// 存在非阻断告警或软吊销提示，允许带告警加载。
    AllowWithWarnings,
    /// 触发硬吊销、过期/未生效或审计阻断，拒绝加载。
    Deny,
    /// 命中强制隔离吊销策略，拒绝加载并要求隔离资产。
    QuarantineRequired,
}

impl ModSandboxAttestationComplianceDecision {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::AllowWithWarnings => "AllowWithWarnings",
            Self::Deny => "Deny",
            Self::QuarantineRequired => "QuarantineRequired",
        }
    }

    /// 返回当前裁决是否允许加载。
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow | Self::AllowWithWarnings)
    }
}

/// 持久化 Mod 沙箱合规证据包记录（字段与 `unbound_engine_assets::mod_sandbox_attestation::ModSandboxAttestationBundle` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationRecord {
    /// 合法规范 Mod 标识符。
    pub mod_id: String,
    /// 资产包形态。
    pub package_kind: ModSandboxPackageKind,
    /// 签发者标识符。
    pub issuer_id: String,
    /// 签发逻辑纪元（零墙钟）。
    pub issued_epoch: u64,
    /// 有效截止逻辑纪元（包含边界，须 >= `issued_epoch`）。
    pub valid_until_epoch: u64,
    /// 绑定配额策略预设档位。
    pub policy_preset: ModSandboxPolicyPreset,
    /// 绑定配额策略 BLAKE3 64 位小写十六进制摘要。
    pub policy_blake3_hex: String,
    /// 绑定资产包内容 BLAKE3 64 位小写十六进制摘要。
    pub package_blake3_hex: String,
    /// 绑定沙箱配额审计报告 BLAKE3 64 位小写十六进制摘要。
    pub audit_report_blake3_hex: String,
    /// 沙箱配额审计裁决。
    pub verdict: ModSandboxVerdict,
    /// 告警级违规条数。
    pub warning_count: u64,
    /// 阻断级违规条数。
    pub block_count: u64,
    /// 已审计的规范化虚拟路径集合。
    pub audited_paths: BTreeSet<String>,
    /// 证据包确定性标签键值表。
    pub tags: BTreeMap<String, String>,
    /// 对应 `ModSandboxAttestationBundle` 的 64 位小写十六进制 BLAKE3 摘要。
    pub attestation_blake3_hex: String,
    /// 覆盖本条持久化证据包记录全部业务字段的域分离 BLAKE3 防篡改摘要。
    pub record_blake3_hex: String,
}

impl ModSandboxAttestationRecord {
    /// 构造并校验一条 Mod 沙箱合规证据包持久化记录，自动计算防篡改摘要。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        package_kind: ModSandboxPackageKind,
        issuer_id: impl Into<String>,
        issued_epoch: u64,
        valid_until_epoch: u64,
        policy_preset: ModSandboxPolicyPreset,
        policy_blake3_hex: impl Into<String>,
        package_blake3_hex: impl Into<String>,
        audit_report_blake3_hex: impl Into<String>,
        verdict: ModSandboxVerdict,
        warning_count: u64,
        block_count: u64,
        audited_paths: BTreeSet<String>,
        tags: BTreeMap<String, String>,
        attestation_blake3_hex: impl Into<String>,
    ) -> Result<Self, ModSandboxAttestationStoreError> {
        let issuer = normalize_trimmed(&issuer_id.into());
        let mut normalized_paths = BTreeSet::new();
        for path in audited_paths {
            let trimmed = normalize_trimmed(&path);
            if !trimmed.is_empty() {
                normalized_paths.insert(trimmed);
            }
        }
        let mut normalized_tags = BTreeMap::new();
        for (k, v) in tags {
            let nk = normalize_trimmed(&k);
            let nv = normalize_lf(&v);
            if !nk.is_empty() {
                normalized_tags.insert(nk, nv);
            }
        }
        let mut record = Self {
            mod_id: mod_id.into(),
            package_kind,
            issuer_id: issuer,
            issued_epoch,
            valid_until_epoch,
            policy_preset,
            policy_blake3_hex: policy_blake3_hex.into().trim().to_ascii_lowercase(),
            package_blake3_hex: package_blake3_hex.into().trim().to_ascii_lowercase(),
            audit_report_blake3_hex: audit_report_blake3_hex.into().trim().to_ascii_lowercase(),
            verdict,
            warning_count,
            block_count,
            audited_paths: normalized_paths,
            tags: normalized_tags,
            attestation_blake3_hex: attestation_blake3_hex.into().trim().to_ascii_lowercase(),
            record_blake3_hex: String::new(),
        };
        record.validate_fields()?;
        record.record_blake3_hex = record.compute_record_blake3_hex();
        Ok(record)
    }

    /// 计算单条证据包记录的域分离 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_record_digest(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_BUNDLE_RECORD_DIGEST_DOMAIN);
        encode_bundle_record_body(&mut scratch, self);
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算单条证据包记录的 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_record_blake3_hex(&self) -> String {
        encode_hex(&self.compute_record_digest())
    }

    /// 判断证据包在给定逻辑纪元是否处于有效时间窗口内。
    #[must_use]
    pub const fn is_valid_at_epoch(&self, current_epoch: u64) -> bool {
        current_epoch >= self.issued_epoch && current_epoch <= self.valid_until_epoch
    }

    /// 校验单条证据包记录的全部字段约束与防篡改摘要。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationStoreError> {
        self.validate_fields()?;
        validate_digest_hex("record_blake3_hex", &self.record_blake3_hex)?;
        let expected = self.compute_record_blake3_hex();
        if self.record_blake3_hex != expected {
            return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                context: format!(
                    "attestation bundle record `{}` for `{}`",
                    self.attestation_blake3_hex, self.mod_id
                ),
                expected,
                actual: self.record_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModSandboxAttestationStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModSandboxAttestationStoreError::InvalidModId {
                mod_id: self.mod_id.clone(),
                reason: err.to_string(),
            }
        })?;
        if self.issuer_id.is_empty()
            || self.issuer_id.len() > MAX_ISSUER_ID_LEN
            || self.issuer_id.chars().any(char::is_control)
            || self.issuer_id.trim() != self.issuer_id
        {
            return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                mod_id: self.mod_id.clone(),
                reason: format!(
                    "issuer_id must be trimmed, non-empty, <= {MAX_ISSUER_ID_LEN} bytes, and contain no control characters"
                ),
            });
        }
        if self.issued_epoch > self.valid_until_epoch {
            return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                mod_id: self.mod_id.clone(),
                reason: format!(
                    "issued_epoch ({}) must not exceed valid_until_epoch ({})",
                    self.issued_epoch, self.valid_until_epoch
                ),
            });
        }
        validate_digest_hex("policy_blake3_hex", &self.policy_blake3_hex)?;
        validate_digest_hex("package_blake3_hex", &self.package_blake3_hex)?;
        validate_digest_hex("audit_report_blake3_hex", &self.audit_report_blake3_hex)?;
        validate_digest_hex("attestation_blake3_hex", &self.attestation_blake3_hex)?;

        match self.verdict {
            ModSandboxVerdict::Pass => {
                if self.warning_count != 0 || self.block_count != 0 {
                    return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Pass verdict must have warning_count == 0 and block_count == 0",
                        ),
                    });
                }
            }
            ModSandboxVerdict::Warn => {
                if self.block_count != 0 || self.warning_count == 0 {
                    return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Warn verdict must have block_count == 0 and warning_count > 0",
                        ),
                    });
                }
            }
            ModSandboxVerdict::Block => {
                if self.block_count == 0 {
                    return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Block verdict must have block_count > 0"),
                    });
                }
            }
        }

        if self.audited_paths.len() > MAX_AUDITED_PATHS_PER_BUNDLE {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "bundle.audited_paths",
                actual: self.audited_paths.len(),
                max_allowed: MAX_AUDITED_PATHS_PER_BUNDLE,
            });
        }
        for path in &self.audited_paths {
            if path.is_empty()
                || path.len() > MAX_AUDITED_PATH_LEN
                || path.chars().any(char::is_control)
            {
                return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                    mod_id: self.mod_id.clone(),
                    reason: format!("invalid audited path `{path}`"),
                });
            }
        }

        if self.tags.len() > MAX_BUNDLE_TAGS {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "bundle.tags",
                actual: self.tags.len(),
                max_allowed: MAX_BUNDLE_TAGS,
            });
        }
        for (k, v) in &self.tags {
            if k.is_empty()
                || k.len() > MAX_METADATA_KEY_LEN
                || v.len() > MAX_METADATA_VALUE_LEN
                || k.chars().any(char::is_control)
                || v.chars().any(char::is_control)
            {
                return Err(ModSandboxAttestationStoreError::InvalidBundleRecord {
                    mod_id: self.mod_id.clone(),
                    reason: format!("invalid bundle tag `{k}`"),
                });
            }
        }
        Ok(())
    }

    fn sort_key(&self) -> (&str, &str) {
        (self.mod_id.as_str(), self.attestation_blake3_hex.as_str())
    }
}

/// 单条吊销清单/墓碑记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationEntry {
    /// 吊销目标主体类别。
    pub target_kind: ModSandboxRevocationTargetKind,
    /// 规范化后的吊销目标值（摘要为 64 位小写 hex，`ModId` 为合法 Mod ID，`IssuerId` 为去空白字符串）。
    pub target_value: String,
    /// 吊销原因分类。
    pub reason: ModSandboxRevocationReason,
    /// 吊销生效策略。
    pub enforcement: ModSandboxRevocationEnforcement,
    /// 吊销生效起始逻辑纪元（包含边界）。
    pub effective_from_epoch: u64,
    /// 可选吊销失效截止逻辑纪元（`None` 表示永久墓碑；`Some(e)` 须满足 `e >= effective_from_epoch`）。
    pub expires_at_epoch: Option<u64>,
    /// 签发该吊销条目的操作者或治理主体标识。
    pub revoked_by: String,
    /// 人类可读的吊销审计说明。
    pub detail: String,
    /// 覆盖本条吊销墓碑全部业务字段的域分离 BLAKE3 防篡改摘要。
    pub tombstone_blake3_hex: String,
}

impl ModSandboxRevocationEntry {
    /// 构造并校验一条吊销清单/墓碑记录，自动规范化目标值并计算防篡改摘要。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target_kind: ModSandboxRevocationTargetKind,
        target_value: impl Into<String>,
        reason: ModSandboxRevocationReason,
        enforcement: ModSandboxRevocationEnforcement,
        effective_from_epoch: u64,
        expires_at_epoch: Option<u64>,
        revoked_by: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<Self, ModSandboxAttestationStoreError> {
        let raw_target = target_value.into();
        let canonical_target = match target_kind {
            ModSandboxRevocationTargetKind::AttestationDigest
            | ModSandboxRevocationTargetKind::PackageDigest => {
                raw_target.trim().to_ascii_lowercase()
            }
            ModSandboxRevocationTargetKind::ModId | ModSandboxRevocationTargetKind::IssuerId => {
                normalize_trimmed(&raw_target)
            }
        };
        let mut entry = Self {
            target_kind,
            target_value: canonical_target,
            reason,
            enforcement,
            effective_from_epoch,
            expires_at_epoch,
            revoked_by: normalize_trimmed(&revoked_by.into()),
            detail: normalize_trimmed(&detail.into()),
            tombstone_blake3_hex: String::new(),
        };
        entry.validate_fields()?;
        entry.tombstone_blake3_hex = entry.compute_tombstone_blake3_hex();
        Ok(entry)
    }

    /// 计算单条吊销墓碑的域分离 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_tombstone_digest(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(256);
        scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_TOMBSTONE_DIGEST_DOMAIN);
        encode_revocation_entry_body(&mut scratch, self);
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算单条吊销墓碑的 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_tombstone_blake3_hex(&self) -> String {
        encode_hex(&self.compute_tombstone_digest())
    }

    /// 判断该吊销条目在指定逻辑纪元是否生效。
    #[must_use]
    pub const fn is_active_at_epoch(&self, current_epoch: u64) -> bool {
        if current_epoch < self.effective_from_epoch {
            return false;
        }
        match self.expires_at_epoch {
            Some(expires) => current_epoch <= expires,
            None => true,
        }
    }

    /// 判断该吊销条目是否命中指定证据包记录（不检查纪元窗口）。
    #[must_use]
    pub fn matches_bundle(&self, bundle: &ModSandboxAttestationRecord) -> bool {
        match self.target_kind {
            ModSandboxRevocationTargetKind::AttestationDigest => {
                self.target_value == bundle.attestation_blake3_hex
            }
            ModSandboxRevocationTargetKind::PackageDigest => {
                self.target_value == bundle.package_blake3_hex
            }
            ModSandboxRevocationTargetKind::ModId => self.target_value == bundle.mod_id,
            ModSandboxRevocationTargetKind::IssuerId => self.target_value == bundle.issuer_id,
        }
    }

    /// 校验吊销条目的字段合法性、生效策略一致性与防篡改摘要。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationStoreError> {
        self.validate_fields()?;
        validate_digest_hex("tombstone_blake3_hex", &self.tombstone_blake3_hex)?;
        let expected = self.compute_tombstone_blake3_hex();
        if self.tombstone_blake3_hex != expected {
            return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                context: format!(
                    "revocation tombstone {}:{}",
                    self.target_kind.as_str(),
                    self.target_value
                ),
                expected,
                actual: self.tombstone_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModSandboxAttestationStoreError> {
        match self.target_kind {
            ModSandboxRevocationTargetKind::AttestationDigest => {
                validate_digest_hex("revocation.target_value", &self.target_value)?;
            }
            ModSandboxRevocationTargetKind::PackageDigest => {
                validate_digest_hex("revocation.target_value", &self.target_value)?;
            }
            ModSandboxRevocationTargetKind::ModId => {
                validate_mod_id(&self.target_value).map_err(|err| {
                    ModSandboxAttestationStoreError::InvalidModId {
                        mod_id: self.target_value.clone(),
                        reason: err.to_string(),
                    }
                })?;
            }
            ModSandboxRevocationTargetKind::IssuerId => {
                if self.target_value.is_empty()
                    || self.target_value.len() > MAX_ISSUER_ID_LEN
                    || self.target_value.chars().any(char::is_control)
                    || self.target_value.trim() != self.target_value
                {
                    return Err(ModSandboxAttestationStoreError::InvalidRevocationEntry {
                        target: self.target_value.clone(),
                        reason: format!(
                            "issuer target_value must be trimmed, non-empty, <= {MAX_ISSUER_ID_LEN} bytes, and contain no control characters"
                        ),
                    });
                }
            }
        }

        if let Some(expires) = self.expires_at_epoch
            && expires < self.effective_from_epoch
        {
            return Err(ModSandboxAttestationStoreError::InvalidRevocationEntry {
                target: self.target_value.clone(),
                reason: format!(
                    "expires_at_epoch ({expires}) must be >= effective_from_epoch ({})",
                    self.effective_from_epoch
                ),
            });
        }

        // 安全策略约束：高危安全漏洞、凭据泄漏与篡改检测禁止仅使用 WarnOnly 软策略。
        if matches!(
            self.reason,
            ModSandboxRevocationReason::SecurityVulnerability
                | ModSandboxRevocationReason::KeyCompromise
                | ModSandboxRevocationReason::TamperingDetected
        ) && self.enforcement == ModSandboxRevocationEnforcement::WarnOnly
        {
            return Err(ModSandboxAttestationStoreError::InvalidRevocationEntry {
                target: self.target_value.clone(),
                reason: format!(
                    "revocation reason `{}` forbids `WarnOnly` enforcement",
                    self.reason.as_str()
                ),
            });
        }

        if self.revoked_by.is_empty()
            || self.revoked_by.len() > MAX_REVOKED_BY_LEN
            || self.revoked_by.chars().any(char::is_control)
            || self.revoked_by.trim() != self.revoked_by
        {
            return Err(ModSandboxAttestationStoreError::InvalidRevocationEntry {
                target: self.target_value.clone(),
                reason: format!(
                    "revoked_by must be trimmed, non-empty, <= {MAX_REVOKED_BY_LEN} bytes, and contain no control characters"
                ),
            });
        }

        if self.detail.is_empty()
            || self.detail.len() > MAX_REVOCATION_DETAIL_LEN
            || self.detail.chars().any(char::is_control)
        {
            return Err(ModSandboxAttestationStoreError::InvalidRevocationEntry {
                target: self.target_value.clone(),
                reason: format!(
                    "detail must be non-empty, <= {MAX_REVOCATION_DETAIL_LEN} bytes, and contain no control characters"
                ),
            });
        }
        Ok(())
    }

    fn sort_key(&self) -> (ModSandboxRevocationTargetKind, &str) {
        (self.target_kind, self.target_value.as_str())
    }
}

/// 针对单份证据包在指定逻辑纪元下结合吊销清单的评估结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationEvaluation {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 目标证据包摘要。
    pub attestation_blake3_hex: String,
    /// 评估使用的逻辑纪元。
    pub current_epoch: u64,
    /// 最终合规裁决。
    pub decision: ModSandboxAttestationComplianceDecision,
    /// 证据包尚未到签发生效纪元。
    pub not_yet_valid: bool,
    /// 证据包已过期。
    pub expired: bool,
    /// 证据包原始审计裁决为 `Block`。
    pub verdict_blocked: bool,
    /// 证据包原始审计裁决为 `Warn`。
    pub verdict_warned: bool,
    /// 在 `current_epoch` 命中且生效的吊销条目列表（按规范顺序）。
    pub matched_revocations: Vec<ModSandboxRevocationEntry>,
}

/// Mod 沙箱合规证据包与吊销清单持久化快照文档（零墙钟、分层域分离 BLAKE3 防篡改、防重放）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationSnapshot {
    /// 模式版本号（当前固定为 [`MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 显式单调不减的吊销清单逻辑纪元（防重放保护）。
    pub revocation_epoch: u64,
    /// 已索引的合规证据包记录（按 `(mod_id, attestation_blake3_hex)` 严格升序且 `attestation_blake3_hex` 全局唯一）。
    pub bundles: Vec<ModSandboxAttestationRecord>,
    /// 吊销清单与墓碑条目（按 `(target_kind, target_value)` 严格升序且无重复）。
    pub revocations: Vec<ModSandboxRevocationEntry>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 覆盖 `revocation_epoch` 与全部 `revocations` 的域分离 BLAKE3 摘要。
    pub revocation_list_blake3_hex: String,
    /// 覆盖全部 `bundles` 与 `revocation_list_blake3_hex` 的域分离 BLAKE3 摘要。
    pub catalog_blake3_hex: String,
    /// 覆盖整份快照封装文档的域分离 BLAKE3 完整性摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxAttestationSnapshot {
    /// 构造一份规范化排序并带完整分层防篡改摘要的证据包与吊销清单快照。
    pub fn new(
        snapshot_seq: u64,
        revocation_epoch: u64,
        bundles: Vec<ModSandboxAttestationRecord>,
        revocations: Vec<ModSandboxRevocationEntry>,
    ) -> Result<Self, ModSandboxAttestationStoreError> {
        Self::with_metadata(
            snapshot_seq,
            revocation_epoch,
            bundles,
            revocations,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化快照（跨输入顺序确定性）。
    pub fn with_metadata(
        snapshot_seq: u64,
        revocation_epoch: u64,
        mut bundles: Vec<ModSandboxAttestationRecord>,
        mut revocations: Vec<ModSandboxRevocationEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModSandboxAttestationStoreError> {
        if snapshot_seq == 0 {
            return Err(ModSandboxAttestationStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        if bundles.len() > MOD_SANDBOX_ATTESTATION_MAX_BUNDLES {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "bundles",
                actual: bundles.len(),
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_BUNDLES,
            });
        }
        if revocations.len() > MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "revocations",
                actual: revocations.len(),
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS,
            });
        }
        for bundle in &bundles {
            bundle.validate()?;
        }
        for rev in &revocations {
            rev.validate()?;
        }

        bundles.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        revocations.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION,
            snapshot_seq,
            revocation_epoch,
            bundles,
            revocations,
            tags,
            metadata,
            revocation_list_blake3_hex: String::new(),
            catalog_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.revocation_list_blake3_hex = snapshot.compute_revocation_list_blake3_hex();
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    /// 计算吊销清单（含 `revocation_epoch` 与全部墓碑条目）的域分离 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_revocation_list_digest(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_REVOCATION_LIST_DIGEST_DOMAIN);
        encode_u64(&mut scratch, self.revocation_epoch);
        encode_len(&mut scratch, self.revocations.len());
        for rev in &self.revocations {
            encode_revocation_entry_body(&mut scratch, rev);
            encode_str(&mut scratch, &rev.tombstone_blake3_hex);
        }
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算吊销清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_revocation_list_blake3_hex(&self) -> String {
        encode_hex(&self.compute_revocation_list_digest())
    }

    /// 计算证据包与吊销清单目录内容的域分离 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_catalog_digest(&self) -> [u8; 32] {
        let rev_hex = self.compute_revocation_list_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_CATALOG_DIGEST_DOMAIN);
        encode_str(&mut scratch, &rev_hex);
        encode_len(&mut scratch, self.bundles.len());
        for bundle in &self.bundles {
            encode_bundle_record_body(&mut scratch, bundle);
            encode_str(&mut scratch, &bundle.record_blake3_hex);
        }
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算目录内容 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_catalog_blake3_hex(&self) -> String {
        encode_hex(&self.compute_catalog_digest())
    }

    /// 计算整档快照封装完整性的域分离 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_content_digest(&self) -> [u8; 32] {
        let rev_hex = self.compute_revocation_list_blake3_hex();
        let catalog_hex = self.compute_catalog_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_u64(&mut scratch, self.revocation_epoch);
        encode_str(&mut scratch, &rev_hex);
        encode_str(&mut scratch, &catalog_hex);

        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }

        encode_len(&mut scratch, self.metadata.len());
        for (k, v) in &self.metadata {
            encode_str(&mut scratch, k);
            encode_str(&mut scratch, v);
        }
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算整档封装完整性 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        encode_hex(&self.compute_content_digest())
    }

    /// 完整校验快照的 schema 版本、字段合法性、规范排序、唯一性与三层域分离 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationStoreError> {
        self.validate_fields()?;
        validate_digest_hex(
            "revocation_list_blake3_hex",
            &self.revocation_list_blake3_hex,
        )?;
        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_rev = self.compute_revocation_list_blake3_hex();
        if self.revocation_list_blake3_hex != expected_rev {
            return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                context: format!(
                    "snapshot seq {} revocation_list_blake3_hex",
                    self.snapshot_seq
                ),
                expected: expected_rev,
                actual: self.revocation_list_blake3_hex.clone(),
            });
        }

        let expected_catalog = self.compute_catalog_blake3_hex();
        if self.catalog_blake3_hex != expected_catalog {
            return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} catalog_blake3_hex", self.snapshot_seq),
                expected: expected_catalog,
                actual: self.catalog_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModSandboxAttestationStoreError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION {
            return Err(ModSandboxAttestationStoreError::UnsupportedSchemaVersion {
                kind: "mod_sandbox_attestation_snapshot",
                found: self.schema_version,
                expected: MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(ModSandboxAttestationStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.bundles.len() > MOD_SANDBOX_ATTESTATION_MAX_BUNDLES {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "bundles",
                actual: self.bundles.len(),
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_BUNDLES,
            });
        }
        if self.revocations.len() > MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS {
            return Err(ModSandboxAttestationStoreError::LimitExceeded {
                field: "revocations",
                actual: self.revocations.len(),
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_REVOCATIONS,
            });
        }

        let mut seen_digests: BTreeSet<&str> = BTreeSet::new();
        for (idx, bundle) in self.bundles.iter().enumerate() {
            bundle.validate()?;
            if !seen_digests.insert(bundle.attestation_blake3_hex.as_str()) {
                return Err(ModSandboxAttestationStoreError::DuplicateBundleRecord {
                    attestation_blake3_hex: bundle.attestation_blake3_hex.clone(),
                });
            }
            if idx > 0 {
                let prev = &self.bundles[idx - 1];
                if prev.sort_key() >= bundle.sort_key() {
                    return Err(ModSandboxAttestationStoreError::EntriesNotCanonical {
                        list_name: "bundles",
                        previous: format!("{}:{}", prev.mod_id, prev.attestation_blake3_hex),
                        out_of_order: format!(
                            "{}:{}",
                            bundle.mod_id, bundle.attestation_blake3_hex
                        ),
                    });
                }
            }
        }

        for (idx, rev) in self.revocations.iter().enumerate() {
            rev.validate()?;
            if idx > 0 {
                let prev = &self.revocations[idx - 1];
                match prev.sort_key().cmp(&rev.sort_key()) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(ModSandboxAttestationStoreError::DuplicateRevocationEntry {
                            target_kind: rev.target_kind.as_str(),
                            target_value: rev.target_value.clone(),
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(ModSandboxAttestationStoreError::EntriesNotCanonical {
                            list_name: "revocations",
                            previous: format!(
                                "{}:{}",
                                prev.target_kind.as_str(),
                                prev.target_value
                            ),
                            out_of_order: format!(
                                "{}:{}",
                                rev.target_kind.as_str(),
                                rev.target_value
                            ),
                        });
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 按 `mod_id` 检索该 Mod 的全部合规证据包记录（保持规范升序）。
    #[must_use]
    pub fn bundles_for_mod(&self, mod_id: &str) -> Vec<&ModSandboxAttestationRecord> {
        self.bundles.iter().filter(|b| b.mod_id == mod_id).collect()
    }

    /// 按 `attestation_blake3_hex` 精确查找证据包记录。
    #[must_use]
    pub fn find_bundle_by_digest(
        &self,
        attestation_blake3_hex: &str,
    ) -> Option<&ModSandboxAttestationRecord> {
        let needle = attestation_blake3_hex.trim();
        self.bundles
            .iter()
            .find(|b| b.attestation_blake3_hex.eq_ignore_ascii_case(needle))
    }

    /// 返回在 `current_epoch` 对指定证据包生效的全部吊销条目（按规范顺序）。
    #[must_use]
    pub fn active_revocations_for_bundle(
        &self,
        bundle: &ModSandboxAttestationRecord,
        current_epoch: u64,
    ) -> Vec<&ModSandboxRevocationEntry> {
        self.revocations
            .iter()
            .filter(|rev| rev.is_active_at_epoch(current_epoch) && rev.matches_bundle(bundle))
            .collect()
    }

    /// 按证据包摘要在指定逻辑纪元下结合吊销清单与生效策略执行综合合规评估。
    #[must_use]
    pub fn evaluate_bundle_at_epoch(
        &self,
        attestation_blake3_hex: &str,
        current_epoch: u64,
        allow_warnings: bool,
    ) -> Option<ModSandboxAttestationEvaluation> {
        let bundle = self.find_bundle_by_digest(attestation_blake3_hex)?;
        let not_yet_valid = current_epoch < bundle.issued_epoch;
        let expired = current_epoch > bundle.valid_until_epoch;
        let verdict_blocked = bundle.verdict == ModSandboxVerdict::Block || bundle.block_count > 0;
        let verdict_warned = bundle.verdict == ModSandboxVerdict::Warn || bundle.warning_count > 0;

        let matched_revocations: Vec<ModSandboxRevocationEntry> = self
            .active_revocations_for_bundle(bundle, current_epoch)
            .into_iter()
            .cloned()
            .collect();

        let has_quarantine_rev = matched_revocations
            .iter()
            .any(|r| r.enforcement == ModSandboxRevocationEnforcement::QuarantineAndDeny);
        let has_hard_deny_rev = matched_revocations
            .iter()
            .any(|r| r.enforcement == ModSandboxRevocationEnforcement::HardDeny);
        let has_warn_rev = matched_revocations
            .iter()
            .any(|r| r.enforcement == ModSandboxRevocationEnforcement::WarnOnly);

        let decision = if has_quarantine_rev {
            ModSandboxAttestationComplianceDecision::QuarantineRequired
        } else if has_hard_deny_rev
            || not_yet_valid
            || expired
            || verdict_blocked
            || (!allow_warnings && (verdict_warned || has_warn_rev))
        {
            ModSandboxAttestationComplianceDecision::Deny
        } else if verdict_warned || has_warn_rev {
            ModSandboxAttestationComplianceDecision::AllowWithWarnings
        } else {
            ModSandboxAttestationComplianceDecision::Allow
        };

        Some(ModSandboxAttestationEvaluation {
            mod_id: bundle.mod_id.clone(),
            attestation_blake3_hex: bundle.attestation_blake3_hex.clone(),
            current_epoch,
            decision,
            not_yet_valid,
            expired,
            verdict_blocked,
            verdict_warned,
            matched_revocations,
        })
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, ModSandboxAttestationStoreError> {
        to_canonical_mod_sandbox_attestation_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSandboxAttestationStoreError> {
        to_canonical_mod_sandbox_attestation_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, ModSandboxAttestationStoreError> {
        to_canonical_mod_sandbox_attestation_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSandboxAttestationStoreError> {
        to_canonical_mod_sandbox_attestation_snapshot_json_into(self, out)
    }
}

/// 单条证据包或吊销条目的差异类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationDiffKind {
    /// 新增条目。
    Added,
    /// 移除条目。
    Removed,
    /// 修改条目。
    Modified,
}

impl ModSandboxAttestationDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 两版快照间单条证据包记录的差异明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationBundleDiff {
    /// Mod 标识符。
    pub mod_id: String,
    /// 证据包摘要。
    pub attestation_blake3_hex: String,
    /// 差异类别。
    pub kind: ModSandboxAttestationDiffKind,
    /// 变更前证据包记录（`Added` 时为 `None`）。
    pub before: Option<ModSandboxAttestationRecord>,
    /// 变更后证据包记录（`Removed` 时为 `None`）。
    pub after: Option<ModSandboxAttestationRecord>,
}

/// 两版快照间单条吊销清单条目的差异明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationDiff {
    /// 吊销目标类别。
    pub target_kind: ModSandboxRevocationTargetKind,
    /// 吊销目标值。
    pub target_value: String,
    /// 差异类别。
    pub kind: ModSandboxAttestationDiffKind,
    /// 变更前吊销条目（`Added` 时为 `None`）。
    pub before: Option<ModSandboxRevocationEntry>,
    /// 变更后吊销条目（`Removed` 时为 `None`）。
    pub after: Option<ModSandboxRevocationEntry>,
}

/// 两版 Mod 沙箱合规证据包与吊销清单快照的结构化差异审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准快照吊销纪元。
    pub from_revocation_epoch: u64,
    /// 目标快照吊销纪元。
    pub to_revocation_epoch: u64,
    /// 基准快照吊销清单摘要。
    pub from_revocation_list_blake3_hex: String,
    /// 目标快照吊销清单摘要。
    pub to_revocation_list_blake3_hex: String,
    /// 基准快照目录摘要。
    pub from_catalog_blake3_hex: String,
    /// 目标快照目录摘要。
    pub to_catalog_blake3_hex: String,
    /// 新增证据包数。
    pub added_bundle_count: usize,
    /// 移除证据包数。
    pub removed_bundle_count: usize,
    /// 修改证据包数。
    pub modified_bundle_count: usize,
    /// 保持不变证据包数。
    pub unchanged_bundle_count: usize,
    /// 新增吊销条目数。
    pub added_revocation_count: usize,
    /// 移除吊销条目数。
    pub removed_revocation_count: usize,
    /// 修改吊销条目数。
    pub modified_revocation_count: usize,
    /// 保持不变吊销条目数。
    pub unchanged_revocation_count: usize,
    /// 按 `(mod_id, attestation_blake3_hex)` 严格升序排列的证据包差异列表。
    pub bundle_diffs: Vec<ModSandboxAttestationBundleDiff>,
    /// 按 `(target_kind, target_value)` 严格升序排列的吊销清单差异列表。
    pub revocation_diffs: Vec<ModSandboxRevocationDiff>,
    /// 覆盖整个差异审计报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModSandboxAttestationDiff {
    /// 判断两版快照的证据包与吊销清单是否完全一致（忽略序号与吊销纪元本身）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bundle_diffs.is_empty()
            && self.revocation_diffs.is_empty()
            && self.from_revocation_epoch == self.to_revocation_epoch
    }
}

/// 对比任意两版合规证据包与吊销清单快照的差异，输出确定性差异审计报告。
pub fn diff_mod_sandbox_attestation_snapshots(
    before: &ModSandboxAttestationSnapshot,
    after: &ModSandboxAttestationSnapshot,
) -> Result<ModSandboxAttestationDiff, ModSandboxAttestationStoreError> {
    before.validate()?;
    after.validate()?;

    let mut before_bundles: BTreeMap<(&str, &str), &ModSandboxAttestationRecord> = BTreeMap::new();
    for b in &before.bundles {
        before_bundles.insert(b.sort_key(), b);
    }
    let mut after_bundles: BTreeMap<(&str, &str), &ModSandboxAttestationRecord> = BTreeMap::new();
    for b in &after.bundles {
        after_bundles.insert(b.sort_key(), b);
    }
    let mut all_bundle_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    all_bundle_keys.extend(before_bundles.keys().copied());
    all_bundle_keys.extend(after_bundles.keys().copied());

    let mut bundle_diffs = Vec::new();
    let mut added_bundle_count = 0usize;
    let mut removed_bundle_count = 0usize;
    let mut modified_bundle_count = 0usize;
    let mut unchanged_bundle_count = 0usize;

    for key in all_bundle_keys {
        match (before_bundles.get(&key), after_bundles.get(&key)) {
            (None, Some(&after_b)) => {
                added_bundle_count += 1;
                bundle_diffs.push(ModSandboxAttestationBundleDiff {
                    mod_id: after_b.mod_id.clone(),
                    attestation_blake3_hex: after_b.attestation_blake3_hex.clone(),
                    kind: ModSandboxAttestationDiffKind::Added,
                    before: None,
                    after: Some(after_b.clone()),
                });
            }
            (Some(&before_b), None) => {
                removed_bundle_count += 1;
                bundle_diffs.push(ModSandboxAttestationBundleDiff {
                    mod_id: before_b.mod_id.clone(),
                    attestation_blake3_hex: before_b.attestation_blake3_hex.clone(),
                    kind: ModSandboxAttestationDiffKind::Removed,
                    before: Some(before_b.clone()),
                    after: None,
                });
            }
            (Some(&before_b), Some(&after_b)) => {
                if before_b == after_b {
                    unchanged_bundle_count += 1;
                } else {
                    modified_bundle_count += 1;
                    bundle_diffs.push(ModSandboxAttestationBundleDiff {
                        mod_id: before_b.mod_id.clone(),
                        attestation_blake3_hex: before_b.attestation_blake3_hex.clone(),
                        kind: ModSandboxAttestationDiffKind::Modified,
                        before: Some(before_b.clone()),
                        after: Some(after_b.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut before_revs: BTreeMap<
        (ModSandboxRevocationTargetKind, &str),
        &ModSandboxRevocationEntry,
    > = BTreeMap::new();
    for r in &before.revocations {
        before_revs.insert(r.sort_key(), r);
    }
    let mut after_revs: BTreeMap<
        (ModSandboxRevocationTargetKind, &str),
        &ModSandboxRevocationEntry,
    > = BTreeMap::new();
    for r in &after.revocations {
        after_revs.insert(r.sort_key(), r);
    }
    let mut all_rev_keys: BTreeSet<(ModSandboxRevocationTargetKind, &str)> = BTreeSet::new();
    all_rev_keys.extend(before_revs.keys().copied());
    all_rev_keys.extend(after_revs.keys().copied());

    let mut revocation_diffs = Vec::new();
    let mut added_revocation_count = 0usize;
    let mut removed_revocation_count = 0usize;
    let mut modified_revocation_count = 0usize;
    let mut unchanged_revocation_count = 0usize;

    for key in all_rev_keys {
        match (before_revs.get(&key), after_revs.get(&key)) {
            (None, Some(&after_r)) => {
                added_revocation_count += 1;
                revocation_diffs.push(ModSandboxRevocationDiff {
                    target_kind: after_r.target_kind,
                    target_value: after_r.target_value.clone(),
                    kind: ModSandboxAttestationDiffKind::Added,
                    before: None,
                    after: Some(after_r.clone()),
                });
            }
            (Some(&before_r), None) => {
                removed_revocation_count += 1;
                revocation_diffs.push(ModSandboxRevocationDiff {
                    target_kind: before_r.target_kind,
                    target_value: before_r.target_value.clone(),
                    kind: ModSandboxAttestationDiffKind::Removed,
                    before: Some(before_r.clone()),
                    after: None,
                });
            }
            (Some(&before_r), Some(&after_r)) => {
                if before_r == after_r {
                    unchanged_revocation_count += 1;
                } else {
                    modified_revocation_count += 1;
                    revocation_diffs.push(ModSandboxRevocationDiff {
                        target_kind: before_r.target_kind,
                        target_value: before_r.target_value.clone(),
                        kind: ModSandboxAttestationDiffKind::Modified,
                        before: Some(before_r.clone()),
                        after: Some(after_r.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = ModSandboxAttestationDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_revocation_epoch: before.revocation_epoch,
        to_revocation_epoch: after.revocation_epoch,
        from_revocation_list_blake3_hex: before.revocation_list_blake3_hex.clone(),
        to_revocation_list_blake3_hex: after.revocation_list_blake3_hex.clone(),
        from_catalog_blake3_hex: before.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: after.catalog_blake3_hex.clone(),
        added_bundle_count,
        removed_bundle_count,
        modified_bundle_count,
        unchanged_bundle_count,
        added_revocation_count,
        removed_revocation_count,
        modified_revocation_count,
        unchanged_revocation_count,
        bundle_diffs,
        revocation_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationStoreConfig {
    /// 有界历史版本保留上限（`1..=MOD_SANDBOX_ATTESTATION_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=MOD_SANDBOX_ATTESTATION_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for ModSandboxAttestationStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_SANDBOX_ATTESTATION_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModSandboxAttestationStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), ModSandboxAttestationStoreError> {
        if self.max_history == 0 || self.max_history > MOD_SANDBOX_ATTESTATION_MAX_HISTORY_LIMIT {
            return Err(ModSandboxAttestationStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_SANDBOX_ATTESTATION_MAX_QUARANTINE_LIMIT
        {
            return Err(ModSandboxAttestationStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_SANDBOX_ATTESTATION_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModSandboxAttestationFaultInjection {
    /// 正常执行，不注入故障。
    #[default]
    None,
    /// 在临时文件写入并落盘后、原子替换生效前中止。
    FailBeforeReplace,
    /// 在 `.bak` 备份完成后、原子替换期间失败并立即从 `.bak` 回滚。
    FailDuringReplaceRollback,
    /// 模拟进程在替换中半写崩溃：保留 `.tmp` 与 `.bak` 并将主目标截断损坏，等待恢复。
    SimulateHalfWriteCrash,
}

/// 历史快照摘要条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 吊销清单逻辑纪元。
    pub revocation_epoch: u64,
    /// 证据包总数。
    pub bundle_count: usize,
    /// 吊销清单条目总数。
    pub revocation_count: usize,
    /// 吊销清单 BLAKE3 摘要。
    pub revocation_list_blake3_hex: String,
    /// 目录内容 BLAKE3 摘要。
    pub catalog_blake3_hex: String,
    /// 整档封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxAttestationSnapshotSummary {
    fn from_snapshot(snapshot: &ModSandboxAttestationSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            revocation_epoch: snapshot.revocation_epoch,
            bundle_count: snapshot.bundles.len(),
            revocation_count: snapshot.revocations.len(),
            revocation_list_blake3_hex: snapshot.revocation_list_blake3_hex.clone(),
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 保存前处于激活状态的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 生效的吊销清单逻辑纪元。
    pub revocation_epoch: u64,
    /// 吊销清单 BLAKE3 摘要。
    pub revocation_list_blake3_hex: String,
    /// 目录内容 BLAKE3 摘要。
    pub catalog_blake3_hex: String,
    /// 整档封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 本次因超出 `max_history` 被确定性淘汰的最旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 保存后磁盘保留的历史版本总数。
    pub retained_history_count: usize,
}

/// 回滚至历史版本后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效快照的吊销纪元。
    pub revocation_epoch: u64,
    /// 回滚后生效快照的吊销清单摘要。
    pub revocation_list_blake3_hex: String,
    /// 回滚后生效快照的目录摘要。
    pub catalog_blake3_hex: String,
    /// 回滚后生效快照的整档封装摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationQuarantineRecord {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标文件路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的错误码。
    pub error_code: &'static str,
    /// 触发隔离的诊断原因。
    pub reason: String,
}

/// 恢复来源枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAttestationRecoverySource {
    /// 主激活文件本身健康完整，无需恢复。
    PrimaryIntact,
    /// 磁盘无激活快照且无历史可恢复（空库）。
    Empty,
    /// 从 `.bak` 备份文件无损恢复。
    BackupFile,
    /// 隔离损坏主文件后降级恢复至最新有效历史版本。
    LatestValidHistory,
    /// 隔离损坏主文件后无有效备份或历史，安全降级为空状态。
    DegradedToEmpty,
}

/// 启动或损坏检测后的恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: ModSandboxAttestationRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModSandboxAttestationQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl ModSandboxAttestationRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                ModSandboxAttestationRecoverySource::BackupFile
                    | ModSandboxAttestationRecoverySource::LatestValidHistory
                    | ModSandboxAttestationRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<ModSandboxAttestationSnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<ModSandboxAttestationRecoveryReport>,
}

/// Mod 沙箱合规证据包与吊销清单原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationStore {
    root: PathBuf,
    config: ModSandboxAttestationStoreConfig,
}

impl ModSandboxAttestationStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModSandboxAttestationStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModSandboxAttestationStoreConfig,
    ) -> Result<Self, ModSandboxAttestationStoreError> {
        config.validate()?;
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    /// 返回存储根目录。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前生效的存储配置。
    #[must_use]
    pub const fn config(&self) -> ModSandboxAttestationStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_ATTESTATION_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_ATTESTATION_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_ATTESTATION_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{MOD_SANDBOX_ATTESTATION_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的合规证据包与吊销清单快照，同时校验序号单调性与吊销纪元防重放。
    pub fn save_snapshot(
        &self,
        snapshot: &ModSandboxAttestationSnapshot,
    ) -> Result<ModSandboxAttestationSaveReport, ModSandboxAttestationStoreError> {
        self.save_snapshot_with_fault(snapshot, ModSandboxAttestationFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModSandboxAttestationSnapshot,
        fault: ModSandboxAttestationFaultInjection,
    ) -> Result<ModSandboxAttestationSaveReport, ModSandboxAttestationStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(ModSandboxAttestationStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                if snapshot.revocation_epoch < current.revocation_epoch {
                    return Err(ModSandboxAttestationStoreError::RevocationEpochReplay {
                        current_epoch: current.revocation_epoch,
                        proposed_epoch: snapshot.revocation_epoch,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_rev_epoch = snapshot.revocation_epoch;
        let expected_rev_list = snapshot.revocation_list_blake3_hex.clone();
        let expected_catalog = snapshot.catalog_blake3_hex.clone();
        let expected_content = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_mod_sandbox_attestation_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_sandbox_attestation_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.revocation_epoch != expected_rev_epoch
                    || parsed.revocation_list_blake3_hex != expected_rev_list
                    || parsed.catalog_blake3_hex != expected_catalog
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={expected_seq}, rev_epoch={expected_rev_epoch}, rev_list={expected_rev_list}, catalog={expected_catalog}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, rev_epoch={}, rev_list={}, catalog={}, content={}",
                            parsed.snapshot_seq,
                            parsed.revocation_epoch,
                            parsed.revocation_list_blake3_hex,
                            parsed.catalog_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, ModSandboxAttestationStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(ModSandboxAttestationSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            revocation_epoch: snapshot.revocation_epoch,
            revocation_list_blake3_hex: snapshot.revocation_list_blake3_hex.clone(),
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    /// 严格加载当前生效的激活快照（若文件损坏或被篡改直接返回错误，不修改磁盘）。
    pub fn load_active(
        &self,
    ) -> Result<Option<ModSandboxAttestationSnapshot>, ModSandboxAttestationStoreError> {
        let active_path = self.active_snapshot_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&active_path, None)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前激活快照：若文件损坏、篡改或 schema 不兼容，自动隔离坏文件并安全降级恢复。
    pub fn load_active_safe(
        &self,
    ) -> Result<ModSandboxAttestationSafeLoadOutcome, ModSandboxAttestationStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(ModSandboxAttestationSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(ModSandboxAttestationSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(ModSandboxAttestationSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModSandboxAttestationSafeLoadOutcome {
                    snapshot,
                    recovery_report: Some(report),
                })
            }
        }
    }

    /// 按逻辑序号加载指定历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
        if sequence == 0 {
            return Err(ModSandboxAttestationStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(ModSandboxAttestationStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModSandboxAttestationSnapshotSummary>, ModSandboxAttestationStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(ModSandboxAttestationSnapshotSummary::from_snapshot(
                &snapshot,
            ));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效证据包与吊销清单至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<ModSandboxAttestationRollbackReport, ModSandboxAttestationStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, ModSandboxAttestationFaultInjection::None)
    }

    /// 带确定性故障注入的原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: ModSandboxAttestationFaultInjection,
    ) -> Result<ModSandboxAttestationRollbackReport, ModSandboxAttestationStoreError> {
        if target_seq == 0 {
            return Err(ModSandboxAttestationStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let expected_rev_list = target_snapshot.revocation_list_blake3_hex.clone();
        let expected_catalog = target_snapshot.catalog_blake3_hex.clone();
        let expected_content = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_mod_sandbox_attestation_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_sandbox_attestation_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq
                    || parsed.revocation_list_blake3_hex != expected_rev_list
                    || parsed.catalog_blake3_hex != expected_catalog
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={target_seq}, rev_list={expected_rev_list}, catalog={expected_catalog}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, rev_list={}, catalog={}, content={}",
                            parsed.snapshot_seq,
                            parsed.revocation_list_blake3_hex,
                            parsed.catalog_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(ModSandboxAttestationRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            revocation_epoch: target_snapshot.revocation_epoch,
            revocation_list_blake3_hex: target_snapshot.revocation_list_blake3_hex,
            catalog_blake3_hex: target_snapshot.catalog_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的证据包与吊销清单差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModSandboxAttestationDiff, ModSandboxAttestationStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_mod_sandbox_attestation_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, ModSandboxAttestationStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            ModSandboxAttestationStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModSandboxAttestationStoreError::io("read_quarantine_entry", &q_dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// 幂等启动恢复与损坏隔离：
    /// 1. 清理残留 `.tmp` 临时文件；
    /// 2. 扫描历史目录，隔离损坏/篡改文件并尽可能从 `.bak` 恢复；
    /// 3. 校验当前激活快照，若损坏/篡改则按内容哈希隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(
        &self,
    ) -> Result<ModSandboxAttestationRecoveryReport, ModSandboxAttestationStoreError> {
        let mut report = ModSandboxAttestationRecoveryReport {
            active_recovery_source: ModSandboxAttestationRecoverySource::Empty,
            active_seq: None,
            removed_temp_files: Vec::new(),
            cleaned_backups: Vec::new(),
            restored_history_sequences: Vec::new(),
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        };

        if !self.root.exists() {
            return Ok(report);
        }

        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        if history_dir.exists() {
            let candidate_seqs = collect_candidate_history_sequences(&history_dir)?;
            for seq in candidate_seqs {
                let primary_path = self.history_snapshot_path(seq);
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_check = if primary_exists {
                    Some(read_and_validate_snapshot(&primary_path, Some(seq)))
                } else {
                    None
                };

                match primary_check {
                    Some(Ok(_)) => {
                        if bak_exists {
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModSandboxAttestationStoreError::io(
                                    "remove_stale_history_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.cleaned_backups.push(bak_path.display().to_string());
                        }
                    }
                    Some(Err(primary_err)) => {
                        let rec = self.quarantine_corrupted_file(&primary_path, &primary_err)?;
                        report.quarantined_files.push(rec);

                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        ModSandboxAttestationStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModSandboxAttestationStoreError::io(
                                            "remove_restored_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                    None => {
                        if bak_exists {
                            match read_and_validate_snapshot(&bak_path, Some(seq)) {
                                Ok(_) => {
                                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                                        ModSandboxAttestationStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModSandboxAttestationStoreError::io(
                                            "remove_restored_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    report.restored_history_sequences.push(seq);
                                }
                                Err(bak_err) => {
                                    let bak_rec =
                                        self.quarantine_corrupted_file(&bak_path, &bak_err)?;
                                    report.quarantined_files.push(bak_rec);
                                }
                            }
                        }
                    }
                }
            }
        }

        let active_path = self.active_snapshot_path();
        let active_bak = self.active_backup_path();
        let active_exists = active_path.exists();
        let active_bak_exists = active_bak.exists();

        let active_check = if active_exists {
            Some(read_and_validate_snapshot(&active_path, None))
        } else {
            None
        };

        match active_check {
            Some(Ok(valid_active)) => {
                if active_bak_exists {
                    fs::remove_file(&active_bak).map_err(|err| {
                        ModSandboxAttestationStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = ModSandboxAttestationRecoverySource::PrimaryIntact;
                report.active_seq = Some(valid_active.snapshot_seq);
            }
            Some(Err(active_err)) => {
                let rec = self.quarantine_corrupted_file(&active_path, &active_err)?;
                report.quarantined_files.push(rec);
                self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
            }
            None => {
                if active_bak_exists {
                    self.restore_active_fallback(&active_path, &active_bak, &mut report)?;
                } else {
                    report.active_recovery_source = ModSandboxAttestationRecoverySource::Empty;
                    report.active_seq = None;
                }
            }
        }

        report.cleaned_backups.sort();
        report.restored_history_sequences.sort();
        report.pruned_quarantine_files = self.prune_quarantine()?;
        Ok(report)
    }

    fn restore_active_fallback(
        &self,
        active_path: &Path,
        active_bak: &Path,
        report: &mut ModSandboxAttestationRecoveryReport,
    ) -> Result<(), ModSandboxAttestationStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        ModSandboxAttestationStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        ModSandboxAttestationStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source = ModSandboxAttestationRecoverySource::BackupFile;
                    report.active_seq = Some(valid_bak.snapshot_seq);
                    return Ok(());
                }
                Err(bak_err) => {
                    let rec = self.quarantine_corrupted_file(active_bak, &bak_err)?;
                    report.quarantined_files.push(rec);
                }
            }
        }

        let history_dir = self.history_dir();
        if history_dir.exists() {
            let seqs = list_history_sequences_in_dir(&history_dir)?;
            for &seq in seqs.iter().rev() {
                let hist_path = self.history_snapshot_path(seq);
                if let Ok(valid_hist) = read_and_validate_snapshot(&hist_path, Some(seq)) {
                    let hist_bytes = fs::read(&hist_path).map_err(|err| {
                        ModSandboxAttestationStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        ModSandboxAttestationRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = ModSandboxAttestationRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &ModSandboxAttestationStoreError,
    ) -> Result<ModSandboxAttestationQuarantineRecord, ModSandboxAttestationStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            ModSandboxAttestationStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            ModSandboxAttestationStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{MOD_SANDBOX_ATTESTATION_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            ModSandboxAttestationStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(ModSandboxAttestationQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), ModSandboxAttestationStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            ModSandboxAttestationStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            ModSandboxAttestationStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, ModSandboxAttestationStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        if seqs.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = seqs.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for seq in seqs {
            if pruned.len() >= excess {
                break;
            }
            if protected_seq == Some(seq) {
                continue;
            }
            let path = self.history_snapshot_path(seq);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModSandboxAttestationStoreError::io("prune_old_history_snapshot", &path, &err)
                })?;
            }
            let bak = backup_path_for(&path);
            if bak.exists() {
                let _ = fs::remove_file(&bak);
            }
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModSandboxAttestationStoreError> {
        let names = self.list_quarantined_files()?;
        if names.len() <= self.config.max_quarantine_files {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine_files;
        let q_dir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = q_dir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModSandboxAttestationStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 将合规证据包与吊销清单快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_mod_sandbox_attestation_snapshot_ron(
    snapshot: &ModSandboxAttestationSnapshot,
) -> Result<String, ModSandboxAttestationStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_sandbox_attestation_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将合规证据包与吊销清单快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_sandbox_attestation_snapshot_ron_into(
    snapshot: &ModSandboxAttestationSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAttestationStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        ModSandboxAttestationStoreError::RonCodec {
            context: format!(
                "serialize attestation snapshot seq {}",
                snapshot.snapshot_seq
            ),
            message: err.to_string(),
        }
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 从 RON 字符串严格解析并校验合规证据包与吊销清单快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_sandbox_attestation_snapshot_ron_str(
    input: &str,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    if input.len() > MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "mod_sandbox_attestation_snapshot")?;
    let snapshot: ModSandboxAttestationSnapshot =
        ron::from_str(input).map_err(|err| ModSandboxAttestationStoreError::RonCodec {
            context: String::from("mod_sandbox_attestation_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验合规证据包与吊销清单快照。
pub fn parse_mod_sandbox_attestation_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    if bytes.len() > MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModSandboxAttestationStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_sandbox_attestation_snapshot_ron_str(text)
}

/// 将合规证据包与吊销清单快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_mod_sandbox_attestation_snapshot_json(
    snapshot: &ModSandboxAttestationSnapshot,
) -> Result<String, ModSandboxAttestationStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_sandbox_attestation_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将合规证据包与吊销清单快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_sandbox_attestation_snapshot_json_into(
    snapshot: &ModSandboxAttestationSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAttestationStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    let _ = writeln!(out, "\"revocation_epoch\": {},", snapshot.revocation_epoch);

    write_indent(out, 2);
    out.push_str("\"bundles\": ");
    write_bundles_json(out, &snapshot.bundles, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"revocations\": ");
    write_revocations_json(out, &snapshot.revocations, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &snapshot.tags, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &snapshot.metadata, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"revocation_list_blake3_hex\": ");
    write_json_string(out, &snapshot.revocation_list_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"catalog_blake3_hex\": ");
    write_json_string(out, &snapshot.catalog_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

/// 从 JSON 字符串严格解析并校验合规证据包与吊销清单快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_sandbox_attestation_snapshot_json_str(
    input: &str,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    if input.len() > MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "mod_sandbox_attestation_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验合规证据包与吊销清单快照。
pub fn parse_mod_sandbox_attestation_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    if bytes.len() > MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_ATTESTATION_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModSandboxAttestationStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_sandbox_attestation_snapshot_json_str(text)
}

fn normalize_lf(raw: &str) -> String {
    if !raw.contains('\r') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_trimmed(raw: &str) -> String {
    normalize_lf(raw.trim())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxAttestationStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModSandboxAttestationStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), ModSandboxAttestationStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(ModSandboxAttestationStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(ModSandboxAttestationStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), ModSandboxAttestationStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModSandboxAttestationStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(ModSandboxAttestationStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(ModSandboxAttestationStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(ModSandboxAttestationStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    encode_len(out, set.len());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_bundle_record_body(out: &mut Vec<u8>, record: &ModSandboxAttestationRecord) {
    encode_str(out, &record.mod_id);
    encode_str(out, record.package_kind.as_str());
    encode_str(out, &record.issuer_id);
    encode_u64(out, record.issued_epoch);
    encode_u64(out, record.valid_until_epoch);
    encode_str(out, record.policy_preset.as_str());
    encode_str(out, &record.policy_blake3_hex);
    encode_str(out, &record.package_blake3_hex);
    encode_str(out, &record.audit_report_blake3_hex);
    encode_str(out, record.verdict.as_str());
    encode_u64(out, record.warning_count);
    encode_u64(out, record.block_count);
    encode_str_set(out, &record.audited_paths);
    encode_len(out, record.tags.len());
    for (k, v) in &record.tags {
        encode_str(out, k);
        encode_str(out, v);
    }
    encode_str(out, &record.attestation_blake3_hex);
}

fn encode_revocation_entry_body(out: &mut Vec<u8>, rev: &ModSandboxRevocationEntry) {
    out.push(rev.target_kind.digest_tag());
    encode_str(out, &rev.target_value);
    out.push(rev.reason.digest_tag());
    out.push(rev.enforcement.digest_tag());
    encode_u64(out, rev.effective_from_epoch);
    match rev.expires_at_epoch {
        Some(expires) => {
            out.push(1);
            encode_u64(out, expires);
        }
        None => out.push(0),
    }
    encode_str(out, &rev.revoked_by);
    encode_str(out, &rev.detail);
}

fn compute_diff_blake3_hex(diff: &ModSandboxAttestationDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_u64(&mut scratch, diff.from_revocation_epoch);
    encode_u64(&mut scratch, diff.to_revocation_epoch);
    encode_str(&mut scratch, &diff.from_revocation_list_blake3_hex);
    encode_str(&mut scratch, &diff.to_revocation_list_blake3_hex);
    encode_str(&mut scratch, &diff.from_catalog_blake3_hex);
    encode_str(&mut scratch, &diff.to_catalog_blake3_hex);
    encode_len(&mut scratch, diff.added_bundle_count);
    encode_len(&mut scratch, diff.removed_bundle_count);
    encode_len(&mut scratch, diff.modified_bundle_count);
    encode_len(&mut scratch, diff.unchanged_bundle_count);
    encode_len(&mut scratch, diff.added_revocation_count);
    encode_len(&mut scratch, diff.removed_revocation_count);
    encode_len(&mut scratch, diff.modified_revocation_count);
    encode_len(&mut scratch, diff.unchanged_revocation_count);

    encode_len(&mut scratch, diff.bundle_diffs.len());
    for item in &diff.bundle_diffs {
        encode_str(&mut scratch, &item.mod_id);
        encode_str(&mut scratch, &item.attestation_blake3_hex);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(rec) => {
                scratch.push(1);
                encode_str(&mut scratch, &rec.record_blake3_hex);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(rec) => {
                scratch.push(1);
                encode_str(&mut scratch, &rec.record_blake3_hex);
            }
            None => scratch.push(0),
        }
    }

    encode_len(&mut scratch, diff.revocation_diffs.len());
    for item in &diff.revocation_diffs {
        scratch.push(item.target_kind.digest_tag());
        encode_str(&mut scratch, &item.target_value);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(rev) => {
                scratch.push(1);
                encode_str(&mut scratch, &rev.tombstone_blake3_hex);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(rev) => {
                scratch.push(1);
                encode_str(&mut scratch, &rev.tombstone_blake3_hex);
            }
            None => scratch.push(0),
        }
    }

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| ModSandboxAttestationStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_mod_sandbox_attestation_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(ModSandboxAttestationStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_SANDBOX_ATTESTATION_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModSandboxAttestationStoreError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        ModSandboxAttestationStoreError::io("read_dir_for_tmp_cleanup", dir, &err)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModSandboxAttestationStoreError::io("read_tmp_cleanup_entry", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_SANDBOX_ATTESTATION_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModSandboxAttestationStoreError::io("remove_stale_tmp", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, ModSandboxAttestationStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModSandboxAttestationStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModSandboxAttestationStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(MOD_SANDBOX_ATTESTATION_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

fn collect_candidate_history_sequences(
    dir: &Path,
) -> Result<BTreeSet<u64>, ModSandboxAttestationStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext =
        format!("{MOD_SANDBOX_ATTESTATION_FILE_EXTENSION}{MOD_SANDBOX_ATTESTATION_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| ModSandboxAttestationStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModSandboxAttestationStoreError::io("scan_history_entry", dir, &err))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&bak_ext))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        } else if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(MOD_SANDBOX_ATTESTATION_FILE_EXTENSION))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            seqs.insert(seq);
        }
    }
    Ok(seqs)
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModSandboxAttestationStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-sandbox-attestation-")
        .suffix(MOD_SANDBOX_ATTESTATION_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModSandboxAttestationStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModSandboxAttestationStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModSandboxAttestationStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModSandboxAttestationStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModSandboxAttestationStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(ModSandboxAttestationStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModSandboxAttestationStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModSandboxAttestationStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModSandboxAttestationStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModSandboxAttestationStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModSandboxAttestationFaultInjection,
    verify_readback: F,
) -> Result<(), ModSandboxAttestationStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModSandboxAttestationStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModSandboxAttestationStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModSandboxAttestationStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModSandboxAttestationFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModSandboxAttestationStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(ModSandboxAttestationStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModSandboxAttestationFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            ModSandboxAttestationStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModSandboxAttestationStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModSandboxAttestationStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModSandboxAttestationFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAttestationStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAttestationStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModSandboxAttestationStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAttestationStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModSandboxAttestationStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModSandboxAttestationStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModSandboxAttestationStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModSandboxAttestationStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModSandboxAttestationStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModSandboxAttestationStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModSandboxAttestationStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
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

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = values.len();
    for (idx, value) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, value);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_bundles_json(out: &mut String, bundles: &[ModSandboxAttestationRecord], indent: usize) {
    if bundles.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = bundles.len();
    for (idx, b) in bundles.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &b.mod_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"package_kind\": ");
        write_json_string(out, b.package_kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"issuer_id\": ");
        write_json_string(out, &b.issuer_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"issued_epoch\": {},", b.issued_epoch);

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"valid_until_epoch\": {},", b.valid_until_epoch);

        write_indent(out, indent + 4);
        out.push_str("\"policy_preset\": ");
        write_json_string(out, b.policy_preset.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"policy_blake3_hex\": ");
        write_json_string(out, &b.policy_blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"package_blake3_hex\": ");
        write_json_string(out, &b.package_blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"audit_report_blake3_hex\": ");
        write_json_string(out, &b.audit_report_blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"verdict\": ");
        write_json_string(out, b.verdict.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"warning_count\": {},", b.warning_count);

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"block_count\": {},", b.block_count);

        write_indent(out, indent + 4);
        out.push_str("\"audited_paths\": ");
        write_string_set_json(out, &b.audited_paths, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"tags\": ");
        write_string_map_json(out, &b.tags, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"attestation_blake3_hex\": ");
        write_json_string(out, &b.attestation_blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"record_blake3_hex\": ");
        write_json_string(out, &b.record_blake3_hex);
        out.push('\n');

        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_revocations_json(
    out: &mut String,
    revocations: &[ModSandboxRevocationEntry],
    indent: usize,
) {
    if revocations.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = revocations.len();
    for (idx, r) in revocations.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"target_kind\": ");
        write_json_string(out, r.target_kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"target_value\": ");
        write_json_string(out, &r.target_value);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"reason\": ");
        write_json_string(out, r.reason.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"enforcement\": ");
        write_json_string(out, r.enforcement.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"effective_from_epoch\": {},", r.effective_from_epoch);

        write_indent(out, indent + 4);
        out.push_str("\"expires_at_epoch\": ");
        match r.expires_at_epoch {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"revoked_by\": ");
        write_json_string(out, &r.revoked_by);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"detail\": ");
        write_json_string(out, &r.detail);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"tombstone_blake3_hex\": ");
        write_json_string(out, &r.tombstone_blake3_hex);
        out.push('\n');

        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModSandboxAttestationStoreError {
        ModSandboxAttestationStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: message.into(),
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

    fn parse_root(&mut self) -> Result<JsonValue, ModSandboxAttestationStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAttestationStoreError> {
        if depth > self.max_depth {
            return Err(ModSandboxAttestationStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool)
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(self.err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            ))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ModSandboxAttestationStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAttestationStoreError> {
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
                return Err(self.err(format!("expected `:` at byte {}", self.pos)));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected `,` or `}}` at byte {}", self.pos))),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAttestationStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value(depth)?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected `,` or `]` at byte {}", self.pos))),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err(format!("expected string at byte {}", self.pos)));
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
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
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
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                self.err(format!("invalid unicode escape \\u{code:04x}"))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(
                                self.err(format!("invalid JSON escape `\\{}`", other as char))
                            );
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(
                        self.err(format!("unescaped control character at byte {}", self.pos))
                    );
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in JSON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ModSandboxAttestationStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, ModSandboxAttestationStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(self.err(format!("invalid integer at byte {start}")));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| self.err(format!("integer out of range `{slice}`")))?;
        Ok(JsonValue::Int(num))
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModSandboxAttestationStoreError {
    ModSandboxAttestationStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModSandboxAttestationStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown field `{key}`")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, ModSandboxAttestationStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a str, ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_opt_u64(
    value: &JsonValue,
    field: &str,
) -> Result<Option<u64>, ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) => u64::try_from(*n)
            .map(Some)
            .map_err(|_| json_err(field, "invalid u64")),
        JsonValue::Bool | JsonValue::Str(_) | JsonValue::Array(_) | JsonValue::Object(_) => {
            Err(json_err(field, "expected u64 or null"))
        }
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], ModSandboxAttestationStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_str_set_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, ModSandboxAttestationStoreError> {
    let items = expect_array(value, field)?;
    let mut out = BTreeSet::new();
    for item in items {
        out.insert(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_str_map_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeMap<String, String>, ModSandboxAttestationStoreError> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), expect_str(v, field)?.to_owned());
    }
    Ok(out)
}

fn parse_package_kind(
    raw: &str,
    context: &str,
) -> Result<ModSandboxPackageKind, ModSandboxAttestationStoreError> {
    match raw {
        "FullBundle" => Ok(ModSandboxPackageKind::FullBundle),
        "DeltaPatch" => Ok(ModSandboxPackageKind::DeltaPatch),
        other => Err(json_err(
            context,
            format!("unknown ModSandboxPackageKind `{other}`"),
        )),
    }
}

fn parse_policy_preset(
    raw: &str,
    context: &str,
) -> Result<ModSandboxPolicyPreset, ModSandboxAttestationStoreError> {
    match raw {
        "Strict" => Ok(ModSandboxPolicyPreset::Strict),
        "Standard" => Ok(ModSandboxPolicyPreset::Standard),
        "Permissive" => Ok(ModSandboxPolicyPreset::Permissive),
        "Custom" => Ok(ModSandboxPolicyPreset::Custom),
        other => Err(json_err(
            context,
            format!("unknown ModSandboxPolicyPreset `{other}`"),
        )),
    }
}

fn parse_verdict(
    raw: &str,
    context: &str,
) -> Result<ModSandboxVerdict, ModSandboxAttestationStoreError> {
    match raw {
        "Pass" => Ok(ModSandboxVerdict::Pass),
        "Warn" => Ok(ModSandboxVerdict::Warn),
        "Block" => Ok(ModSandboxVerdict::Block),
        other => Err(json_err(
            context,
            format!("unknown ModSandboxVerdict `{other}`"),
        )),
    }
}

fn decode_bundle_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxAttestationRecord, ModSandboxAttestationStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "issuer_id",
            "issued_epoch",
            "valid_until_epoch",
            "policy_preset",
            "policy_blake3_hex",
            "package_blake3_hex",
            "audit_report_blake3_hex",
            "verdict",
            "warning_count",
            "block_count",
            "audited_paths",
            "tags",
            "attestation_blake3_hex",
            "record_blake3_hex",
        ],
        context,
    )?;

    Ok(ModSandboxAttestationRecord {
        mod_id: expect_str(req_field(obj, "mod_id", context)?, "bundle.mod_id")?.to_owned(),
        package_kind: parse_package_kind(
            expect_str(
                req_field(obj, "package_kind", context)?,
                "bundle.package_kind",
            )?,
            context,
        )?,
        issuer_id: expect_str(req_field(obj, "issuer_id", context)?, "bundle.issuer_id")?
            .to_owned(),
        issued_epoch: expect_u64(
            req_field(obj, "issued_epoch", context)?,
            "bundle.issued_epoch",
        )?,
        valid_until_epoch: expect_u64(
            req_field(obj, "valid_until_epoch", context)?,
            "bundle.valid_until_epoch",
        )?,
        policy_preset: parse_policy_preset(
            expect_str(
                req_field(obj, "policy_preset", context)?,
                "bundle.policy_preset",
            )?,
            context,
        )?,
        policy_blake3_hex: expect_str(
            req_field(obj, "policy_blake3_hex", context)?,
            "bundle.policy_blake3_hex",
        )?
        .to_owned(),
        package_blake3_hex: expect_str(
            req_field(obj, "package_blake3_hex", context)?,
            "bundle.package_blake3_hex",
        )?
        .to_owned(),
        audit_report_blake3_hex: expect_str(
            req_field(obj, "audit_report_blake3_hex", context)?,
            "bundle.audit_report_blake3_hex",
        )?
        .to_owned(),
        verdict: parse_verdict(
            expect_str(req_field(obj, "verdict", context)?, "bundle.verdict")?,
            context,
        )?,
        warning_count: expect_u64(
            req_field(obj, "warning_count", context)?,
            "bundle.warning_count",
        )?,
        block_count: expect_u64(
            req_field(obj, "block_count", context)?,
            "bundle.block_count",
        )?,
        audited_paths: decode_str_set_json(
            req_field(obj, "audited_paths", context)?,
            "bundle.audited_paths",
        )?,
        tags: decode_str_map_json(req_field(obj, "tags", context)?, "bundle.tags")?,
        attestation_blake3_hex: expect_str(
            req_field(obj, "attestation_blake3_hex", context)?,
            "bundle.attestation_blake3_hex",
        )?
        .to_owned(),
        record_blake3_hex: expect_str(
            req_field(obj, "record_blake3_hex", context)?,
            "bundle.record_blake3_hex",
        )?
        .to_owned(),
    })
}

fn decode_revocation_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxRevocationEntry, ModSandboxAttestationStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "target_kind",
            "target_value",
            "reason",
            "enforcement",
            "effective_from_epoch",
            "expires_at_epoch",
            "revoked_by",
            "detail",
            "tombstone_blake3_hex",
        ],
        context,
    )?;

    Ok(ModSandboxRevocationEntry {
        target_kind: ModSandboxRevocationTargetKind::from_json_str(
            expect_str(
                req_field(obj, "target_kind", context)?,
                "revocation.target_kind",
            )?,
            context,
        )?,
        target_value: expect_str(
            req_field(obj, "target_value", context)?,
            "revocation.target_value",
        )?
        .to_owned(),
        reason: ModSandboxRevocationReason::from_json_str(
            expect_str(req_field(obj, "reason", context)?, "revocation.reason")?,
            context,
        )?,
        enforcement: ModSandboxRevocationEnforcement::from_json_str(
            expect_str(
                req_field(obj, "enforcement", context)?,
                "revocation.enforcement",
            )?,
            context,
        )?,
        effective_from_epoch: expect_u64(
            req_field(obj, "effective_from_epoch", context)?,
            "revocation.effective_from_epoch",
        )?,
        expires_at_epoch: expect_opt_u64(
            req_field(obj, "expires_at_epoch", context)?,
            "revocation.expires_at_epoch",
        )?,
        revoked_by: expect_str(
            req_field(obj, "revoked_by", context)?,
            "revocation.revoked_by",
        )?
        .to_owned(),
        detail: expect_str(req_field(obj, "detail", context)?, "revocation.detail")?.to_owned(),
        tombstone_blake3_hex: expect_str(
            req_field(obj, "tombstone_blake3_hex", context)?,
            "revocation.tombstone_blake3_hex",
        )?
        .to_owned(),
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxAttestationSnapshot, ModSandboxAttestationStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "revocation_epoch",
            "bundles",
            "revocations",
            "tags",
            "metadata",
            "revocation_list_blake3_hex",
            "catalog_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let revocation_epoch = expect_u64(
        req_field(obj, "revocation_epoch", context)?,
        "revocation_epoch",
    )?;

    let bundles_arr = expect_array(req_field(obj, "bundles", context)?, "bundles")?;
    let mut bundles = Vec::with_capacity(bundles_arr.len());
    for item in bundles_arr {
        bundles.push(decode_bundle_json(item, "bundles[]")?);
    }

    let revocations_arr = expect_array(req_field(obj, "revocations", context)?, "revocations")?;
    let mut revocations = Vec::with_capacity(revocations_arr.len());
    for item in revocations_arr {
        revocations.push(decode_revocation_json(item, "revocations[]")?);
    }

    let tags = decode_str_set_json(req_field(obj, "tags", context)?, "tags")?;
    let metadata = decode_str_map_json(req_field(obj, "metadata", context)?, "metadata")?;

    let revocation_list_blake3_hex = expect_str(
        req_field(obj, "revocation_list_blake3_hex", context)?,
        "revocation_list_blake3_hex",
    )?
    .to_owned();
    let catalog_blake3_hex = expect_str(
        req_field(obj, "catalog_blake3_hex", context)?,
        "catalog_blake3_hex",
    )?
    .to_owned();
    let content_blake3_hex = expect_str(
        req_field(obj, "content_blake3_hex", context)?,
        "content_blake3_hex",
    )?
    .to_owned();

    Ok(ModSandboxAttestationSnapshot {
        schema_version,
        snapshot_seq,
        revocation_epoch,
        bundles,
        revocations,
        tags,
        metadata,
        revocation_list_blake3_hex,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

//! Mod 沙箱安全证明与信任基线增量补丁校验引擎（Spec #293）。
//!
//! 本模块直接配对 [`crate::mod_sandbox_attestation`]（[`ModSandboxAttestationBundle`]、
//! [`ModSandboxRevocationList`]）与 [`crate::mod_manifest::ModId`]，提供确定性、零浮点、
//! 零墙钟、零新增依赖的信任基线快照模型、增量补丁规划、离线预检与结构化诊断、原子应用及
//! 单步可逆回滚能力：
//! - **强类型确定性模型**：全程 `BTreeMap`/`BTreeSet`、零浮点、零墙钟（仅逻辑单调序列号与
//!   `logical_patch_version >= 1`），对外 DTO 统一 `#[serde(deny_unknown_fields)]`；
//! - **确定性规划器**：[`plan_mod_sandbox_attestation_delta`] 计算基线与目标信任基线快照之间的
//!   规范有序增量补丁（信任锚、安全证明记录、签名/证书信任链约束、撤销条目及全局最低信任等级），
//!   附带内层载荷与外层封套双层域分离 BLAKE3 摘要以及幂等空补丁判定；
//! - **离线预检与结构化诊断**：[`diagnose_mod_sandbox_attestation_delta`] 与
//!   [`verify_mod_sandbox_attestation_delta`] 在不修改基线的前提下输出稳定排序的结构化诊断，
//!   拦截基线摘要漂移、内/外层 BLAKE3 篡改、重复/乱序操作、签名策略或信任等级非法降级、
//!   撤销列表回退或解除高危撤销项越权、受保护核心信任锚/证明越权删改及序列号/版本倒退；
//! - **原子应用与单步可逆回滚**：[`apply_mod_sandbox_attestation_delta`] 与
//!   [`apply_mod_sandbox_attestation_delta_rollback`] 保证失败时零副作用、回滚后与原基线逐字节一致；
//! - **规范 LF RON / JSON 往返与缓冲复用**：拒绝未知字段与 JSON 重复键，提供
//!   `*_into(&mut String)` 缓冲复用导出接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::ModId;
use crate::mod_sandbox_attestation::{ModSandboxAttestationBundle, ModSandboxRevocationList};

/// Mod 沙箱安全证明与信任基线增量补丁引擎当前支持的模式版本号。
pub const MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_MOD_SANDBOX_ATTESTATION_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// 证书/信任链最大允许深度。
pub const MAX_MOD_SANDBOX_TRUST_CHAIN_DEPTH: u32 = 8;

/// 信任基线快照 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_TRUST_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-trust-baseline:v1\0";

/// 增量补丁内层载荷 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-delta-payload:v1\0";

/// 增量补丁外层封套 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-delta-patch:v1\0";

/// 离线预检验证报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-delta-verification:v1\0";

/// 单步逆向回滚计划 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-delta-rollback:v1\0";

/// 离线结构化诊断报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-delta-diagnostic:v1\0";

const IDENTIFIER_MIN_LEN: usize = 2;
const IDENTIFIER_MAX_LEN: usize = 64;
const MAX_ISSUER_LEN: usize = 128;
const MAX_REASON_LEN: usize = 512;
const MAX_PREFIX_LEN: usize = 64;
const MAX_JSON_DEPTH: usize = 64;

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

/// Mod 沙箱安全证明与信任基线增量补丁引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    /// 序列化载荷超出大小上限。
    SizeLimitExceeded { bytes: usize, max_bytes: usize },
    /// 反序列化失败。
    Deserialize {
        format: &'static str,
        message: String,
    },
    /// 逻辑补丁版本号非法（必须 >= 1）。
    InvalidPatchVersion { version: u64 },
    /// 逻辑基线序列号非法（必须 >= 1）。
    InvalidBaselineSequence { sequence: u64 },
    /// 逻辑基线序列号发生倒退。
    SequenceRegression {
        base_sequence: u64,
        target_sequence: u64,
    },
    /// 标识符格式非法。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// `ModId` 非法。
    InvalidModId { mod_id: String },
    /// 证明有效期窗口倒挂（`issued_epoch > valid_until_epoch`）。
    InvalidEpochWindow {
        mod_id: String,
        issued_epoch: u64,
        valid_until_epoch: u64,
    },
    /// 证书/信任链约束违反。
    TrustChainConstraintViolation { subject: String, reason: String },
    /// 未经审批降级信任等级。
    TrustTierDowngradeUnapproved {
        subject: String,
        from: ModSandboxTrustTier,
        to: ModSandboxTrustTier,
    },
    /// 未经审批降级签名策略。
    SignaturePolicyDowngradeUnapproved {
        subject: String,
        from: ModSandboxSignaturePolicy,
        to: ModSandboxSignaturePolicy,
    },
    /// 未经审批删改受保护的核心信任锚或核心安全证明。
    ProtectedCoreMutationUnapproved {
        scope: &'static str,
        target: String,
        reason: String,
    },
    /// 未经审批回退撤销列表或解除/降级已撤销高危项。
    RevocationRollbackUnapproved {
        target: String,
        severity: ModSandboxRevocationSeverity,
        reason: String,
    },
    /// 基线快照自身完整性校验失败。
    BaseSnapshotInvalid { reason: String },
    /// 基线 `baseline_id` 与补丁期望不符。
    BaseBaselineIdMismatch { expected: String, actual: String },
    /// 基线 `baseline_sequence` 与补丁期望不符。
    BaseSequenceMismatch { expected: u64, actual: u64 },
    /// 基线快照 BLAKE3 摘要漂移。
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 模拟应用后的目标快照摘要与补丁声明不符。
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 内层载荷域分离 BLAKE3 摘要篡改。
    PayloadDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 快照、外层补丁封套或回滚计划的域分离自摘要篡改。
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    /// 存在重复的增量操作。
    DuplicateOperation { scope: &'static str, key: String },
    /// 删除或修改的目标不存在。
    UnknownTarget { scope: &'static str, key: String },
    /// 增量操作前置条件漂移。
    PreconditionDrift { subject: String, reason: String },
    /// 增量条目未按规范顺序严格递增排列。
    NonCanonicalOrder { message: String },
    /// 增量条目结构非法。
    InvalidDeltaEntry { subject: String, reason: String },
    /// 补丁统计计数与明细不一致。
    StatsMismatch { reason: String },
}

impl fmt::Display for ModSandboxAttestationDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox attestation delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod sandbox attestation delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod sandbox attestation delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidBaselineSequence { sequence } => {
                write!(f, "baseline sequence must be >= 1, got {sequence}")
            }
            Self::SequenceRegression {
                base_sequence,
                target_sequence,
            } => write!(
                f,
                "baseline sequence regression: target_sequence ({target_sequence}) < base_sequence ({base_sequence})"
            ),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::InvalidModId { mod_id } => {
                write!(
                    f,
                    "invalid mod id `{mod_id}` in mod sandbox attestation delta"
                )
            }
            Self::InvalidEpochWindow {
                mod_id,
                issued_epoch,
                valid_until_epoch,
            } => write!(
                f,
                "invalid epoch window for mod `{mod_id}`: issued_epoch ({issued_epoch}) > valid_until_epoch ({valid_until_epoch})"
            ),
            Self::TrustChainConstraintViolation { subject, reason } => {
                write!(
                    f,
                    "trust chain constraint violation at `{subject}`: {reason}"
                )
            }
            Self::TrustTierDowngradeUnapproved { subject, from, to } => write!(
                f,
                "unapproved trust tier downgrade at `{subject}`: `{}` -> `{}`",
                from.as_str(),
                to.as_str()
            ),
            Self::SignaturePolicyDowngradeUnapproved { subject, from, to } => write!(
                f,
                "unapproved signature policy downgrade at `{subject}`: `{}` -> `{}`",
                from.as_str(),
                to.as_str()
            ),
            Self::ProtectedCoreMutationUnapproved {
                scope,
                target,
                reason,
            } => write!(
                f,
                "unapproved protected core mutation on `{scope}` `{target}`: {reason}"
            ),
            Self::RevocationRollbackUnapproved {
                target,
                severity,
                reason,
            } => write!(
                f,
                "unapproved revocation rollback on `{target}` (severity `{}`): {reason}",
                severity.as_str()
            ),
            Self::BaseSnapshotInvalid { reason } => {
                write!(f, "base trust baseline snapshot is invalid: {reason}")
            }
            Self::BaseBaselineIdMismatch { expected, actual } => write!(
                f,
                "base baseline_id mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseSequenceMismatch { expected, actual } => write!(
                f,
                "base baseline_sequence mismatch: expected {expected}, actual {actual}"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base trust baseline digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target trust baseline digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PayloadDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "attestation delta payload digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::DuplicateOperation { scope, key } => {
                write!(f, "duplicate delta operation in `{scope}` for `{key}`")
            }
            Self::UnknownTarget { scope, key } => {
                write!(f, "unknown target `{key}` in `{scope}`")
            }
            Self::PreconditionDrift { subject, reason } => {
                write!(f, "precondition drift at `{subject}`: {reason}")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical attestation delta ordering: {message}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "attestation delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for ModSandboxAttestationDeltaError {}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxAttestationDeltaOpKind {
    /// 新增条目。
    Add,
    /// 更新已有条目。
    Modify,
    /// 移除已有条目。
    Remove,
}

impl ModSandboxAttestationDeltaOpKind {
    /// 返回稳定字符串名称。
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
            other => Err(format!(
                "unknown ModSandboxAttestationDeltaOpKind `{other}`"
            )),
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

/// Mod 沙箱信任等级（按安全强度严格全序递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxTrustTier {
    Untrusted,
    Community,
    Verified,
    Official,
    CoreSystem,
}

impl ModSandboxTrustTier {
    /// 返回稳定字符串名称。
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Untrusted" => Ok(Self::Untrusted),
            "Community" => Ok(Self::Community),
            "Verified" => Ok(Self::Verified),
            "Official" => Ok(Self::Official),
            "CoreSystem" => Ok(Self::CoreSystem),
            other => Err(format!("unknown ModSandboxTrustTier `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Untrusted => 1,
            Self::Community => 2,
            Self::Verified => 3,
            Self::Official => 4,
            Self::CoreSystem => 5,
        }
    }
}

/// 签名与证书校验策略强度（按安全强度严格全序递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxSignaturePolicy {
    DigestOnly,
    Ed25519,
    Ed25519MultiSig,
    HardwareRooted,
}

impl ModSandboxSignaturePolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigestOnly => "DigestOnly",
            Self::Ed25519 => "Ed25519",
            Self::Ed25519MultiSig => "Ed25519MultiSig",
            Self::HardwareRooted => "HardwareRooted",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "DigestOnly" => Ok(Self::DigestOnly),
            "Ed25519" => Ok(Self::Ed25519),
            "Ed25519MultiSig" => Ok(Self::Ed25519MultiSig),
            "HardwareRooted" => Ok(Self::HardwareRooted),
            other => Err(format!("unknown ModSandboxSignaturePolicy `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::DigestOnly => 1,
            Self::Ed25519 => 2,
            Self::Ed25519MultiSig => 3,
            Self::HardwareRooted => 4,
        }
    }
}

/// 撤销条目目标类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxRevocationTargetKind {
    AttestationDigest,
    PackageDigest,
    ModId,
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "AttestationDigest" => Ok(Self::AttestationDigest),
            "PackageDigest" => Ok(Self::PackageDigest),
            "ModId" => Ok(Self::ModId),
            "IssuerId" => Ok(Self::IssuerId),
            other => Err(format!("unknown ModSandboxRevocationTargetKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::AttestationDigest => 1,
            Self::PackageDigest => 2,
            Self::ModId => 3,
            Self::IssuerId => 4,
        }
    }
}

/// 撤销条目风险严重级别（按风险等级严格全序递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxRevocationSeverity {
    Advisory,
    High,
    Critical,
}

impl ModSandboxRevocationSeverity {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "Advisory",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    /// 返回是否为高危撤销项（`High` 或 `Critical`）。
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Advisory" => Ok(Self::Advisory),
            "High" => Ok(Self::High),
            "Critical" => Ok(Self::Critical),
            other => Err(format!("unknown ModSandboxRevocationSeverity `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Advisory => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

/// 离线诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxAttestationDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModSandboxAttestationDeltaDiagnosticSeverity {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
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

/// 离线诊断机器可读错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxAttestationDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    InvalidBaselineSequence,
    SequenceRegression,
    InvalidIdentifier,
    InvalidModId,
    InvalidEpochWindow,
    TrustChainConstraintViolation,
    TrustTierDowngradeUnapproved,
    SignaturePolicyDowngradeUnapproved,
    ProtectedCoreMutationUnapproved,
    RevocationRollbackUnapproved,
    BaseSnapshotInvalid,
    BaseBaselineIdMismatch,
    BaseSequenceMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    PayloadDigestMismatch,
    SelfDigestMismatch,
    DuplicateOperation,
    UnknownTarget,
    PreconditionDrift,
    NonCanonicalOrder,
    InvalidDeltaEntry,
    StatsMismatch,
}

impl ModSandboxAttestationDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::InvalidBaselineSequence => "InvalidBaselineSequence",
            Self::SequenceRegression => "SequenceRegression",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::InvalidModId => "InvalidModId",
            Self::InvalidEpochWindow => "InvalidEpochWindow",
            Self::TrustChainConstraintViolation => "TrustChainConstraintViolation",
            Self::TrustTierDowngradeUnapproved => "TrustTierDowngradeUnapproved",
            Self::SignaturePolicyDowngradeUnapproved => "SignaturePolicyDowngradeUnapproved",
            Self::ProtectedCoreMutationUnapproved => "ProtectedCoreMutationUnapproved",
            Self::RevocationRollbackUnapproved => "RevocationRollbackUnapproved",
            Self::BaseSnapshotInvalid => "BaseSnapshotInvalid",
            Self::BaseBaselineIdMismatch => "BaseBaselineIdMismatch",
            Self::BaseSequenceMismatch => "BaseSequenceMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::DuplicateOperation => "DuplicateOperation",
            Self::UnknownTarget => "UnknownTarget",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
            Self::StatsMismatch => "StatsMismatch",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::InvalidBaselineSequence => 3,
            Self::SequenceRegression => 4,
            Self::InvalidIdentifier => 5,
            Self::InvalidModId => 6,
            Self::InvalidEpochWindow => 7,
            Self::TrustChainConstraintViolation => 8,
            Self::TrustTierDowngradeUnapproved => 9,
            Self::SignaturePolicyDowngradeUnapproved => 10,
            Self::ProtectedCoreMutationUnapproved => 11,
            Self::RevocationRollbackUnapproved => 12,
            Self::BaseSnapshotInvalid => 13,
            Self::BaseBaselineIdMismatch => 14,
            Self::BaseSequenceMismatch => 15,
            Self::BaseDigestMismatch => 16,
            Self::TargetDigestMismatch => 17,
            Self::PayloadDigestMismatch => 18,
            Self::SelfDigestMismatch => 19,
            Self::DuplicateOperation => 20,
            Self::UnknownTarget => 21,
            Self::PreconditionDrift => 22,
            Self::NonCanonicalOrder => 23,
            Self::InvalidDeltaEntry => 24,
            Self::StatsMismatch => 25,
        }
    }
}

/// 信任锚条目（定义签发者公钥摘要、信任等级、签名策略与证书链约束）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxTrustAnchor {
    pub anchor_id: String,
    pub issuer_id: String,
    #[serde(with = "hex32_serde")]
    pub public_key_digest_blake3: [u8; 32],
    pub trust_tier: ModSandboxTrustTier,
    pub signature_policy: ModSandboxSignaturePolicy,
    pub max_chain_depth: u32,
    pub protected_core: bool,
    pub allowed_mod_prefixes: BTreeSet<String>,
}

impl ModSandboxTrustAnchor {
    /// 构造规范信任锚条目。
    #[must_use]
    pub fn new(
        anchor_id: impl Into<String>,
        issuer_id: impl Into<String>,
        public_key_digest_blake3: [u8; 32],
        trust_tier: ModSandboxTrustTier,
        signature_policy: ModSandboxSignaturePolicy,
        max_chain_depth: u32,
    ) -> Self {
        Self {
            anchor_id: anchor_id.into(),
            issuer_id: issuer_id.into(),
            public_key_digest_blake3,
            trust_tier,
            signature_policy,
            max_chain_depth,
            protected_core: false,
            allowed_mod_prefixes: BTreeSet::new(),
        }
    }

    /// 标记该信任锚为受保护核心信任锚。
    #[must_use]
    pub const fn with_protected_core(mut self, protected_core: bool) -> Self {
        self.protected_core = protected_core;
        self
    }

    /// 添加允许签发的 Mod ID 前缀约束。
    #[must_use]
    pub fn with_allowed_mod_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.allowed_mod_prefixes.insert(prefix.into());
        self
    }
}

/// 信任基线中的单个 Mod 安全证明记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationRecord {
    pub mod_id: ModId,
    pub issuer_id: String,
    pub anchor_id: String,
    #[serde(with = "hex32_serde")]
    pub attestation_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub package_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub policy_digest_blake3: [u8; 32],
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    pub trust_tier: ModSandboxTrustTier,
    pub signature_policy: ModSandboxSignaturePolicy,
    pub protected_core: bool,
}

impl ModSandboxAttestationRecord {
    /// 从已签发的 [`ModSandboxAttestationBundle`] 构造信任基线安全证明记录。
    #[must_use]
    pub fn from_bundle(
        bundle: &ModSandboxAttestationBundle,
        anchor_id: impl Into<String>,
        trust_tier: ModSandboxTrustTier,
        signature_policy: ModSandboxSignaturePolicy,
    ) -> Self {
        Self {
            mod_id: bundle.mod_id.clone(),
            issuer_id: bundle.issuer_id.clone(),
            anchor_id: anchor_id.into(),
            attestation_digest_blake3: bundle.attestation_digest_blake3,
            package_digest_blake3: bundle.package_digest_blake3,
            policy_digest_blake3: bundle.policy_digest_blake3,
            issued_epoch: bundle.issued_epoch,
            valid_until_epoch: bundle.valid_until_epoch,
            trust_tier,
            signature_policy,
            protected_core: false,
        }
    }

    /// 标记该安全证明记录为受保护核心证明。
    #[must_use]
    pub const fn with_protected_core(mut self, protected_core: bool) -> Self {
        self.protected_core = protected_core;
        self
    }
}

/// 撤销条目规范键（按 `(kind, target)` 全序排列）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationKey {
    pub kind: ModSandboxRevocationTargetKind,
    pub target: String,
}

impl ModSandboxRevocationKey {
    /// 构造规范撤销条目键。
    #[must_use]
    pub fn new(kind: ModSandboxRevocationTargetKind, target: impl Into<String>) -> Self {
        let raw = target.into();
        let normalized = match kind {
            ModSandboxRevocationTargetKind::AttestationDigest
            | ModSandboxRevocationTargetKind::PackageDigest => raw.trim().to_ascii_lowercase(),
            ModSandboxRevocationTargetKind::ModId | ModSandboxRevocationTargetKind::IssuerId => {
                normalize_lf(raw.trim())
            }
        };
        Self {
            kind,
            target: normalized,
        }
    }

    /// 返回稳定可读键字符串（`Kind:target`）。
    #[must_use]
    pub fn display_key(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.target)
    }
}

/// 撤销条目元数据（严重级别、逻辑生效 epoch 与撤销原因）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationEntry {
    pub severity: ModSandboxRevocationSeverity,
    pub revoked_at_epoch: u64,
    pub reason: String,
}

impl ModSandboxRevocationEntry {
    /// 构造规范撤销条目元数据。
    #[must_use]
    pub fn new(
        severity: ModSandboxRevocationSeverity,
        revoked_at_epoch: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            revoked_at_epoch,
            reason: normalize_lf(reason.into().trim()),
        }
    }
}

/// Mod 沙箱安全证明与信任基线确定性快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxTrustBaselineSnapshot {
    pub schema_version: u32,
    pub baseline_id: String,
    pub baseline_sequence: u64,
    pub minimum_trust_tier: ModSandboxTrustTier,
    pub trust_anchors: BTreeMap<String, ModSandboxTrustAnchor>,
    pub attestation_records: BTreeMap<ModId, ModSandboxAttestationRecord>,
    pub revocations: BTreeMap<ModSandboxRevocationKey, ModSandboxRevocationEntry>,
    #[serde(with = "hex32_serde")]
    pub baseline_digest_blake3: [u8; 32],
}

/// [`ModSandboxTrustBaselineSnapshot`] 的确定性构建器（跨输入顺序逐字节一致）。
#[derive(Debug, Clone, Default)]
pub struct ModSandboxTrustBaselineSnapshotBuilder {
    baseline_id: Option<String>,
    baseline_sequence: Option<u64>,
    minimum_trust_tier: Option<ModSandboxTrustTier>,
    trust_anchors: Vec<ModSandboxTrustAnchor>,
    attestation_records: Vec<ModSandboxAttestationRecord>,
    revocations: Vec<(ModSandboxRevocationKey, ModSandboxRevocationEntry)>,
}

impl ModSandboxTrustBaselineSnapshotBuilder {
    /// 创建空构建器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置基线标识符。
    #[must_use]
    pub fn with_baseline_id(mut self, baseline_id: impl Into<String>) -> Self {
        self.baseline_id = Some(baseline_id.into());
        self
    }

    /// 设置基线逻辑单调序列号（必须 >= 1）。
    #[must_use]
    pub const fn with_baseline_sequence(mut self, sequence: u64) -> Self {
        self.baseline_sequence = Some(sequence);
        self
    }

    /// 设置全局最低允许信任等级。
    #[must_use]
    pub const fn with_minimum_trust_tier(mut self, tier: ModSandboxTrustTier) -> Self {
        self.minimum_trust_tier = Some(tier);
        self
    }

    /// 添加单个信任锚。
    #[must_use]
    pub fn add_trust_anchor(mut self, anchor: ModSandboxTrustAnchor) -> Self {
        self.trust_anchors.push(anchor);
        self
    }

    /// 批量添加信任锚。
    #[must_use]
    pub fn add_trust_anchors(
        mut self,
        anchors: impl IntoIterator<Item = ModSandboxTrustAnchor>,
    ) -> Self {
        self.trust_anchors.extend(anchors);
        self
    }

    /// 添加单个安全证明记录。
    #[must_use]
    pub fn add_attestation_record(mut self, record: ModSandboxAttestationRecord) -> Self {
        self.attestation_records.push(record);
        self
    }

    /// 批量添加安全证明记录。
    #[must_use]
    pub fn add_attestation_records(
        mut self,
        records: impl IntoIterator<Item = ModSandboxAttestationRecord>,
    ) -> Self {
        self.attestation_records.extend(records);
        self
    }

    /// 添加单条撤销条目。
    #[must_use]
    pub fn add_revocation(
        mut self,
        key: ModSandboxRevocationKey,
        entry: ModSandboxRevocationEntry,
    ) -> Self {
        self.revocations.push((key, entry));
        self
    }

    /// 构建、校验并计算域分离 BLAKE3 自摘要的信任基线快照。
    pub fn build(self) -> Result<ModSandboxTrustBaselineSnapshot, ModSandboxAttestationDeltaError> {
        let baseline_id = self
            .baseline_id
            .unwrap_or_else(|| String::from("mod-sandbox-trust-baseline-default"));
        validate_baseline_identifier("baseline_id", &baseline_id)?;
        let baseline_sequence = self.baseline_sequence.unwrap_or(1);
        if baseline_sequence == 0 {
            return Err(ModSandboxAttestationDeltaError::InvalidBaselineSequence {
                sequence: baseline_sequence,
            });
        }
        let minimum_trust_tier = self
            .minimum_trust_tier
            .unwrap_or(ModSandboxTrustTier::Community);

        let mut trust_anchors: BTreeMap<String, ModSandboxTrustAnchor> = BTreeMap::new();
        for mut anchor in self.trust_anchors {
            anchor.issuer_id = normalize_lf(anchor.issuer_id.trim());
            if trust_anchors.contains_key(&anchor.anchor_id) {
                return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                    scope: "trust_anchors",
                    key: anchor.anchor_id,
                });
            }
            validate_trust_anchor(&anchor)?;
            trust_anchors.insert(anchor.anchor_id.clone(), anchor);
        }

        let mut attestation_records: BTreeMap<ModId, ModSandboxAttestationRecord> = BTreeMap::new();
        for mut record in self.attestation_records {
            record.issuer_id = normalize_lf(record.issuer_id.trim());
            if attestation_records.contains_key(&record.mod_id) {
                return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                    scope: "attestation_records",
                    key: record.mod_id.as_str().to_owned(),
                });
            }
            validate_attestation_record(&record)?;
            attestation_records.insert(record.mod_id.clone(), record);
        }

        let mut revocations: BTreeMap<ModSandboxRevocationKey, ModSandboxRevocationEntry> =
            BTreeMap::new();
        for (raw_key, mut entry) in self.revocations {
            let key = ModSandboxRevocationKey::new(raw_key.kind, raw_key.target);
            entry.reason = normalize_lf(entry.reason.trim());
            if revocations.contains_key(&key) {
                return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                    scope: "revocations",
                    key: key.display_key(),
                });
            }
            validate_revocation_entry(&key, &entry)?;
            revocations.insert(key, entry);
        }

        let mut snapshot = ModSandboxTrustBaselineSnapshot {
            schema_version: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
            baseline_id,
            baseline_sequence,
            minimum_trust_tier,
            trust_anchors,
            attestation_records,
            revocations,
            baseline_digest_blake3: [0_u8; 32],
        };
        validate_snapshot_semantics(&snapshot)?;
        let mut scratch = Vec::with_capacity(512);
        snapshot.baseline_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

impl ModSandboxTrustBaselineSnapshot {
    /// 创建快照构建器。
    #[must_use]
    pub fn builder() -> ModSandboxTrustBaselineSnapshotBuilder {
        ModSandboxTrustBaselineSnapshotBuilder::new()
    }

    /// 导出供 [`crate::mod_sandbox_attestation::verify_mod_sandbox_attestation`] 使用的
    /// [`ModSandboxRevocationList`]。
    #[must_use]
    pub fn to_revocation_list(&self) -> ModSandboxRevocationList {
        let mut list = ModSandboxRevocationList::new();
        for key in self.revocations.keys() {
            match key.kind {
                ModSandboxRevocationTargetKind::AttestationDigest => {
                    list = list.revoke_attestation_digest(key.target.clone());
                }
                ModSandboxRevocationTargetKind::PackageDigest => {
                    list = list.revoke_package_digest(key.target.clone());
                }
                ModSandboxRevocationTargetKind::ModId => {
                    if let Ok(mod_id) = ModId::parse(&key.target) {
                        list = list.revoke_mod_id(mod_id);
                    }
                }
                ModSandboxRevocationTargetKind::IssuerId => {
                    list = list.revoke_issuer(key.target.clone());
                }
            }
        }
        list
    }

    /// 将快照编码为确定性规范字节流（供域分离 BLAKE3 摘要计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_TRUST_BASELINE_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.baseline_id);
        encode_u64(out, self.baseline_sequence);
        out.push(self.minimum_trust_tier.discriminant());

        encode_len(out, self.trust_anchors.len());
        for (anchor_id, anchor) in &self.trust_anchors {
            encode_str(out, anchor_id);
            encode_trust_anchor(out, anchor);
        }

        encode_len(out, self.attestation_records.len());
        for (mod_id, record) in &self.attestation_records {
            encode_str(out, mod_id.as_str());
            encode_attestation_record(out, record);
        }

        encode_len(out, self.revocations.len());
        for (key, entry) in &self.revocations {
            encode_revocation_key(out, key);
            encode_revocation_entry(out, entry);
        }
    }

    /// 复用缓冲区计算快照的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验快照自摘要是否完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.baseline_digest_blake3
    }

    /// 返回快照 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn baseline_digest_hex(&self) -> String {
        format_hex32(&self.baseline_digest_blake3)
    }

    /// 完整校验快照的模式版本、语义/信任链约束与自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationDeltaError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
            return Err(ModSandboxAttestationDeltaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_snapshot_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.baseline_digest_blake3 {
            return Err(ModSandboxAttestationDeltaError::SelfDigestMismatch {
                subject: "mod sandbox trust baseline snapshot",
                expected_hex: self.baseline_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验快照（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let parsed = ron::from_str::<Self>(raw).map_err(|err| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验快照（拒绝未知字段与重复键，兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_snapshot_json(&value).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 单个信任锚的增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxTrustAnchorDelta {
    pub anchor_id: String,
    pub op: ModSandboxAttestationDeltaOpKind,
    pub base_anchor: Option<ModSandboxTrustAnchor>,
    pub target_anchor: Option<ModSandboxTrustAnchor>,
}

/// 单个安全证明记录的增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationRecordDelta {
    pub mod_id: ModId,
    pub op: ModSandboxAttestationDeltaOpKind,
    pub base_record: Option<ModSandboxAttestationRecord>,
    pub target_record: Option<ModSandboxAttestationRecord>,
}

/// 单条撤销条目的增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationDelta {
    pub key: ModSandboxRevocationKey,
    pub op: ModSandboxAttestationDeltaOpKind,
    pub base_entry: Option<ModSandboxRevocationEntry>,
    pub target_entry: Option<ModSandboxRevocationEntry>,
}

/// 离线预检与安全合并门禁策略开关。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaPreflightOptions {
    /// 是否允许降低全局最低信任等级、信任锚信任等级或安全证明信任等级（默认 `false`）。
    pub allow_trust_tier_downgrade: bool,
    /// 是否允许降低信任锚或安全证明签名策略强度（默认 `false`）。
    pub allow_signature_policy_downgrade: bool,
    /// 是否全局允许删改受保护核心信任锚或核心证明（默认 `false`）。
    pub allow_protected_core_mutation: bool,
    /// 已获审批允许变更的受保护核心信任锚 ID 白名单。
    pub approved_protected_anchors: BTreeSet<String>,
    /// 已获审批允许变更的受保护核心证明 Mod ID 白名单。
    pub approved_protected_mods: BTreeSet<ModId>,
    /// 是否允许移除或降级普通（`Advisory`）撤销条目（默认 `false`）。
    pub allow_revocation_rollback: bool,
    /// 是否允许移除或降级高危（`High` / `Critical`）撤销条目（默认 `false`）。
    pub allow_high_risk_revocation_removal: bool,
    /// 是否允许基线序列号倒退（仅单步逆向回滚时开启，默认 `false`）。
    pub allow_sequence_regression: bool,
    /// 运行时额外强制保护的信任锚 ID 集合。
    pub extra_protected_anchors: BTreeSet<String>,
    /// 运行时额外强制保护的 Mod ID 集合。
    pub extra_protected_mods: BTreeSet<ModId>,
}

impl ModSandboxAttestationDeltaPreflightOptions {
    /// 构造用于单步逆向回滚的预检选项（允许将已应用的变更精确还原至应用前基线）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_trust_tier_downgrade: true,
            allow_signature_policy_downgrade: true,
            allow_protected_core_mutation: true,
            approved_protected_anchors: BTreeSet::new(),
            approved_protected_mods: BTreeSet::new(),
            allow_revocation_rollback: true,
            allow_high_risk_revocation_removal: true,
            allow_sequence_regression: true,
            extra_protected_anchors: BTreeSet::new(),
            extra_protected_mods: BTreeSet::new(),
        }
    }

    /// 构造经人工安全审批的策略变更选项（仍禁止序列号倒退与信任链约束违反）。
    #[must_use]
    pub fn approved_security_changes() -> Self {
        Self {
            allow_trust_tier_downgrade: true,
            allow_signature_policy_downgrade: true,
            allow_protected_core_mutation: true,
            approved_protected_anchors: BTreeSet::new(),
            approved_protected_mods: BTreeSet::new(),
            allow_revocation_rollback: true,
            allow_high_risk_revocation_removal: true,
            allow_sequence_regression: false,
            extra_protected_anchors: BTreeSet::new(),
            extra_protected_mods: BTreeSet::new(),
        }
    }

    fn is_protected_anchor_approved(&self, anchor_id: &str) -> bool {
        self.allow_protected_core_mutation || self.approved_protected_anchors.contains(anchor_id)
    }

    fn is_protected_mod_approved(&self, mod_id: &ModId) -> bool {
        self.allow_protected_core_mutation || self.approved_protected_mods.contains(mod_id)
    }
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaStats {
    pub anchors_added: usize,
    pub anchors_modified: usize,
    pub anchors_removed: usize,
    pub attestations_added: usize,
    pub attestations_modified: usize,
    pub attestations_removed: usize,
    pub revocations_added: usize,
    pub revocations_modified: usize,
    pub revocations_removed: usize,
    pub baseline_id_changed: bool,
    pub sequence_changed: bool,
    pub minimum_trust_tier_changed: bool,
}

/// Mod 沙箱安全证明与信任基线确定性增量补丁（内层载荷 + 外层封套双层域分离 BLAKE3 防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_baseline_id: String,
    pub target_baseline_id: String,
    pub base_sequence: u64,
    pub target_sequence: u64,
    pub base_minimum_trust_tier: ModSandboxTrustTier,
    pub target_minimum_trust_tier: ModSandboxTrustTier,
    #[serde(with = "hex32_serde")]
    pub base_baseline_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_baseline_digest_blake3: [u8; 32],
    pub anchor_deltas: Vec<ModSandboxTrustAnchorDelta>,
    pub attestation_deltas: Vec<ModSandboxAttestationRecordDelta>,
    pub revocation_deltas: Vec<ModSandboxRevocationDelta>,
    pub stats: ModSandboxAttestationDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDeltaPatch {
    /// 判断补丁是否为幂等无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_baseline_id == self.target_baseline_id
            && self.base_sequence == self.target_sequence
            && self.base_minimum_trust_tier == self.target_minimum_trust_tier
            && self.anchor_deltas.is_empty()
            && self.attestation_deltas.is_empty()
            && self.revocation_deltas.is_empty()
    }

    /// 将内层载荷（信任锚变更、证明记录变更、撤销变更）编码为确定性规范字节流（载荷域分离）。
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DELTA_PAYLOAD_DIGEST_DOMAIN);

        encode_len(out, self.anchor_deltas.len());
        for delta in &self.anchor_deltas {
            encode_str(out, &delta.anchor_id);
            out.push(delta.op.discriminant());
            encode_opt_trust_anchor(out, delta.base_anchor.as_ref());
            encode_opt_trust_anchor(out, delta.target_anchor.as_ref());
        }

        encode_len(out, self.attestation_deltas.len());
        for delta in &self.attestation_deltas {
            encode_str(out, delta.mod_id.as_str());
            out.push(delta.op.discriminant());
            encode_opt_attestation_record(out, delta.base_record.as_ref());
            encode_opt_attestation_record(out, delta.target_record.as_ref());
        }

        encode_len(out, self.revocation_deltas.len());
        for delta in &self.revocation_deltas {
            encode_revocation_key(out, &delta.key);
            out.push(delta.op.discriminant());
            encode_opt_revocation_entry(out, delta.base_entry.as_ref());
            encode_opt_revocation_entry(out, delta.target_entry.as_ref());
        }
    }

    /// 复用缓冲区计算补丁内层载荷的域分离 BLAKE3 摘要。
    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 将外层封套（元信息 + 序列号 + 基线/目标摘要 + 内层载荷摘要 + 统计）编码为规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_baseline_id);
        encode_str(out, &self.target_baseline_id);
        encode_u64(out, self.base_sequence);
        encode_u64(out, self.target_sequence);
        out.push(self.base_minimum_trust_tier.discriminant());
        out.push(self.target_minimum_trust_tier.discriminant());
        out.extend_from_slice(&self.base_baseline_digest_blake3);
        out.extend_from_slice(&self.target_baseline_digest_blake3);
        out.extend_from_slice(&self.payload_digest_blake3);
        encode_stats(out, &self.stats);
    }

    /// 复用缓冲区计算补丁外层封套的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 同时校验内层载荷摘要与外层封套摘要是否均完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let payload_ok =
            self.compute_payload_digest_blake3_into(&mut scratch) == self.payload_digest_blake3;
        let envelope_ok = self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3;
        payload_ok && envelope_ok
    }

    /// 返回外层封套 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    /// 返回内层载荷 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        format_hex32(&self.payload_digest_blake3)
    }

    /// 返回基线快照 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn base_baseline_digest_hex(&self) -> String {
        format_hex32(&self.base_baseline_digest_blake3)
    }

    /// 返回目标快照 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn target_baseline_digest_hex(&self) -> String {
        format_hex32(&self.target_baseline_digest_blake3)
    }

    /// 严格校验补丁自身结构、规范排序、统计一致性与双层域分离 BLAKE3 摘要。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationDeltaError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
            return Err(ModSandboxAttestationDeltaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModSandboxAttestationDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        if self.base_sequence == 0 {
            return Err(ModSandboxAttestationDeltaError::InvalidBaselineSequence {
                sequence: self.base_sequence,
            });
        }
        if self.target_sequence == 0 {
            return Err(ModSandboxAttestationDeltaError::InvalidBaselineSequence {
                sequence: self.target_sequence,
            });
        }
        validate_baseline_identifier("base_baseline_id", &self.base_baseline_id)?;
        validate_baseline_identifier("target_baseline_id", &self.target_baseline_id)?;

        // 1. 校验 anchor_deltas 严格递增与结构合法性
        let mut prev_anchor: Option<&str> = None;
        let mut anchors_added = 0_usize;
        let mut anchors_modified = 0_usize;
        let mut anchors_removed = 0_usize;
        for delta in &self.anchor_deltas {
            validate_baseline_identifier("anchor_id", &delta.anchor_id)?;
            if let Some(prev) = prev_anchor {
                if delta.anchor_id.as_str() == prev {
                    return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                        scope: "anchor_deltas",
                        key: delta.anchor_id.clone(),
                    });
                }
                if delta.anchor_id.as_str() < prev {
                    return Err(ModSandboxAttestationDeltaError::NonCanonicalOrder {
                        message: format!(
                            "anchor_deltas anchor_id `{}` must be strictly greater than `{prev}`",
                            delta.anchor_id
                        ),
                    });
                }
            }
            prev_anchor = Some(delta.anchor_id.as_str());
            validate_anchor_delta_structure(delta)?;
            match delta.op {
                ModSandboxAttestationDeltaOpKind::Add => anchors_added += 1,
                ModSandboxAttestationDeltaOpKind::Modify => anchors_modified += 1,
                ModSandboxAttestationDeltaOpKind::Remove => anchors_removed += 1,
            }
        }

        // 2. 校验 attestation_deltas 严格递增与结构合法性
        let mut prev_att: Option<&ModId> = None;
        let mut attestations_added = 0_usize;
        let mut attestations_modified = 0_usize;
        let mut attestations_removed = 0_usize;
        for delta in &self.attestation_deltas {
            if !delta.mod_id.is_valid() {
                return Err(ModSandboxAttestationDeltaError::InvalidModId {
                    mod_id: delta.mod_id.as_str().to_owned(),
                });
            }
            if let Some(prev) = prev_att {
                if &delta.mod_id == prev {
                    return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                        scope: "attestation_deltas",
                        key: delta.mod_id.as_str().to_owned(),
                    });
                }
                if &delta.mod_id < prev {
                    return Err(ModSandboxAttestationDeltaError::NonCanonicalOrder {
                        message: format!(
                            "attestation_deltas mod_id `{}` must be strictly greater than `{prev}`",
                            delta.mod_id
                        ),
                    });
                }
            }
            prev_att = Some(&delta.mod_id);
            validate_attestation_delta_structure(delta)?;
            match delta.op {
                ModSandboxAttestationDeltaOpKind::Add => attestations_added += 1,
                ModSandboxAttestationDeltaOpKind::Modify => attestations_modified += 1,
                ModSandboxAttestationDeltaOpKind::Remove => attestations_removed += 1,
            }
        }

        // 3. 校验 revocation_deltas 严格递增与结构合法性
        let mut prev_rev: Option<&ModSandboxRevocationKey> = None;
        let mut revocations_added = 0_usize;
        let mut revocations_modified = 0_usize;
        let mut revocations_removed = 0_usize;
        for delta in &self.revocation_deltas {
            validate_revocation_key(&delta.key)?;
            if let Some(prev) = prev_rev {
                if &delta.key == prev {
                    return Err(ModSandboxAttestationDeltaError::DuplicateOperation {
                        scope: "revocation_deltas",
                        key: delta.key.display_key(),
                    });
                }
                if &delta.key < prev {
                    return Err(ModSandboxAttestationDeltaError::NonCanonicalOrder {
                        message: format!(
                            "revocation_deltas key `{}` must follow `{}`",
                            delta.key.display_key(),
                            prev.display_key()
                        ),
                    });
                }
            }
            prev_rev = Some(&delta.key);
            validate_revocation_delta_structure(delta)?;
            match delta.op {
                ModSandboxAttestationDeltaOpKind::Add => revocations_added += 1,
                ModSandboxAttestationDeltaOpKind::Modify => revocations_modified += 1,
                ModSandboxAttestationDeltaOpKind::Remove => revocations_removed += 1,
            }
        }

        let expected_id_changed = self.base_baseline_id != self.target_baseline_id;
        let expected_seq_changed = self.base_sequence != self.target_sequence;
        let expected_min_tier_changed =
            self.base_minimum_trust_tier != self.target_minimum_trust_tier;
        if self.stats.anchors_added != anchors_added
            || self.stats.anchors_modified != anchors_modified
            || self.stats.anchors_removed != anchors_removed
            || self.stats.attestations_added != attestations_added
            || self.stats.attestations_modified != attestations_modified
            || self.stats.attestations_removed != attestations_removed
            || self.stats.revocations_added != revocations_added
            || self.stats.revocations_modified != revocations_modified
            || self.stats.revocations_removed != revocations_removed
            || self.stats.baseline_id_changed != expected_id_changed
            || self.stats.sequence_changed != expected_seq_changed
            || self.stats.minimum_trust_tier_changed != expected_min_tier_changed
        {
            return Err(ModSandboxAttestationDeltaError::StatsMismatch {
                reason: format!(
                    "expected anchors=+{anchors_added}/~{anchors_modified}/-{anchors_removed}, attestations=+{attestations_added}/~{attestations_modified}/-{attestations_removed}, revocations=+{revocations_added}/~{revocations_modified}/-{revocations_removed}"
                ),
            });
        }

        // 4. 双层域分离 BLAKE3 防篡改校验（先内层载荷，后外层封套）
        let mut scratch = Vec::with_capacity(512);
        let computed_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if computed_payload != self.payload_digest_blake3 {
            return Err(ModSandboxAttestationDeltaError::PayloadDigestMismatch {
                expected_hex: self.payload_digest_hex(),
                actual_hex: format_hex32(&computed_payload),
            });
        }
        let computed_envelope = self.compute_digest_blake3_into(&mut scratch);
        if computed_envelope != self.patch_digest_blake3 {
            return Err(ModSandboxAttestationDeltaError::SelfDigestMismatch {
                subject: "mod sandbox attestation delta patch",
                expected_hex: self.patch_digest_hex(),
                actual_hex: format_hex32(&computed_envelope),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验补丁（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let parsed = ron::from_str::<Self>(raw).map_err(|err| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_patch_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验补丁（拒绝未知字段与重复键，兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_patch_json(&value).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 单条离线诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaDiagnostic {
    pub severity: ModSandboxAttestationDeltaDiagnosticSeverity,
    pub code: ModSandboxAttestationDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: ModSandboxAttestationDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModSandboxAttestationDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDeltaDiagnosticReport {
    /// 返回报告中是否包含错误级诊断。
    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.summary.error_count > 0
    }

    /// 返回报告 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    /// 将诊断报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.observed_base_digest_blake3);
        encode_len(out, self.summary.info_count);
        encode_len(out, self.summary.warning_count);
        encode_len(out, self.summary.error_count);
        encode_len(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            out.push(diag.severity.discriminant());
            out.push(diag.code.discriminant());
            encode_str(out, &diag.subject);
            encode_str(out, &diag.detail);
        }
    }

    /// 复用缓冲区计算诊断报告的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验诊断报告自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_diagnostic_report_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

/// 离线预检验证通过后的结构化验证报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub anchor_ops_verified: usize,
    pub attestation_ops_verified: usize,
    pub revocation_ops_verified: usize,
    pub approved_security_overrides: usize,
    pub stats: ModSandboxAttestationDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.anchor_ops_verified);
        encode_len(out, self.attestation_ops_verified);
        encode_len(out, self.revocation_ops_verified);
        encode_len(out, self.approved_security_overrides);
        encode_stats(out, &self.stats);
    }

    /// 复用缓冲区计算验证报告的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验验证报告自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    /// 返回验证报告 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_verification_report_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

/// 原子应用后生成的可验证、可执行单步逆向回滚计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_baseline_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_baseline_digest_blake3: [u8; 32],
    pub inverse_patch: ModSandboxAttestationDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_baseline_digest_blake3);
        out.extend_from_slice(&self.post_apply_baseline_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    /// 复用缓冲区计算回滚计划的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验回滚计划自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    /// 返回回滚计划 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        format_hex32(&self.rollback_digest_blake3)
    }

    /// 严格校验回滚计划及内嵌逆向补丁的摘要绑定与完整性。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationDeltaError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
            return Err(ModSandboxAttestationDeltaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModSandboxAttestationDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_baseline_digest_blake3 != self.post_apply_baseline_digest_blake3
        {
            return Err(ModSandboxAttestationDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_baseline_digest_blake3),
                actual_hex: self.inverse_patch.base_baseline_digest_hex(),
            });
        }
        if self.inverse_patch.target_baseline_digest_blake3 != self.pre_apply_baseline_digest_blake3
        {
            return Err(ModSandboxAttestationDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_baseline_digest_blake3),
                actual_hex: self.inverse_patch.target_baseline_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModSandboxAttestationDeltaError::SelfDigestMismatch {
                subject: "mod sandbox attestation delta rollback plan",
                expected_hex: self.rollback_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验回滚计划（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let parsed = ron::from_str::<Self>(raw).map_err(|err| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_rollback_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验回滚计划（兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModSandboxAttestationDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 原子应用增量补丁的完整返回结果（验证报告 + 可执行单步逆向回滚计划）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDeltaApplyOutcome {
    pub verification: ModSandboxAttestationDeltaVerificationReport,
    pub rollback: ModSandboxAttestationDeltaRollbackPlan,
}

/// 校验基线或信任锚标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_baseline_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxAttestationDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < IDENTIFIER_MIN_LEN || bytes.len() > IDENTIFIER_MAX_LEN {
        return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {IDENTIFIER_MIN_LEN}..={IDENTIFIER_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 确定性规划两版 [`ModSandboxTrustBaselineSnapshot`] 之间的增量补丁（严格升序、跨输入顺序一致）。
pub fn plan_mod_sandbox_attestation_delta(
    base: &ModSandboxTrustBaselineSnapshot,
    target: &ModSandboxTrustBaselineSnapshot,
    logical_patch_version: u64,
) -> Result<ModSandboxAttestationDeltaPatch, ModSandboxAttestationDeltaError> {
    if logical_patch_version == 0 {
        return Err(ModSandboxAttestationDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_snapshot_baseline(base, "base")?;
    validate_snapshot_baseline(target, "target")?;

    // 1. 信任锚增/改/删
    let mut all_anchors: BTreeSet<&str> = BTreeSet::new();
    for id in base.trust_anchors.keys() {
        all_anchors.insert(id.as_str());
    }
    for id in target.trust_anchors.keys() {
        all_anchors.insert(id.as_str());
    }

    let mut anchor_deltas = Vec::new();
    let mut anchors_added = 0_usize;
    let mut anchors_modified = 0_usize;
    let mut anchors_removed = 0_usize;
    for anchor_id in all_anchors {
        match (
            base.trust_anchors.get(anchor_id),
            target.trust_anchors.get(anchor_id),
        ) {
            (None, Some(t)) => {
                anchors_added += 1;
                anchor_deltas.push(ModSandboxTrustAnchorDelta {
                    anchor_id: anchor_id.to_owned(),
                    op: ModSandboxAttestationDeltaOpKind::Add,
                    base_anchor: None,
                    target_anchor: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) if b != t => {
                anchors_modified += 1;
                anchor_deltas.push(ModSandboxTrustAnchorDelta {
                    anchor_id: anchor_id.to_owned(),
                    op: ModSandboxAttestationDeltaOpKind::Modify,
                    base_anchor: Some(b.clone()),
                    target_anchor: Some(t.clone()),
                });
            }
            (Some(b), None) => {
                anchors_removed += 1;
                anchor_deltas.push(ModSandboxTrustAnchorDelta {
                    anchor_id: anchor_id.to_owned(),
                    op: ModSandboxAttestationDeltaOpKind::Remove,
                    base_anchor: Some(b.clone()),
                    target_anchor: None,
                });
            }
            _ => {}
        }
    }

    // 2. 安全证明记录增/改/删
    let mut all_mods: BTreeSet<&ModId> = BTreeSet::new();
    for mod_id in base.attestation_records.keys() {
        all_mods.insert(mod_id);
    }
    for mod_id in target.attestation_records.keys() {
        all_mods.insert(mod_id);
    }

    let mut attestation_deltas = Vec::new();
    let mut attestations_added = 0_usize;
    let mut attestations_modified = 0_usize;
    let mut attestations_removed = 0_usize;
    for mod_id in all_mods {
        match (
            base.attestation_records.get(mod_id),
            target.attestation_records.get(mod_id),
        ) {
            (None, Some(t)) => {
                attestations_added += 1;
                attestation_deltas.push(ModSandboxAttestationRecordDelta {
                    mod_id: mod_id.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Add,
                    base_record: None,
                    target_record: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) if b != t => {
                attestations_modified += 1;
                attestation_deltas.push(ModSandboxAttestationRecordDelta {
                    mod_id: mod_id.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Modify,
                    base_record: Some(b.clone()),
                    target_record: Some(t.clone()),
                });
            }
            (Some(b), None) => {
                attestations_removed += 1;
                attestation_deltas.push(ModSandboxAttestationRecordDelta {
                    mod_id: mod_id.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Remove,
                    base_record: Some(b.clone()),
                    target_record: None,
                });
            }
            _ => {}
        }
    }

    // 3. 撤销条目增/改/删
    let mut all_rev_keys: BTreeSet<&ModSandboxRevocationKey> = BTreeSet::new();
    for key in base.revocations.keys() {
        all_rev_keys.insert(key);
    }
    for key in target.revocations.keys() {
        all_rev_keys.insert(key);
    }

    let mut revocation_deltas = Vec::new();
    let mut revocations_added = 0_usize;
    let mut revocations_modified = 0_usize;
    let mut revocations_removed = 0_usize;
    for key in all_rev_keys {
        match (base.revocations.get(key), target.revocations.get(key)) {
            (None, Some(t)) => {
                revocations_added += 1;
                revocation_deltas.push(ModSandboxRevocationDelta {
                    key: key.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) if b != t => {
                revocations_modified += 1;
                revocation_deltas.push(ModSandboxRevocationDelta {
                    key: key.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Modify,
                    base_entry: Some(b.clone()),
                    target_entry: Some(t.clone()),
                });
            }
            (Some(b), None) => {
                revocations_removed += 1;
                revocation_deltas.push(ModSandboxRevocationDelta {
                    key: key.clone(),
                    op: ModSandboxAttestationDeltaOpKind::Remove,
                    base_entry: Some(b.clone()),
                    target_entry: None,
                });
            }
            _ => {}
        }
    }

    let stats = ModSandboxAttestationDeltaStats {
        anchors_added,
        anchors_modified,
        anchors_removed,
        attestations_added,
        attestations_modified,
        attestations_removed,
        revocations_added,
        revocations_modified,
        revocations_removed,
        baseline_id_changed: base.baseline_id != target.baseline_id,
        sequence_changed: base.baseline_sequence != target.baseline_sequence,
        minimum_trust_tier_changed: base.minimum_trust_tier != target.minimum_trust_tier,
    };

    let mut patch = ModSandboxAttestationDeltaPatch {
        schema_version: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_baseline_id: base.baseline_id.clone(),
        target_baseline_id: target.baseline_id.clone(),
        base_sequence: base.baseline_sequence,
        target_sequence: target.baseline_sequence,
        base_minimum_trust_tier: base.minimum_trust_tier,
        target_minimum_trust_tier: target.minimum_trust_tier,
        base_baseline_digest_blake3: base.baseline_digest_blake3,
        target_baseline_digest_blake3: target.baseline_digest_blake3,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        stats,
        payload_digest_blake3: [0_u8; 32],
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁策略对增量补丁执行离线预检（不修改当前快照）。
pub fn verify_mod_sandbox_attestation_delta(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
) -> Result<ModSandboxAttestationDeltaVerificationReport, ModSandboxAttestationDeltaError> {
    verify_mod_sandbox_attestation_delta_with_options(
        current,
        patch,
        &ModSandboxAttestationDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁策略对增量补丁执行离线预检（不修改当前快照）。
pub fn verify_mod_sandbox_attestation_delta_with_options(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<ModSandboxAttestationDeltaVerificationReport, ModSandboxAttestationDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁策略原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_sandbox_attestation_delta(
    current: &mut ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
) -> Result<ModSandboxAttestationDeltaApplyOutcome, ModSandboxAttestationDeltaError> {
    apply_mod_sandbox_attestation_delta_with_options(
        current,
        patch,
        &ModSandboxAttestationDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁策略原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_sandbox_attestation_delta_with_options(
    current: &mut ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<ModSandboxAttestationDeltaApplyOutcome, ModSandboxAttestationDeltaError> {
    let (next_snapshot, outcome) =
        apply_mod_sandbox_attestation_delta_cloned_with_options(current, patch, options)?;
    *current = next_snapshot;
    Ok(outcome)
}

/// 使用默认严格门禁策略在副本上原子应用增量补丁。
pub fn apply_mod_sandbox_attestation_delta_cloned(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
) -> Result<
    (
        ModSandboxTrustBaselineSnapshot,
        ModSandboxAttestationDeltaApplyOutcome,
    ),
    ModSandboxAttestationDeltaError,
> {
    apply_mod_sandbox_attestation_delta_cloned_with_options(
        current,
        patch,
        &ModSandboxAttestationDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁策略在副本上原子应用增量补丁，返回新快照与可执行单步逆向回滚计划。
pub fn apply_mod_sandbox_attestation_delta_cloned_with_options(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<
    (
        ModSandboxTrustBaselineSnapshot,
        ModSandboxAttestationDeltaApplyOutcome,
    ),
    ModSandboxAttestationDeltaError,
> {
    let (next_snapshot, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_mod_sandbox_attestation_delta(&next_snapshot, current, patch.logical_patch_version)?;
    let mut rollback = ModSandboxAttestationDeltaRollbackPlan {
        schema_version: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_baseline_digest_blake3: current.baseline_digest_blake3,
        post_apply_baseline_digest_blake3: next_snapshot.baseline_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_snapshot,
        ModSandboxAttestationDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行单步逆向回滚计划，精确还原至应用前基线（失败时零副作用）。
pub fn apply_mod_sandbox_attestation_delta_rollback(
    current: &mut ModSandboxTrustBaselineSnapshot,
    rollback: &ModSandboxAttestationDeltaRollbackPlan,
) -> Result<ModSandboxAttestationDeltaVerificationReport, ModSandboxAttestationDeltaError> {
    let (restored, report) =
        apply_mod_sandbox_attestation_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行单步逆向回滚计划，返回恢复后的快照与验证报告。
pub fn apply_mod_sandbox_attestation_delta_rollback_cloned(
    current: &ModSandboxTrustBaselineSnapshot,
    rollback: &ModSandboxAttestationDeltaRollbackPlan,
) -> Result<
    (
        ModSandboxTrustBaselineSnapshot,
        ModSandboxAttestationDeltaVerificationReport,
    ),
    ModSandboxAttestationDeltaError,
> {
    rollback.validate_integrity()?;
    if current.baseline_digest_blake3 != rollback.post_apply_baseline_digest_blake3 {
        return Err(ModSandboxAttestationDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_baseline_digest_blake3),
            actual_hex: current.baseline_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &ModSandboxAttestationDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁策略执行全量离线诊断，输出稳定排序且带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_sandbox_attestation_delta(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
) -> ModSandboxAttestationDeltaDiagnosticReport {
    diagnose_mod_sandbox_attestation_delta_with_options(
        current,
        patch,
        &ModSandboxAttestationDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁策略执行全量离线诊断，聚合所有问题并输出稳定排序且带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_sandbox_attestation_delta_with_options(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> ModSandboxAttestationDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    if current.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::BaseSnapshotInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base snapshot schema version {} (expected {})",
                current.schema_version, MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::BaseSnapshotInvalid,
            subject: String::from("base.baseline_digest_blake3"),
            detail: String::from("base trust baseline snapshot self-digest verification failed"),
        });
    }
    if let Err(err) = validate_snapshot_semantics(current) {
        push_error_diagnostic(&mut diagnostics, "base.snapshot", &err);
    }

    if patch.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }
    if patch.base_sequence == 0 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::InvalidBaselineSequence,
            subject: String::from("patch.base_sequence"),
            detail: String::from("base_sequence must be >= 1"),
        });
    }
    if patch.target_sequence == 0 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::InvalidBaselineSequence,
            subject: String::from("patch.target_sequence"),
            detail: String::from("target_sequence must be >= 1"),
        });
    }
    if !options.allow_sequence_regression && patch.target_sequence < patch.base_sequence {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::SequenceRegression,
            subject: String::from("patch.target_sequence"),
            detail: format!(
                "target_sequence ({}) < base_sequence ({})",
                patch.target_sequence, patch.base_sequence
            ),
        });
    }
    if !options.allow_trust_tier_downgrade
        && patch.target_minimum_trust_tier < patch.base_minimum_trust_tier
    {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::TrustTierDowngradeUnapproved,
            subject: String::from("baseline.minimum_trust_tier"),
            detail: format!(
                "minimum_trust_tier downgrade `{}` -> `{}` requires allow_trust_tier_downgrade",
                patch.base_minimum_trust_tier.as_str(),
                patch.target_minimum_trust_tier.as_str()
            ),
        });
    }

    if current.baseline_id != patch.base_baseline_id {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::BaseBaselineIdMismatch,
            subject: String::from("base.baseline_id"),
            detail: format!(
                "expected base baseline_id `{}`, observed `{}`",
                patch.base_baseline_id, current.baseline_id
            ),
        });
    }
    if current.baseline_sequence != patch.base_sequence {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::BaseSequenceMismatch,
            subject: String::from("base.baseline_sequence"),
            detail: format!(
                "expected base sequence {}, observed {}",
                patch.base_sequence, current.baseline_sequence
            ),
        });
    }
    if current.baseline_digest_blake3 != patch.base_baseline_digest_blake3 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.baseline_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_baseline_digest_hex(),
                current.baseline_digest_hex()
            ),
        });
    }

    let computed_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
    if computed_payload != patch.payload_digest_blake3 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::PayloadDigestMismatch,
            subject: String::from("patch.payload_digest_blake3"),
            detail: format!(
                "expected payload digest {}, computed {}",
                patch.payload_digest_hex(),
                format_hex32(&computed_payload)
            ),
        });
    }
    let computed_envelope = patch.compute_digest_blake3_into(&mut scratch);
    if computed_envelope != patch.patch_digest_blake3 {
        diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
            severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
            code: ModSandboxAttestationDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_envelope)
            ),
        });
    }

    if let Err(err) = patch.validate_integrity() {
        push_error_diagnostic(&mut diagnostics, "patch.integrity", &err);
    }

    // 逐项检查安全门禁，一次性暴露所有策略违例
    for delta in &patch.anchor_deltas {
        let subject = format!("anchor:{}", delta.anchor_id);
        if let Err(err) = check_anchor_security_guards(delta, current, options) {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
    }
    for delta in &patch.attestation_deltas {
        let subject = format!("attestation:{}", delta.mod_id);
        if let Err(err) = check_attestation_security_guards(delta, current, options) {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
    }
    for delta in &patch.revocation_deltas {
        let subject = format!("revocation:{}", delta.key.display_key());
        if let Err(err) = check_revocation_security_guards(delta, current, options) {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
    }

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = ModSandboxAttestationDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            ModSandboxAttestationDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModSandboxAttestationDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModSandboxAttestationDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = ModSandboxAttestationDeltaDiagnosticReport {
        schema_version: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current.baseline_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn simulate_and_verify_delta(
    current: &ModSandboxTrustBaselineSnapshot,
    patch: &ModSandboxAttestationDeltaPatch,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<
    (
        ModSandboxTrustBaselineSnapshot,
        ModSandboxAttestationDeltaVerificationReport,
    ),
    ModSandboxAttestationDeltaError,
> {
    validate_snapshot_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.baseline_id != patch.base_baseline_id {
        return Err(ModSandboxAttestationDeltaError::BaseBaselineIdMismatch {
            expected: patch.base_baseline_id.clone(),
            actual: current.baseline_id.clone(),
        });
    }
    if current.baseline_sequence != patch.base_sequence {
        return Err(ModSandboxAttestationDeltaError::BaseSequenceMismatch {
            expected: patch.base_sequence,
            actual: current.baseline_sequence,
        });
    }
    if current.minimum_trust_tier != patch.base_minimum_trust_tier {
        return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
            subject: String::from("baseline.minimum_trust_tier"),
            reason: format!(
                "expected base minimum_trust_tier `{}`, observed `{}`",
                patch.base_minimum_trust_tier.as_str(),
                current.minimum_trust_tier.as_str()
            ),
        });
    }
    if current.baseline_digest_blake3 != patch.base_baseline_digest_blake3 {
        return Err(ModSandboxAttestationDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_baseline_digest_hex(),
            actual_hex: current.baseline_digest_hex(),
        });
    }
    if !options.allow_sequence_regression && patch.target_sequence < patch.base_sequence {
        return Err(ModSandboxAttestationDeltaError::SequenceRegression {
            base_sequence: patch.base_sequence,
            target_sequence: patch.target_sequence,
        });
    }

    let mut approved_security_overrides = 0_usize;
    if patch.target_minimum_trust_tier < patch.base_minimum_trust_tier {
        if !options.allow_trust_tier_downgrade {
            return Err(
                ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved {
                    subject: String::from("baseline.minimum_trust_tier"),
                    from: patch.base_minimum_trust_tier,
                    to: patch.target_minimum_trust_tier,
                },
            );
        }
        approved_security_overrides += 1;
    }

    let mut staged_anchors = current.trust_anchors.clone();
    let mut staged_attestations = current.attestation_records.clone();
    let mut staged_revocations = current.revocations.clone();

    // 1. 信任锚变更
    for delta in &patch.anchor_deltas {
        approved_security_overrides += check_anchor_security_guards(delta, current, options)?;
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if staged_anchors.contains_key(&delta.anchor_id) {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("trust anchor already exists before Add"),
                    });
                }
                let anchor = delta.target_anchor.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("Add anchor delta missing target_anchor"),
                    }
                })?;
                staged_anchors.insert(delta.anchor_id.clone(), anchor);
            }
            ModSandboxAttestationDeltaOpKind::Modify => {
                let existing = staged_anchors.get(&delta.anchor_id).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "trust_anchors",
                        key: delta.anchor_id.clone(),
                    }
                })?;
                let expected = delta.base_anchor.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("Modify anchor delta missing base_anchor"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("trust anchor drifted from expected base_anchor"),
                    });
                }
                let next = delta.target_anchor.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("Modify anchor delta missing target_anchor"),
                    }
                })?;
                staged_anchors.insert(delta.anchor_id.clone(), next);
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let existing = staged_anchors.get(&delta.anchor_id).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "trust_anchors",
                        key: delta.anchor_id.clone(),
                    }
                })?;
                let expected = delta.base_anchor.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("Remove anchor delta missing base_anchor"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("anchor:{}", delta.anchor_id),
                        reason: String::from("trust anchor drifted before Remove"),
                    });
                }
                staged_anchors.remove(&delta.anchor_id);
            }
        }
    }

    // 2. 安全证明记录变更
    for delta in &patch.attestation_deltas {
        approved_security_overrides += check_attestation_security_guards(delta, current, options)?;
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if staged_attestations.contains_key(&delta.mod_id) {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("attestation record already exists before Add"),
                    });
                }
                let record = delta.target_record.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("Add attestation delta missing target_record"),
                    }
                })?;
                staged_attestations.insert(delta.mod_id.clone(), record);
            }
            ModSandboxAttestationDeltaOpKind::Modify => {
                let existing = staged_attestations.get(&delta.mod_id).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "attestation_records",
                        key: delta.mod_id.as_str().to_owned(),
                    }
                })?;
                let expected = delta.base_record.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("Modify attestation delta missing base_record"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("attestation record drifted from base_record"),
                    });
                }
                let next = delta.target_record.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("Modify attestation delta missing target_record"),
                    }
                })?;
                staged_attestations.insert(delta.mod_id.clone(), next);
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let existing = staged_attestations.get(&delta.mod_id).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "attestation_records",
                        key: delta.mod_id.as_str().to_owned(),
                    }
                })?;
                let expected = delta.base_record.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("Remove attestation delta missing base_record"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("attestation:{}", delta.mod_id),
                        reason: String::from("attestation record drifted before Remove"),
                    });
                }
                staged_attestations.remove(&delta.mod_id);
            }
        }
    }

    // 3. 撤销条目变更
    for delta in &patch.revocation_deltas {
        approved_security_overrides += check_revocation_security_guards(delta, current, options)?;
        match delta.op {
            ModSandboxAttestationDeltaOpKind::Add => {
                if staged_revocations.contains_key(&delta.key) {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("revocation entry already exists before Add"),
                    });
                }
                let entry = delta.target_entry.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("Add revocation delta missing target_entry"),
                    }
                })?;
                staged_revocations.insert(delta.key.clone(), entry);
            }
            ModSandboxAttestationDeltaOpKind::Modify => {
                let existing = staged_revocations.get(&delta.key).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "revocations",
                        key: delta.key.display_key(),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("Modify revocation delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("revocation entry drifted from base_entry"),
                    });
                }
                let next = delta.target_entry.clone().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("Modify revocation delta missing target_entry"),
                    }
                })?;
                staged_revocations.insert(delta.key.clone(), next);
            }
            ModSandboxAttestationDeltaOpKind::Remove => {
                let existing = staged_revocations.get(&delta.key).ok_or_else(|| {
                    ModSandboxAttestationDeltaError::UnknownTarget {
                        scope: "revocations",
                        key: delta.key.display_key(),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("Remove revocation delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(ModSandboxAttestationDeltaError::PreconditionDrift {
                        subject: format!("revocation:{}", delta.key.display_key()),
                        reason: String::from("revocation entry drifted before Remove"),
                    });
                }
                staged_revocations.remove(&delta.key);
            }
        }
    }

    let mut builder = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id(patch.target_baseline_id.clone())
        .with_baseline_sequence(patch.target_sequence)
        .with_minimum_trust_tier(patch.target_minimum_trust_tier)
        .add_trust_anchors(staged_anchors.into_values())
        .add_attestation_records(staged_attestations.into_values());
    for (key, entry) in staged_revocations {
        builder = builder.add_revocation(key, entry);
    }
    let next_snapshot = builder.build()?;

    if next_snapshot.baseline_digest_blake3 != patch.target_baseline_digest_blake3 {
        return Err(ModSandboxAttestationDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_baseline_digest_hex(),
            actual_hex: next_snapshot.baseline_digest_hex(),
        });
    }

    let mut report = ModSandboxAttestationDeltaVerificationReport {
        schema_version: MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.baseline_digest_blake3,
        simulated_target_digest_blake3: next_snapshot.baseline_digest_blake3,
        anchor_ops_verified: patch.anchor_deltas.len(),
        attestation_ops_verified: patch.attestation_deltas.len(),
        revocation_ops_verified: patch.revocation_deltas.len(),
        approved_security_overrides,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_snapshot, report))
}

fn check_anchor_security_guards(
    delta: &ModSandboxTrustAnchorDelta,
    current: &ModSandboxTrustBaselineSnapshot,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<usize, ModSandboxAttestationDeltaError> {
    let mut overrides = 0_usize;
    let subject = format!("anchor:{}", delta.anchor_id);

    let existing_opt = current.trust_anchors.get(&delta.anchor_id);
    let is_protected = existing_opt.is_some_and(|a| a.protected_core)
        || delta.base_anchor.as_ref().is_some_and(|a| a.protected_core)
        || options.extra_protected_anchors.contains(&delta.anchor_id);

    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {}
        ModSandboxAttestationDeltaOpKind::Remove => {
            if existing_opt.is_none() {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "trust_anchors",
                    key: delta.anchor_id.clone(),
                });
            }
            if is_protected {
                if !options.is_protected_anchor_approved(&delta.anchor_id) {
                    return Err(
                        ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved {
                            scope: "trust_anchor",
                            target: delta.anchor_id.clone(),
                            reason: String::from(
                                "removing protected core trust anchor requires explicit approval",
                            ),
                        },
                    );
                }
                overrides += 1;
            }
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let Some(base) = existing_opt.or(delta.base_anchor.as_ref()) else {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "trust_anchors",
                    key: delta.anchor_id.clone(),
                });
            };
            if is_protected {
                if !options.is_protected_anchor_approved(&delta.anchor_id) {
                    return Err(
                        ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved {
                            scope: "trust_anchor",
                            target: delta.anchor_id.clone(),
                            reason: String::from(
                                "modifying protected core trust anchor requires explicit approval",
                            ),
                        },
                    );
                }
                overrides += 1;
            }
            if let Some(target) = &delta.target_anchor {
                if target.trust_tier < base.trust_tier {
                    if !options.allow_trust_tier_downgrade {
                        return Err(
                            ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved {
                                subject,
                                from: base.trust_tier,
                                to: target.trust_tier,
                            },
                        );
                    }
                    overrides += 1;
                }
                if target.signature_policy < base.signature_policy {
                    if !options.allow_signature_policy_downgrade {
                        return Err(
                            ModSandboxAttestationDeltaError::SignaturePolicyDowngradeUnapproved {
                                subject: format!("anchor:{}", delta.anchor_id),
                                from: base.signature_policy,
                                to: target.signature_policy,
                            },
                        );
                    }
                    overrides += 1;
                }
            }
        }
    }
    Ok(overrides)
}

fn check_attestation_security_guards(
    delta: &ModSandboxAttestationRecordDelta,
    current: &ModSandboxTrustBaselineSnapshot,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<usize, ModSandboxAttestationDeltaError> {
    let mut overrides = 0_usize;
    let subject = format!("attestation:{}", delta.mod_id);

    let existing_opt = current.attestation_records.get(&delta.mod_id);
    let is_protected = existing_opt.is_some_and(|r| r.protected_core)
        || delta.base_record.as_ref().is_some_and(|r| r.protected_core)
        || options.extra_protected_mods.contains(&delta.mod_id);

    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {}
        ModSandboxAttestationDeltaOpKind::Remove => {
            if existing_opt.is_none() {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "attestation_records",
                    key: delta.mod_id.as_str().to_owned(),
                });
            }
            if is_protected {
                if !options.is_protected_mod_approved(&delta.mod_id) {
                    return Err(
                        ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved {
                            scope: "attestation_record",
                            target: delta.mod_id.as_str().to_owned(),
                            reason: String::from(
                                "removing protected core attestation record requires explicit approval",
                            ),
                        },
                    );
                }
                overrides += 1;
            }
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let Some(base) = existing_opt.or(delta.base_record.as_ref()) else {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "attestation_records",
                    key: delta.mod_id.as_str().to_owned(),
                });
            };
            if is_protected {
                if !options.is_protected_mod_approved(&delta.mod_id) {
                    return Err(
                        ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved {
                            scope: "attestation_record",
                            target: delta.mod_id.as_str().to_owned(),
                            reason: String::from(
                                "modifying protected core attestation record requires explicit approval",
                            ),
                        },
                    );
                }
                overrides += 1;
            }
            if let Some(target) = &delta.target_record {
                if target.trust_tier < base.trust_tier {
                    if !options.allow_trust_tier_downgrade {
                        return Err(
                            ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved {
                                subject,
                                from: base.trust_tier,
                                to: target.trust_tier,
                            },
                        );
                    }
                    overrides += 1;
                }
                if target.signature_policy < base.signature_policy {
                    if !options.allow_signature_policy_downgrade {
                        return Err(
                            ModSandboxAttestationDeltaError::SignaturePolicyDowngradeUnapproved {
                                subject: format!("attestation:{}", delta.mod_id),
                                from: base.signature_policy,
                                to: target.signature_policy,
                            },
                        );
                    }
                    overrides += 1;
                }
            }
        }
    }
    Ok(overrides)
}

fn check_revocation_security_guards(
    delta: &ModSandboxRevocationDelta,
    current: &ModSandboxTrustBaselineSnapshot,
    options: &ModSandboxAttestationDeltaPreflightOptions,
) -> Result<usize, ModSandboxAttestationDeltaError> {
    let mut overrides = 0_usize;
    let existing_opt = current.revocations.get(&delta.key);

    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {}
        ModSandboxAttestationDeltaOpKind::Remove => {
            let Some(base) = existing_opt.or(delta.base_entry.as_ref()) else {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "revocations",
                    key: delta.key.display_key(),
                });
            };
            if existing_opt.is_none() {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "revocations",
                    key: delta.key.display_key(),
                });
            }
            if base.severity.is_high_risk() {
                if !options.allow_high_risk_revocation_removal {
                    return Err(
                        ModSandboxAttestationDeltaError::RevocationRollbackUnapproved {
                            target: delta.key.display_key(),
                            severity: base.severity,
                            reason: String::from(
                                "removing High/Critical revocation entry requires allow_high_risk_revocation_removal",
                            ),
                        },
                    );
                }
                overrides += 1;
            } else {
                if !options.allow_revocation_rollback {
                    return Err(
                        ModSandboxAttestationDeltaError::RevocationRollbackUnapproved {
                            target: delta.key.display_key(),
                            severity: base.severity,
                            reason: String::from(
                                "removing revocation entry requires allow_revocation_rollback",
                            ),
                        },
                    );
                }
                overrides += 1;
            }
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let Some(base) = existing_opt else {
                return Err(ModSandboxAttestationDeltaError::UnknownTarget {
                    scope: "revocations",
                    key: delta.key.display_key(),
                });
            };
            if let Some(target) = &delta.target_entry {
                if target.severity < base.severity {
                    let allowed = if base.severity.is_high_risk() {
                        options.allow_high_risk_revocation_removal
                    } else {
                        options.allow_revocation_rollback
                    };
                    if !allowed {
                        return Err(
                            ModSandboxAttestationDeltaError::RevocationRollbackUnapproved {
                                target: delta.key.display_key(),
                                severity: base.severity,
                                reason: format!(
                                    "downgrading revocation severity `{}` -> `{}` is blocked",
                                    base.severity.as_str(),
                                    target.severity.as_str()
                                ),
                            },
                        );
                    }
                    overrides += 1;
                }
                if target.revoked_at_epoch < base.revoked_at_epoch {
                    if !options.allow_revocation_rollback {
                        return Err(
                            ModSandboxAttestationDeltaError::RevocationRollbackUnapproved {
                                target: delta.key.display_key(),
                                severity: base.severity,
                                reason: format!(
                                    "revocation epoch rollback ({} -> {}) requires allow_revocation_rollback",
                                    base.revoked_at_epoch, target.revoked_at_epoch
                                ),
                            },
                        );
                    }
                    overrides += 1;
                }
            }
        }
    }
    Ok(overrides)
}

fn validate_snapshot_baseline(
    snapshot: &ModSandboxTrustBaselineSnapshot,
    label: &str,
) -> Result<(), ModSandboxAttestationDeltaError> {
    if snapshot.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION {
        return Err(ModSandboxAttestationDeltaError::BaseSnapshotInvalid {
            reason: format!(
                "{label} snapshot schema version {} != expected {}",
                snapshot.schema_version, MOD_SANDBOX_ATTESTATION_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !snapshot.verify_self_digest() {
        return Err(ModSandboxAttestationDeltaError::BaseSnapshotInvalid {
            reason: format!("{label} snapshot self-digest mismatch"),
        });
    }
    validate_snapshot_semantics(snapshot)
}

fn validate_snapshot_semantics(
    snapshot: &ModSandboxTrustBaselineSnapshot,
) -> Result<(), ModSandboxAttestationDeltaError> {
    validate_baseline_identifier("baseline_id", &snapshot.baseline_id)?;
    if snapshot.baseline_sequence == 0 {
        return Err(ModSandboxAttestationDeltaError::InvalidBaselineSequence {
            sequence: snapshot.baseline_sequence,
        });
    }

    for (map_anchor_id, anchor) in &snapshot.trust_anchors {
        validate_baseline_identifier("anchor_id", map_anchor_id)?;
        if map_anchor_id != &anchor.anchor_id {
            return Err(ModSandboxAttestationDeltaError::BaseSnapshotInvalid {
                reason: format!(
                    "trust_anchors key `{map_anchor_id}` mismatches anchor.anchor_id `{}`",
                    anchor.anchor_id
                ),
            });
        }
        validate_trust_anchor(anchor)?;
    }

    for (map_mod_id, record) in &snapshot.attestation_records {
        if !map_mod_id.is_valid() {
            return Err(ModSandboxAttestationDeltaError::InvalidModId {
                mod_id: map_mod_id.as_str().to_owned(),
            });
        }
        if map_mod_id != &record.mod_id {
            return Err(ModSandboxAttestationDeltaError::BaseSnapshotInvalid {
                reason: format!(
                    "attestation_records key `{map_mod_id}` mismatches record.mod_id `{}`",
                    record.mod_id
                ),
            });
        }
        validate_attestation_record(record)?;

        // 校验证书/信任链绑定约束
        let anchor = snapshot
            .trust_anchors
            .get(&record.anchor_id)
            .ok_or_else(
                || ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                    subject: format!("attestation:{}", record.mod_id),
                    reason: format!("references unknown trust anchor `{}`", record.anchor_id),
                },
            )?;
        if anchor.issuer_id != record.issuer_id {
            return Err(
                ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                    subject: format!("attestation:{}", record.mod_id),
                    reason: format!(
                        "issuer `{}` does not match anchor `{}` issuer `{}`",
                        record.issuer_id, anchor.anchor_id, anchor.issuer_id
                    ),
                },
            );
        }
        if record.trust_tier > anchor.trust_tier {
            return Err(
                ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                    subject: format!("attestation:{}", record.mod_id),
                    reason: format!(
                        "record trust_tier `{}` exceeds anchor `{}` trust_tier `{}`",
                        record.trust_tier.as_str(),
                        anchor.anchor_id,
                        anchor.trust_tier.as_str()
                    ),
                },
            );
        }
        if record.signature_policy < anchor.signature_policy {
            return Err(
                ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                    subject: format!("attestation:{}", record.mod_id),
                    reason: format!(
                        "record signature_policy `{}` is weaker than anchor `{}` requirement `{}`",
                        record.signature_policy.as_str(),
                        anchor.anchor_id,
                        anchor.signature_policy.as_str()
                    ),
                },
            );
        }
        if !anchor.allowed_mod_prefixes.is_empty()
            && !anchor
                .allowed_mod_prefixes
                .iter()
                .any(|prefix| record.mod_id.as_str().starts_with(prefix.as_str()))
        {
            return Err(
                ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                    subject: format!("attestation:{}", record.mod_id),
                    reason: format!(
                        "mod_id `{}` is outside anchor `{}` allowed_mod_prefixes",
                        record.mod_id, anchor.anchor_id
                    ),
                },
            );
        }
    }

    for (key, entry) in &snapshot.revocations {
        validate_revocation_entry(key, entry)?;
    }

    Ok(())
}

fn validate_trust_anchor(
    anchor: &ModSandboxTrustAnchor,
) -> Result<(), ModSandboxAttestationDeltaError> {
    validate_baseline_identifier("anchor_id", &anchor.anchor_id)?;
    validate_issuer_id(&anchor.issuer_id)?;
    if anchor.max_chain_depth == 0 || anchor.max_chain_depth > MAX_MOD_SANDBOX_TRUST_CHAIN_DEPTH {
        return Err(
            ModSandboxAttestationDeltaError::TrustChainConstraintViolation {
                subject: format!("anchor:{}", anchor.anchor_id),
                reason: format!(
                    "max_chain_depth {} must be within 1..={MAX_MOD_SANDBOX_TRUST_CHAIN_DEPTH}",
                    anchor.max_chain_depth
                ),
            },
        );
    }
    for prefix in &anchor.allowed_mod_prefixes {
        if prefix.is_empty()
            || prefix.len() > MAX_PREFIX_LEN
            || prefix.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
                field: "allowed_mod_prefixes",
                value: prefix.clone(),
                reason: format!(
                    "prefix must be non-empty, <= {MAX_PREFIX_LEN} bytes, without whitespace/control chars"
                ),
            });
        }
    }
    Ok(())
}

fn validate_attestation_record(
    record: &ModSandboxAttestationRecord,
) -> Result<(), ModSandboxAttestationDeltaError> {
    if !record.mod_id.is_valid() {
        return Err(ModSandboxAttestationDeltaError::InvalidModId {
            mod_id: record.mod_id.as_str().to_owned(),
        });
    }
    validate_issuer_id(&record.issuer_id)?;
    validate_baseline_identifier("anchor_id", &record.anchor_id)?;
    if record.issued_epoch > record.valid_until_epoch {
        return Err(ModSandboxAttestationDeltaError::InvalidEpochWindow {
            mod_id: record.mod_id.as_str().to_owned(),
            issued_epoch: record.issued_epoch,
            valid_until_epoch: record.valid_until_epoch,
        });
    }
    Ok(())
}

fn validate_revocation_key(
    key: &ModSandboxRevocationKey,
) -> Result<(), ModSandboxAttestationDeltaError> {
    match key.kind {
        ModSandboxRevocationTargetKind::AttestationDigest
        | ModSandboxRevocationTargetKind::PackageDigest => {
            decode_lower_hex_32(&key.target).map_err(|reason| {
                ModSandboxAttestationDeltaError::InvalidIdentifier {
                    field: "revocation.target",
                    value: key.target.clone(),
                    reason,
                }
            })?;
        }
        ModSandboxRevocationTargetKind::ModId => {
            ModId::parse(&key.target).map_err(|_| {
                ModSandboxAttestationDeltaError::InvalidModId {
                    mod_id: key.target.clone(),
                }
            })?;
        }
        ModSandboxRevocationTargetKind::IssuerId => {
            validate_issuer_id(&key.target)?;
        }
    }
    Ok(())
}

fn validate_revocation_entry(
    key: &ModSandboxRevocationKey,
    entry: &ModSandboxRevocationEntry,
) -> Result<(), ModSandboxAttestationDeltaError> {
    validate_revocation_key(key)?;
    if entry.reason.is_empty()
        || entry.reason.len() > MAX_REASON_LEN
        || entry.reason.chars().any(char::is_control)
        || entry.reason.trim() != entry.reason
    {
        return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
            field: "revocation.reason",
            value: entry.reason.clone(),
            reason: format!(
                "reason must be non-empty, trimmed, <= {MAX_REASON_LEN} bytes, without control chars"
            ),
        });
    }
    Ok(())
}

fn validate_issuer_id(issuer: &str) -> Result<(), ModSandboxAttestationDeltaError> {
    if issuer.is_empty()
        || issuer.len() > MAX_ISSUER_LEN
        || issuer.trim() != issuer
        || issuer.chars().any(char::is_control)
    {
        return Err(ModSandboxAttestationDeltaError::InvalidIdentifier {
            field: "issuer_id",
            value: issuer.to_owned(),
            reason: format!(
                "issuer_id must be non-empty, trimmed, <= {MAX_ISSUER_LEN} bytes, without control chars"
            ),
        });
    }
    Ok(())
}

fn validate_anchor_delta_structure(
    delta: &ModSandboxTrustAnchorDelta,
) -> Result<(), ModSandboxAttestationDeltaError> {
    let subject = format!("anchor:{}", delta.anchor_id);
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            let (None, Some(t)) = (&delta.base_anchor, &delta.target_anchor) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add anchor delta must have base_anchor=None and target_anchor=Some",
                    ),
                });
            };
            if t.anchor_id != delta.anchor_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("target_anchor.anchor_id mismatches delta.anchor_id"),
                });
            }
            validate_trust_anchor(t)?;
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let (Some(b), Some(t)) = (&delta.base_anchor, &delta.target_anchor) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify anchor delta must have both base_anchor and target_anchor",
                    ),
                });
            };
            if b.anchor_id != delta.anchor_id || t.anchor_id != delta.anchor_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("anchor_id mismatches delta.anchor_id"),
                });
            }
            if b == t {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("Modify anchor delta base_anchor and target_anchor equal"),
                });
            }
            validate_trust_anchor(b)?;
            validate_trust_anchor(t)?;
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            let (Some(b), None) = (&delta.base_anchor, &delta.target_anchor) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove anchor delta must have base_anchor=Some and target_anchor=None",
                    ),
                });
            };
            if b.anchor_id != delta.anchor_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("base_anchor.anchor_id mismatches delta.anchor_id"),
                });
            }
            validate_trust_anchor(b)?;
        }
    }
    Ok(())
}

fn validate_attestation_delta_structure(
    delta: &ModSandboxAttestationRecordDelta,
) -> Result<(), ModSandboxAttestationDeltaError> {
    let subject = format!("attestation:{}", delta.mod_id);
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            let (None, Some(t)) = (&delta.base_record, &delta.target_record) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add attestation delta must have base_record=None and target_record=Some",
                    ),
                });
            };
            if t.mod_id != delta.mod_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("target_record.mod_id mismatches delta.mod_id"),
                });
            }
            validate_attestation_record(t)?;
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let (Some(b), Some(t)) = (&delta.base_record, &delta.target_record) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify attestation delta must have both base_record and target_record",
                    ),
                });
            };
            if b.mod_id != delta.mod_id || t.mod_id != delta.mod_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("record.mod_id mismatches delta.mod_id"),
                });
            }
            if b == t {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify attestation delta base_record and target_record equal",
                    ),
                });
            }
            validate_attestation_record(b)?;
            validate_attestation_record(t)?;
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            let (Some(b), None) = (&delta.base_record, &delta.target_record) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove attestation delta must have base_record=Some and target_record=None",
                    ),
                });
            };
            if b.mod_id != delta.mod_id {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("base_record.mod_id mismatches delta.mod_id"),
                });
            }
            validate_attestation_record(b)?;
        }
    }
    Ok(())
}

fn validate_revocation_delta_structure(
    delta: &ModSandboxRevocationDelta,
) -> Result<(), ModSandboxAttestationDeltaError> {
    let subject = format!("revocation:{}", delta.key.display_key());
    match delta.op {
        ModSandboxAttestationDeltaOpKind::Add => {
            let (None, Some(t)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add revocation delta must have base_entry=None and target_entry=Some",
                    ),
                });
            };
            validate_revocation_entry(&delta.key, t)?;
        }
        ModSandboxAttestationDeltaOpKind::Modify => {
            let (Some(b), Some(t)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify revocation delta must have both base_entry and target_entry",
                    ),
                });
            };
            if b == t {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify revocation delta base_entry and target_entry equal",
                    ),
                });
            }
            validate_revocation_entry(&delta.key, b)?;
            validate_revocation_entry(&delta.key, t)?;
        }
        ModSandboxAttestationDeltaOpKind::Remove => {
            let (Some(b), None) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModSandboxAttestationDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove revocation delta must have base_entry=Some and target_entry=None",
                    ),
                });
            };
            validate_revocation_entry(&delta.key, b)?;
        }
    }
    Ok(())
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<ModSandboxAttestationDeltaDiagnostic>,
    subject: &str,
    err: &ModSandboxAttestationDeltaError,
) {
    let code = match err {
        ModSandboxAttestationDeltaError::UnsupportedSchemaVersion { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        ModSandboxAttestationDeltaError::InvalidPatchVersion { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidPatchVersion
        }
        ModSandboxAttestationDeltaError::InvalidBaselineSequence { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidBaselineSequence
        }
        ModSandboxAttestationDeltaError::SequenceRegression { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::SequenceRegression
        }
        ModSandboxAttestationDeltaError::InvalidIdentifier { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidIdentifier
        }
        ModSandboxAttestationDeltaError::InvalidModId { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidModId
        }
        ModSandboxAttestationDeltaError::InvalidEpochWindow { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidEpochWindow
        }
        ModSandboxAttestationDeltaError::TrustChainConstraintViolation { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::TrustChainConstraintViolation
        }
        ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::TrustTierDowngradeUnapproved
        }
        ModSandboxAttestationDeltaError::SignaturePolicyDowngradeUnapproved { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::SignaturePolicyDowngradeUnapproved
        }
        ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::ProtectedCoreMutationUnapproved
        }
        ModSandboxAttestationDeltaError::RevocationRollbackUnapproved { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::RevocationRollbackUnapproved
        }
        ModSandboxAttestationDeltaError::BaseSnapshotInvalid { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::BaseSnapshotInvalid
        }
        ModSandboxAttestationDeltaError::BaseBaselineIdMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::BaseBaselineIdMismatch
        }
        ModSandboxAttestationDeltaError::BaseSequenceMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::BaseSequenceMismatch
        }
        ModSandboxAttestationDeltaError::BaseDigestMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::BaseDigestMismatch
        }
        ModSandboxAttestationDeltaError::TargetDigestMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::TargetDigestMismatch
        }
        ModSandboxAttestationDeltaError::PayloadDigestMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::PayloadDigestMismatch
        }
        ModSandboxAttestationDeltaError::SelfDigestMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::SelfDigestMismatch
        }
        ModSandboxAttestationDeltaError::DuplicateOperation { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::DuplicateOperation
        }
        ModSandboxAttestationDeltaError::UnknownTarget { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::UnknownTarget
        }
        ModSandboxAttestationDeltaError::PreconditionDrift { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::PreconditionDrift
        }
        ModSandboxAttestationDeltaError::NonCanonicalOrder { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::NonCanonicalOrder
        }
        ModSandboxAttestationDeltaError::StatsMismatch { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::StatsMismatch
        }
        ModSandboxAttestationDeltaError::InvalidDeltaEntry { .. }
        | ModSandboxAttestationDeltaError::SizeLimitExceeded { .. }
        | ModSandboxAttestationDeltaError::Deserialize { .. } => {
            ModSandboxAttestationDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(ModSandboxAttestationDeltaDiagnostic {
        severity: ModSandboxAttestationDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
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

fn check_payload_size(raw: &str) -> Result<(), ModSandboxAttestationDeltaError> {
    if raw.len() > MAX_MOD_SANDBOX_ATTESTATION_DELTA_BYTES {
        return Err(ModSandboxAttestationDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_SANDBOX_ATTESTATION_DELTA_BYTES,
        });
    }
    Ok(())
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    encode_len(out, set.len());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_trust_anchor(out: &mut Vec<u8>, anchor: &ModSandboxTrustAnchor) {
    encode_str(out, &anchor.anchor_id);
    encode_str(out, &anchor.issuer_id);
    out.extend_from_slice(&anchor.public_key_digest_blake3);
    out.push(anchor.trust_tier.discriminant());
    out.push(anchor.signature_policy.discriminant());
    encode_u32(out, anchor.max_chain_depth);
    out.push(u8::from(anchor.protected_core));
    encode_str_set(out, &anchor.allowed_mod_prefixes);
}

fn encode_opt_trust_anchor(out: &mut Vec<u8>, anchor: Option<&ModSandboxTrustAnchor>) {
    match anchor {
        Some(a) => {
            out.push(1);
            encode_trust_anchor(out, a);
        }
        None => out.push(0),
    }
}

fn encode_attestation_record(out: &mut Vec<u8>, record: &ModSandboxAttestationRecord) {
    encode_str(out, record.mod_id.as_str());
    encode_str(out, &record.issuer_id);
    encode_str(out, &record.anchor_id);
    out.extend_from_slice(&record.attestation_digest_blake3);
    out.extend_from_slice(&record.package_digest_blake3);
    out.extend_from_slice(&record.policy_digest_blake3);
    encode_u64(out, record.issued_epoch);
    encode_u64(out, record.valid_until_epoch);
    out.push(record.trust_tier.discriminant());
    out.push(record.signature_policy.discriminant());
    out.push(u8::from(record.protected_core));
}

fn encode_opt_attestation_record(out: &mut Vec<u8>, record: Option<&ModSandboxAttestationRecord>) {
    match record {
        Some(r) => {
            out.push(1);
            encode_attestation_record(out, r);
        }
        None => out.push(0),
    }
}

fn encode_revocation_key(out: &mut Vec<u8>, key: &ModSandboxRevocationKey) {
    out.push(key.kind.discriminant());
    encode_str(out, &key.target);
}

fn encode_revocation_entry(out: &mut Vec<u8>, entry: &ModSandboxRevocationEntry) {
    out.push(entry.severity.discriminant());
    encode_u64(out, entry.revoked_at_epoch);
    encode_str(out, &entry.reason);
}

fn encode_opt_revocation_entry(out: &mut Vec<u8>, entry: Option<&ModSandboxRevocationEntry>) {
    match entry {
        Some(e) => {
            out.push(1);
            encode_revocation_entry(out, e);
        }
        None => out.push(0),
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &ModSandboxAttestationDeltaStats) {
    encode_len(out, stats.anchors_added);
    encode_len(out, stats.anchors_modified);
    encode_len(out, stats.anchors_removed);
    encode_len(out, stats.attestations_added);
    encode_len(out, stats.attestations_modified);
    encode_len(out, stats.attestations_removed);
    encode_len(out, stats.revocations_added);
    encode_len(out, stats.revocations_modified);
    encode_len(out, stats.revocations_removed);
    out.push(u8::from(stats.baseline_id_changed));
    out.push(u8::from(stats.sequence_changed));
    out.push(u8::from(stats.minimum_trust_tier_changed));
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

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u64(&mut self, value: u64) {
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
}

fn write_str_set_json(writer: &mut JsonWriter<'_>, set: &BTreeSet<String>) {
    writer.begin_array();
    for (idx, item) in set.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item);
    }
    writer.end_array(set.is_empty());
}

fn write_trust_anchor_json(writer: &mut JsonWriter<'_>, anchor: &ModSandboxTrustAnchor) {
    writer.begin_object();
    writer.field("anchor_id", true);
    writer.write_str(&anchor.anchor_id);
    writer.field("issuer_id", false);
    writer.write_str(&anchor.issuer_id);
    writer.field("public_key_digest_blake3", false);
    writer.write_hex32(&anchor.public_key_digest_blake3);
    writer.field("trust_tier", false);
    writer.write_str(anchor.trust_tier.as_str());
    writer.field("signature_policy", false);
    writer.write_str(anchor.signature_policy.as_str());
    writer.field("max_chain_depth", false);
    writer.write_u32(anchor.max_chain_depth);
    writer.field("protected_core", false);
    writer.write_bool(anchor.protected_core);
    writer.field("allowed_mod_prefixes", false);
    write_str_set_json(writer, &anchor.allowed_mod_prefixes);
    writer.end_object(false);
}

fn write_attestation_record_json(
    writer: &mut JsonWriter<'_>,
    record: &ModSandboxAttestationRecord,
) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(record.mod_id.as_str());
    writer.field("issuer_id", false);
    writer.write_str(&record.issuer_id);
    writer.field("anchor_id", false);
    writer.write_str(&record.anchor_id);
    writer.field("attestation_digest_blake3", false);
    writer.write_hex32(&record.attestation_digest_blake3);
    writer.field("package_digest_blake3", false);
    writer.write_hex32(&record.package_digest_blake3);
    writer.field("policy_digest_blake3", false);
    writer.write_hex32(&record.policy_digest_blake3);
    writer.field("issued_epoch", false);
    writer.write_u64(record.issued_epoch);
    writer.field("valid_until_epoch", false);
    writer.write_u64(record.valid_until_epoch);
    writer.field("trust_tier", false);
    writer.write_str(record.trust_tier.as_str());
    writer.field("signature_policy", false);
    writer.write_str(record.signature_policy.as_str());
    writer.field("protected_core", false);
    writer.write_bool(record.protected_core);
    writer.end_object(false);
}

fn write_revocation_key_json(writer: &mut JsonWriter<'_>, key: &ModSandboxRevocationKey) {
    writer.begin_object();
    writer.field("kind", true);
    writer.write_str(key.kind.as_str());
    writer.field("target", false);
    writer.write_str(&key.target);
    writer.end_object(false);
}

fn write_revocation_entry_json(writer: &mut JsonWriter<'_>, entry: &ModSandboxRevocationEntry) {
    writer.begin_object();
    writer.field("severity", true);
    writer.write_str(entry.severity.as_str());
    writer.field("revoked_at_epoch", false);
    writer.write_u64(entry.revoked_at_epoch);
    writer.field("reason", false);
    writer.write_str(&entry.reason);
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &ModSandboxTrustBaselineSnapshot) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(snapshot.schema_version);
    writer.field("baseline_id", false);
    writer.write_str(&snapshot.baseline_id);
    writer.field("baseline_sequence", false);
    writer.write_u64(snapshot.baseline_sequence);
    writer.field("minimum_trust_tier", false);
    writer.write_str(snapshot.minimum_trust_tier.as_str());

    writer.field("trust_anchors", false);
    writer.begin_object();
    for (idx, (anchor_id, anchor)) in snapshot.trust_anchors.iter().enumerate() {
        writer.field(anchor_id, idx == 0);
        write_trust_anchor_json(writer, anchor);
    }
    writer.end_object(snapshot.trust_anchors.is_empty());

    writer.field("attestation_records", false);
    writer.begin_object();
    for (idx, (mod_id, record)) in snapshot.attestation_records.iter().enumerate() {
        writer.field(mod_id.as_str(), idx == 0);
        write_attestation_record_json(writer, record);
    }
    writer.end_object(snapshot.attestation_records.is_empty());

    writer.field("revocations", false);
    writer.begin_array();
    for (idx, (key, entry)) in snapshot.revocations.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        write_revocation_key_json(writer, key);
        writer.field("entry", false);
        write_revocation_entry_json(writer, entry);
        writer.end_object(false);
    }
    writer.end_array(snapshot.revocations.is_empty());

    writer.field("baseline_digest_blake3", false);
    writer.write_hex32(&snapshot.baseline_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModSandboxAttestationDeltaStats) {
    writer.begin_object();
    writer.field("anchors_added", true);
    writer.write_usize(stats.anchors_added);
    writer.field("anchors_modified", false);
    writer.write_usize(stats.anchors_modified);
    writer.field("anchors_removed", false);
    writer.write_usize(stats.anchors_removed);
    writer.field("attestations_added", false);
    writer.write_usize(stats.attestations_added);
    writer.field("attestations_modified", false);
    writer.write_usize(stats.attestations_modified);
    writer.field("attestations_removed", false);
    writer.write_usize(stats.attestations_removed);
    writer.field("revocations_added", false);
    writer.write_usize(stats.revocations_added);
    writer.field("revocations_modified", false);
    writer.write_usize(stats.revocations_modified);
    writer.field("revocations_removed", false);
    writer.write_usize(stats.revocations_removed);
    writer.field("baseline_id_changed", false);
    writer.write_bool(stats.baseline_id_changed);
    writer.field("sequence_changed", false);
    writer.write_bool(stats.sequence_changed);
    writer.field("minimum_trust_tier_changed", false);
    writer.write_bool(stats.minimum_trust_tier_changed);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &ModSandboxAttestationDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_baseline_id", false);
    writer.write_str(&patch.base_baseline_id);
    writer.field("target_baseline_id", false);
    writer.write_str(&patch.target_baseline_id);
    writer.field("base_sequence", false);
    writer.write_u64(patch.base_sequence);
    writer.field("target_sequence", false);
    writer.write_u64(patch.target_sequence);
    writer.field("base_minimum_trust_tier", false);
    writer.write_str(patch.base_minimum_trust_tier.as_str());
    writer.field("target_minimum_trust_tier", false);
    writer.write_str(patch.target_minimum_trust_tier.as_str());
    writer.field("base_baseline_digest_blake3", false);
    writer.write_hex32(&patch.base_baseline_digest_blake3);
    writer.field("target_baseline_digest_blake3", false);
    writer.write_hex32(&patch.target_baseline_digest_blake3);

    writer.field("anchor_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.anchor_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("anchor_id", true);
        writer.write_str(&delta.anchor_id);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_anchor", false);
        match &delta.base_anchor {
            Some(a) => write_trust_anchor_json(writer, a),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_anchor", false);
        match &delta.target_anchor {
            Some(a) => write_trust_anchor_json(writer, a),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.anchor_deltas.is_empty());

    writer.field("attestation_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.attestation_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("mod_id", true);
        writer.write_str(delta.mod_id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_record", false);
        match &delta.base_record {
            Some(r) => write_attestation_record_json(writer, r),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_record", false);
        match &delta.target_record {
            Some(r) => write_attestation_record_json(writer, r),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.attestation_deltas.is_empty());

    writer.field("revocation_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.revocation_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("key", true);
        write_revocation_key_json(writer, &delta.key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(e) => write_revocation_entry_json(writer, e),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(e) => write_revocation_entry_json(writer, e),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.revocation_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("payload_digest_blake3", false);
    writer.write_hex32(&patch.payload_digest_blake3);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModSandboxAttestationDeltaVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("actual_base_digest_blake3", false);
    writer.write_hex32(&report.actual_base_digest_blake3);
    writer.field("simulated_target_digest_blake3", false);
    writer.write_hex32(&report.simulated_target_digest_blake3);
    writer.field("anchor_ops_verified", false);
    writer.write_usize(report.anchor_ops_verified);
    writer.field("attestation_ops_verified", false);
    writer.write_usize(report.attestation_ops_verified);
    writer.field("revocation_ops_verified", false);
    writer.write_usize(report.revocation_ops_verified);
    writer.field("approved_security_overrides", false);
    writer.write_usize(report.approved_security_overrides);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(
    writer: &mut JsonWriter<'_>,
    plan: &ModSandboxAttestationDeltaRollbackPlan,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_baseline_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_baseline_digest_blake3);
    writer.field("post_apply_baseline_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_baseline_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

fn write_diagnostic_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModSandboxAttestationDeltaDiagnosticReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("observed_base_digest_blake3", false);
    writer.write_hex32(&report.observed_base_digest_blake3);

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
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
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
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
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
                    self.depth -= 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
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

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected string for `{field}`")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, String> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!("expected boolean for `{field}`")),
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

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_str_set_json(value: &JsonValue, field: &str) -> Result<BTreeSet<String>, String> {
    let items = expect_array(value, field)?;
    let mut set = BTreeSet::new();
    for item in items {
        let s = expect_str(item, field)?;
        if !set.insert(s.to_owned()) {
            return Err(format!("duplicate string `{s}` in `{field}`"));
        }
    }
    Ok(set)
}

fn decode_mod_id(raw: &str) -> Result<ModId, String> {
    ModId::parse(raw).map_err(|err| format!("invalid ModId `{raw}`: {err}"))
}

fn decode_trust_anchor_json(value: &JsonValue) -> Result<ModSandboxTrustAnchor, String> {
    let obj = expect_object(value, "ModSandboxTrustAnchor")?;
    check_allowed_fields(
        obj,
        &[
            "anchor_id",
            "issuer_id",
            "public_key_digest_blake3",
            "trust_tier",
            "signature_policy",
            "max_chain_depth",
            "protected_core",
            "allowed_mod_prefixes",
        ],
        "ModSandboxTrustAnchor",
    )?;
    Ok(ModSandboxTrustAnchor {
        anchor_id: expect_str(
            req_field(obj, "anchor_id", "ModSandboxTrustAnchor")?,
            "anchor_id",
        )?
        .to_owned(),
        issuer_id: expect_str(
            req_field(obj, "issuer_id", "ModSandboxTrustAnchor")?,
            "issuer_id",
        )?
        .to_owned(),
        public_key_digest_blake3: expect_hash32(
            req_field(obj, "public_key_digest_blake3", "ModSandboxTrustAnchor")?,
            "public_key_digest_blake3",
        )?,
        trust_tier: ModSandboxTrustTier::parse_str(expect_str(
            req_field(obj, "trust_tier", "ModSandboxTrustAnchor")?,
            "trust_tier",
        )?)?,
        signature_policy: ModSandboxSignaturePolicy::parse_str(expect_str(
            req_field(obj, "signature_policy", "ModSandboxTrustAnchor")?,
            "signature_policy",
        )?)?,
        max_chain_depth: expect_u32(
            req_field(obj, "max_chain_depth", "ModSandboxTrustAnchor")?,
            "max_chain_depth",
        )?,
        protected_core: expect_bool(
            req_field(obj, "protected_core", "ModSandboxTrustAnchor")?,
            "protected_core",
        )?,
        allowed_mod_prefixes: decode_str_set_json(
            req_field(obj, "allowed_mod_prefixes", "ModSandboxTrustAnchor")?,
            "allowed_mod_prefixes",
        )?,
    })
}

fn decode_attestation_record_json(
    value: &JsonValue,
) -> Result<ModSandboxAttestationRecord, String> {
    let obj = expect_object(value, "ModSandboxAttestationRecord")?;
    check_allowed_fields(
        obj,
        &[
            "mod_id",
            "issuer_id",
            "anchor_id",
            "attestation_digest_blake3",
            "package_digest_blake3",
            "policy_digest_blake3",
            "issued_epoch",
            "valid_until_epoch",
            "trust_tier",
            "signature_policy",
            "protected_core",
        ],
        "ModSandboxAttestationRecord",
    )?;
    Ok(ModSandboxAttestationRecord {
        mod_id: decode_mod_id(expect_str(
            req_field(obj, "mod_id", "ModSandboxAttestationRecord")?,
            "mod_id",
        )?)?,
        issuer_id: expect_str(
            req_field(obj, "issuer_id", "ModSandboxAttestationRecord")?,
            "issuer_id",
        )?
        .to_owned(),
        anchor_id: expect_str(
            req_field(obj, "anchor_id", "ModSandboxAttestationRecord")?,
            "anchor_id",
        )?
        .to_owned(),
        attestation_digest_blake3: expect_hash32(
            req_field(
                obj,
                "attestation_digest_blake3",
                "ModSandboxAttestationRecord",
            )?,
            "attestation_digest_blake3",
        )?,
        package_digest_blake3: expect_hash32(
            req_field(obj, "package_digest_blake3", "ModSandboxAttestationRecord")?,
            "package_digest_blake3",
        )?,
        policy_digest_blake3: expect_hash32(
            req_field(obj, "policy_digest_blake3", "ModSandboxAttestationRecord")?,
            "policy_digest_blake3",
        )?,
        issued_epoch: expect_u64(
            req_field(obj, "issued_epoch", "ModSandboxAttestationRecord")?,
            "issued_epoch",
        )?,
        valid_until_epoch: expect_u64(
            req_field(obj, "valid_until_epoch", "ModSandboxAttestationRecord")?,
            "valid_until_epoch",
        )?,
        trust_tier: ModSandboxTrustTier::parse_str(expect_str(
            req_field(obj, "trust_tier", "ModSandboxAttestationRecord")?,
            "trust_tier",
        )?)?,
        signature_policy: ModSandboxSignaturePolicy::parse_str(expect_str(
            req_field(obj, "signature_policy", "ModSandboxAttestationRecord")?,
            "signature_policy",
        )?)?,
        protected_core: expect_bool(
            req_field(obj, "protected_core", "ModSandboxAttestationRecord")?,
            "protected_core",
        )?,
    })
}

fn decode_revocation_key_json(value: &JsonValue) -> Result<ModSandboxRevocationKey, String> {
    let obj = expect_object(value, "ModSandboxRevocationKey")?;
    check_allowed_fields(obj, &["kind", "target"], "ModSandboxRevocationKey")?;
    Ok(ModSandboxRevocationKey {
        kind: ModSandboxRevocationTargetKind::parse_str(expect_str(
            req_field(obj, "kind", "ModSandboxRevocationKey")?,
            "kind",
        )?)?,
        target: expect_str(
            req_field(obj, "target", "ModSandboxRevocationKey")?,
            "target",
        )?
        .to_owned(),
    })
}

fn decode_revocation_entry_json(value: &JsonValue) -> Result<ModSandboxRevocationEntry, String> {
    let obj = expect_object(value, "ModSandboxRevocationEntry")?;
    check_allowed_fields(
        obj,
        &["severity", "revoked_at_epoch", "reason"],
        "ModSandboxRevocationEntry",
    )?;
    Ok(ModSandboxRevocationEntry {
        severity: ModSandboxRevocationSeverity::parse_str(expect_str(
            req_field(obj, "severity", "ModSandboxRevocationEntry")?,
            "severity",
        )?)?,
        revoked_at_epoch: expect_u64(
            req_field(obj, "revoked_at_epoch", "ModSandboxRevocationEntry")?,
            "revoked_at_epoch",
        )?,
        reason: expect_str(
            req_field(obj, "reason", "ModSandboxRevocationEntry")?,
            "reason",
        )?
        .to_owned(),
    })
}

fn decode_snapshot_json(value: &JsonValue) -> Result<ModSandboxTrustBaselineSnapshot, String> {
    let obj = expect_object(value, "ModSandboxTrustBaselineSnapshot")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "baseline_id",
            "baseline_sequence",
            "minimum_trust_tier",
            "trust_anchors",
            "attestation_records",
            "revocations",
            "baseline_digest_blake3",
        ],
        "ModSandboxTrustBaselineSnapshot",
    )?;

    let anchors_obj = expect_object(
        req_field(obj, "trust_anchors", "ModSandboxTrustBaselineSnapshot")?,
        "trust_anchors",
    )?;
    let mut trust_anchors = BTreeMap::new();
    for (k, v) in anchors_obj {
        trust_anchors.insert(k.clone(), decode_trust_anchor_json(v)?);
    }

    let records_obj = expect_object(
        req_field(
            obj,
            "attestation_records",
            "ModSandboxTrustBaselineSnapshot",
        )?,
        "attestation_records",
    )?;
    let mut attestation_records = BTreeMap::new();
    for (k, v) in records_obj {
        attestation_records.insert(decode_mod_id(k)?, decode_attestation_record_json(v)?);
    }

    let rev_arr = expect_array(
        req_field(obj, "revocations", "ModSandboxTrustBaselineSnapshot")?,
        "revocations",
    )?;
    let mut revocations = BTreeMap::new();
    for item in rev_arr {
        let r_obj = expect_object(item, "revocation_pair")?;
        check_allowed_fields(r_obj, &["key", "entry"], "revocation_pair")?;
        let key = decode_revocation_key_json(req_field(r_obj, "key", "revocation_pair")?)?;
        let entry = decode_revocation_entry_json(req_field(r_obj, "entry", "revocation_pair")?)?;
        if revocations.insert(key.clone(), entry).is_some() {
            return Err(format!("duplicate revocation key `{}`", key.display_key()));
        }
    }

    Ok(ModSandboxTrustBaselineSnapshot {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModSandboxTrustBaselineSnapshot")?,
            "schema_version",
        )?,
        baseline_id: expect_str(
            req_field(obj, "baseline_id", "ModSandboxTrustBaselineSnapshot")?,
            "baseline_id",
        )?
        .to_owned(),
        baseline_sequence: expect_u64(
            req_field(obj, "baseline_sequence", "ModSandboxTrustBaselineSnapshot")?,
            "baseline_sequence",
        )?,
        minimum_trust_tier: ModSandboxTrustTier::parse_str(expect_str(
            req_field(obj, "minimum_trust_tier", "ModSandboxTrustBaselineSnapshot")?,
            "minimum_trust_tier",
        )?)?,
        trust_anchors,
        attestation_records,
        revocations,
        baseline_digest_blake3: expect_hash32(
            req_field(
                obj,
                "baseline_digest_blake3",
                "ModSandboxTrustBaselineSnapshot",
            )?,
            "baseline_digest_blake3",
        )?,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModSandboxAttestationDeltaStats, String> {
    let obj = expect_object(value, "ModSandboxAttestationDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "anchors_added",
            "anchors_modified",
            "anchors_removed",
            "attestations_added",
            "attestations_modified",
            "attestations_removed",
            "revocations_added",
            "revocations_modified",
            "revocations_removed",
            "baseline_id_changed",
            "sequence_changed",
            "minimum_trust_tier_changed",
        ],
        "ModSandboxAttestationDeltaStats",
    )?;
    Ok(ModSandboxAttestationDeltaStats {
        anchors_added: expect_usize(
            req_field(obj, "anchors_added", "ModSandboxAttestationDeltaStats")?,
            "anchors_added",
        )?,
        anchors_modified: expect_usize(
            req_field(obj, "anchors_modified", "ModSandboxAttestationDeltaStats")?,
            "anchors_modified",
        )?,
        anchors_removed: expect_usize(
            req_field(obj, "anchors_removed", "ModSandboxAttestationDeltaStats")?,
            "anchors_removed",
        )?,
        attestations_added: expect_usize(
            req_field(obj, "attestations_added", "ModSandboxAttestationDeltaStats")?,
            "attestations_added",
        )?,
        attestations_modified: expect_usize(
            req_field(
                obj,
                "attestations_modified",
                "ModSandboxAttestationDeltaStats",
            )?,
            "attestations_modified",
        )?,
        attestations_removed: expect_usize(
            req_field(
                obj,
                "attestations_removed",
                "ModSandboxAttestationDeltaStats",
            )?,
            "attestations_removed",
        )?,
        revocations_added: expect_usize(
            req_field(obj, "revocations_added", "ModSandboxAttestationDeltaStats")?,
            "revocations_added",
        )?,
        revocations_modified: expect_usize(
            req_field(
                obj,
                "revocations_modified",
                "ModSandboxAttestationDeltaStats",
            )?,
            "revocations_modified",
        )?,
        revocations_removed: expect_usize(
            req_field(
                obj,
                "revocations_removed",
                "ModSandboxAttestationDeltaStats",
            )?,
            "revocations_removed",
        )?,
        baseline_id_changed: expect_bool(
            req_field(
                obj,
                "baseline_id_changed",
                "ModSandboxAttestationDeltaStats",
            )?,
            "baseline_id_changed",
        )?,
        sequence_changed: expect_bool(
            req_field(obj, "sequence_changed", "ModSandboxAttestationDeltaStats")?,
            "sequence_changed",
        )?,
        minimum_trust_tier_changed: expect_bool(
            req_field(
                obj,
                "minimum_trust_tier_changed",
                "ModSandboxAttestationDeltaStats",
            )?,
            "minimum_trust_tier_changed",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModSandboxAttestationDeltaPatch, String> {
    let obj = expect_object(value, "ModSandboxAttestationDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_baseline_id",
            "target_baseline_id",
            "base_sequence",
            "target_sequence",
            "base_minimum_trust_tier",
            "target_minimum_trust_tier",
            "base_baseline_digest_blake3",
            "target_baseline_digest_blake3",
            "anchor_deltas",
            "attestation_deltas",
            "revocation_deltas",
            "stats",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
        "ModSandboxAttestationDeltaPatch",
    )?;

    let raw_anchors = expect_array(
        req_field(obj, "anchor_deltas", "ModSandboxAttestationDeltaPatch")?,
        "anchor_deltas",
    )?;
    let mut anchor_deltas = Vec::with_capacity(raw_anchors.len());
    for item in raw_anchors {
        let a_obj = expect_object(item, "ModSandboxTrustAnchorDelta")?;
        check_allowed_fields(
            a_obj,
            &["anchor_id", "op", "base_anchor", "target_anchor"],
            "ModSandboxTrustAnchorDelta",
        )?;
        let base_anchor = match req_field(a_obj, "base_anchor", "ModSandboxTrustAnchorDelta")? {
            JsonValue::Null => None,
            v => Some(decode_trust_anchor_json(v)?),
        };
        let target_anchor = match req_field(a_obj, "target_anchor", "ModSandboxTrustAnchorDelta")? {
            JsonValue::Null => None,
            v => Some(decode_trust_anchor_json(v)?),
        };
        anchor_deltas.push(ModSandboxTrustAnchorDelta {
            anchor_id: expect_str(
                req_field(a_obj, "anchor_id", "ModSandboxTrustAnchorDelta")?,
                "anchor_id",
            )?
            .to_owned(),
            op: ModSandboxAttestationDeltaOpKind::parse_str(expect_str(
                req_field(a_obj, "op", "ModSandboxTrustAnchorDelta")?,
                "op",
            )?)?,
            base_anchor,
            target_anchor,
        });
    }

    let raw_atts = expect_array(
        req_field(obj, "attestation_deltas", "ModSandboxAttestationDeltaPatch")?,
        "attestation_deltas",
    )?;
    let mut attestation_deltas = Vec::with_capacity(raw_atts.len());
    for item in raw_atts {
        let r_obj = expect_object(item, "ModSandboxAttestationRecordDelta")?;
        check_allowed_fields(
            r_obj,
            &["mod_id", "op", "base_record", "target_record"],
            "ModSandboxAttestationRecordDelta",
        )?;
        let base_record = match req_field(r_obj, "base_record", "ModSandboxAttestationRecordDelta")?
        {
            JsonValue::Null => None,
            v => Some(decode_attestation_record_json(v)?),
        };
        let target_record =
            match req_field(r_obj, "target_record", "ModSandboxAttestationRecordDelta")? {
                JsonValue::Null => None,
                v => Some(decode_attestation_record_json(v)?),
            };
        attestation_deltas.push(ModSandboxAttestationRecordDelta {
            mod_id: decode_mod_id(expect_str(
                req_field(r_obj, "mod_id", "ModSandboxAttestationRecordDelta")?,
                "mod_id",
            )?)?,
            op: ModSandboxAttestationDeltaOpKind::parse_str(expect_str(
                req_field(r_obj, "op", "ModSandboxAttestationRecordDelta")?,
                "op",
            )?)?,
            base_record,
            target_record,
        });
    }

    let raw_revs = expect_array(
        req_field(obj, "revocation_deltas", "ModSandboxAttestationDeltaPatch")?,
        "revocation_deltas",
    )?;
    let mut revocation_deltas = Vec::with_capacity(raw_revs.len());
    for item in raw_revs {
        let v_obj = expect_object(item, "ModSandboxRevocationDelta")?;
        check_allowed_fields(
            v_obj,
            &["key", "op", "base_entry", "target_entry"],
            "ModSandboxRevocationDelta",
        )?;
        let base_entry = match req_field(v_obj, "base_entry", "ModSandboxRevocationDelta")? {
            JsonValue::Null => None,
            v => Some(decode_revocation_entry_json(v)?),
        };
        let target_entry = match req_field(v_obj, "target_entry", "ModSandboxRevocationDelta")? {
            JsonValue::Null => None,
            v => Some(decode_revocation_entry_json(v)?),
        };
        revocation_deltas.push(ModSandboxRevocationDelta {
            key: decode_revocation_key_json(req_field(v_obj, "key", "ModSandboxRevocationDelta")?)?,
            op: ModSandboxAttestationDeltaOpKind::parse_str(expect_str(
                req_field(v_obj, "op", "ModSandboxRevocationDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    Ok(ModSandboxAttestationDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModSandboxAttestationDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "logical_patch_version",
        )?,
        base_baseline_id: expect_str(
            req_field(obj, "base_baseline_id", "ModSandboxAttestationDeltaPatch")?,
            "base_baseline_id",
        )?
        .to_owned(),
        target_baseline_id: expect_str(
            req_field(obj, "target_baseline_id", "ModSandboxAttestationDeltaPatch")?,
            "target_baseline_id",
        )?
        .to_owned(),
        base_sequence: expect_u64(
            req_field(obj, "base_sequence", "ModSandboxAttestationDeltaPatch")?,
            "base_sequence",
        )?,
        target_sequence: expect_u64(
            req_field(obj, "target_sequence", "ModSandboxAttestationDeltaPatch")?,
            "target_sequence",
        )?,
        base_minimum_trust_tier: ModSandboxTrustTier::parse_str(expect_str(
            req_field(
                obj,
                "base_minimum_trust_tier",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "base_minimum_trust_tier",
        )?)?,
        target_minimum_trust_tier: ModSandboxTrustTier::parse_str(expect_str(
            req_field(
                obj,
                "target_minimum_trust_tier",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "target_minimum_trust_tier",
        )?)?,
        base_baseline_digest_blake3: expect_hash32(
            req_field(
                obj,
                "base_baseline_digest_blake3",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "base_baseline_digest_blake3",
        )?,
        target_baseline_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_baseline_digest_blake3",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "target_baseline_digest_blake3",
        )?,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "ModSandboxAttestationDeltaPatch")?)?,
        payload_digest_blake3: expect_hash32(
            req_field(
                obj,
                "payload_digest_blake3",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "payload_digest_blake3",
        )?,
        patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "patch_digest_blake3",
                "ModSandboxAttestationDeltaPatch",
            )?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(
    value: &JsonValue,
) -> Result<ModSandboxAttestationDeltaRollbackPlan, String> {
    let obj = expect_object(value, "ModSandboxAttestationDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_baseline_digest_blake3",
            "post_apply_baseline_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "ModSandboxAttestationDeltaRollbackPlan",
    )?;
    Ok(ModSandboxAttestationDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(
                obj,
                "schema_version",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_baseline_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_baseline_digest_blake3",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "pre_apply_baseline_digest_blake3",
        )?,
        post_apply_baseline_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_baseline_digest_blake3",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "post_apply_baseline_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "ModSandboxAttestationDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "ModSandboxAttestationDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_tag(tag: &str) -> [u8; 32] {
        *blake3::hash(tag.as_bytes()).as_bytes()
    }

    fn make_anchor(
        id: &str,
        issuer: &str,
        tier: ModSandboxTrustTier,
        sig: ModSandboxSignaturePolicy,
        protected: bool,
    ) -> ModSandboxTrustAnchor {
        ModSandboxTrustAnchor::new(id, issuer, hash_tag(id), tier, sig, 3)
            .with_protected_core(protected)
    }

    fn make_record(
        mod_name: &str,
        issuer: &str,
        anchor_id: &str,
        tier: ModSandboxTrustTier,
        sig: ModSandboxSignaturePolicy,
        protected: bool,
    ) -> ModSandboxAttestationRecord {
        ModSandboxAttestationRecord {
            mod_id: ModId::parse(mod_name).expect("mod_id"),
            issuer_id: issuer.to_owned(),
            anchor_id: anchor_id.to_owned(),
            attestation_digest_blake3: hash_tag(&format!("att:{mod_name}")),
            package_digest_blake3: hash_tag(&format!("pkg:{mod_name}")),
            policy_digest_blake3: hash_tag(&format!("pol:{mod_name}")),
            issued_epoch: 100,
            valid_until_epoch: 500,
            trust_tier: tier,
            signature_policy: sig,
            protected_core: protected,
        }
    }

    #[test]
    fn unit_identifier_validation_and_idempotent_noop_plan() {
        assert!(validate_baseline_identifier("baseline_id", "trust.v1_prod").is_ok());
        assert!(validate_baseline_identifier("baseline_id", "a").is_err());
        assert!(validate_baseline_identifier("baseline_id", "BadUpper").is_err());

        let base = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("trust-base-v1")
            .with_baseline_sequence(1)
            .with_minimum_trust_tier(ModSandboxTrustTier::Community)
            .add_trust_anchor(make_anchor(
                "core-root",
                "issuer.core",
                ModSandboxTrustTier::CoreSystem,
                ModSandboxSignaturePolicy::HardwareRooted,
                true,
            ))
            .add_attestation_record(make_record(
                "mod_core",
                "issuer.core",
                "core-root",
                ModSandboxTrustTier::CoreSystem,
                ModSandboxSignaturePolicy::HardwareRooted,
                true,
            ))
            .build()
            .expect("base");
        assert!(base.verify_self_digest());

        let noop = plan_mod_sandbox_attestation_delta(&base, &base, 1).expect("noop");
        assert!(noop.is_no_op());
        assert!(noop.verify_self_digest());
        let ver = verify_mod_sandbox_attestation_delta(&base, &noop).expect("verify noop");
        assert!(ver.verify_self_digest());
        assert_eq!(ver.anchor_ops_verified, 0);
        assert_eq!(ver.attestation_ops_verified, 0);
        assert_eq!(ver.revocation_ops_verified, 0);
    }

    #[test]
    fn unit_plan_determinism_across_insertion_order() {
        let a1 = make_anchor(
            "anchor-alpha",
            "issuer.alpha",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        );
        let a2 = make_anchor(
            "anchor-beta",
            "issuer.beta",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
        );
        let r1 = make_record(
            "mod_alpha",
            "issuer.alpha",
            "anchor-alpha",
            ModSandboxTrustTier::Official,
            ModSandboxSignaturePolicy::Ed25519MultiSig,
            false,
        );
        let r2 = make_record(
            "mod_beta",
            "issuer.beta",
            "anchor-beta",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
        );
        let rk1 = ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_bad_1");
        let re1 = ModSandboxRevocationEntry::new(
            ModSandboxRevocationSeverity::Critical,
            200,
            "compromised key",
        );
        let rk2 =
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::IssuerId, "issuer.rogue");
        let re2 = ModSandboxRevocationEntry::new(
            ModSandboxRevocationSeverity::Advisory,
            210,
            "deprecated issuer",
        );

        let snap_a = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("det-v1")
            .with_baseline_sequence(3)
            .add_trust_anchor(a1.clone())
            .add_trust_anchor(a2.clone())
            .add_attestation_record(r1.clone())
            .add_attestation_record(r2.clone())
            .add_revocation(rk1.clone(), re1.clone())
            .add_revocation(rk2.clone(), re2.clone())
            .build()
            .expect("snap_a");

        let snap_b = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("det-v1")
            .with_baseline_sequence(3)
            .add_trust_anchor(a2)
            .add_trust_anchor(a1)
            .add_attestation_record(r2)
            .add_attestation_record(r1)
            .add_revocation(rk2, re2)
            .add_revocation(rk1, re1)
            .build()
            .expect("snap_b");

        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.baseline_digest_blake3, snap_b.baseline_digest_blake3);
        assert_eq!(
            snap_a.to_deterministic_json(true),
            snap_b.to_deterministic_json(true)
        );
    }

    #[test]
    fn unit_dual_layer_blake3_tamper_detection() {
        let base = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("tamper-v1")
            .with_baseline_sequence(1)
            .add_trust_anchor(make_anchor(
                "anchor-a",
                "issuer.a",
                ModSandboxTrustTier::Verified,
                ModSandboxSignaturePolicy::Ed25519,
                false,
            ))
            .build()
            .expect("base");
        let target = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("tamper-v1")
            .with_baseline_sequence(2)
            .add_trust_anchor(make_anchor(
                "anchor-a",
                "issuer.a",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                false,
            ))
            .build()
            .expect("target");

        let patch = plan_mod_sandbox_attestation_delta(&base, &target, 1).expect("plan");
        assert_ne!(patch.payload_digest_blake3, patch.patch_digest_blake3);
        assert!(patch.verify_self_digest());

        let mut bad_payload = patch.clone();
        bad_payload.payload_digest_blake3[0] ^= 0xff;
        assert!(!bad_payload.verify_self_digest());
        assert!(matches!(
            bad_payload.validate_integrity(),
            Err(ModSandboxAttestationDeltaError::PayloadDigestMismatch { .. })
        ));

        let mut bad_envelope = patch;
        bad_envelope.patch_digest_blake3[31] ^= 0x01;
        assert!(!bad_envelope.verify_self_digest());
        assert!(matches!(
            bad_envelope.validate_integrity(),
            Err(ModSandboxAttestationDeltaError::SelfDigestMismatch { .. })
        ));
    }

    #[test]
    fn unit_downgrade_and_protected_core_guards_zero_side_effects() {
        let base = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("guard-v1")
            .with_baseline_sequence(5)
            .with_minimum_trust_tier(ModSandboxTrustTier::Verified)
            .add_trust_anchor(make_anchor(
                "core-root",
                "issuer.core",
                ModSandboxTrustTier::CoreSystem,
                ModSandboxSignaturePolicy::HardwareRooted,
                true,
            ))
            .add_trust_anchor(make_anchor(
                "comm-anchor",
                "issuer.comm",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                false,
            ))
            .build()
            .expect("base");

        // 尝试降级非核心锚的信任等级与签名策略
        let downgraded = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("guard-v1")
            .with_baseline_sequence(6)
            .with_minimum_trust_tier(ModSandboxTrustTier::Verified)
            .add_trust_anchor(make_anchor(
                "core-root",
                "issuer.core",
                ModSandboxTrustTier::CoreSystem,
                ModSandboxSignaturePolicy::HardwareRooted,
                true,
            ))
            .add_trust_anchor(make_anchor(
                "comm-anchor",
                "issuer.comm",
                ModSandboxTrustTier::Community,
                ModSandboxSignaturePolicy::Ed25519,
                false,
            ))
            .build()
            .expect("downgraded");

        let patch_down = plan_mod_sandbox_attestation_delta(&base, &downgraded, 2).expect("plan");
        let mut working = base.clone();
        assert!(matches!(
            apply_mod_sandbox_attestation_delta(&mut working, &patch_down),
            Err(ModSandboxAttestationDeltaError::TrustTierDowngradeUnapproved { .. })
        ));
        assert_eq!(working, base);

        let diag = diagnose_mod_sandbox_attestation_delta(&base, &patch_down);
        assert!(diag.has_errors());
        assert!(diag.diagnostics.iter().any(|d| {
            d.code == ModSandboxAttestationDeltaDiagnosticCode::TrustTierDowngradeUnapproved
        }));

        // 尝试移除受保护核心信任锚
        let core_removed = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("guard-v1")
            .with_baseline_sequence(6)
            .with_minimum_trust_tier(ModSandboxTrustTier::Verified)
            .add_trust_anchor(make_anchor(
                "comm-anchor",
                "issuer.comm",
                ModSandboxTrustTier::Official,
                ModSandboxSignaturePolicy::Ed25519MultiSig,
                false,
            ))
            .build()
            .expect("core_removed");
        let patch_rm = plan_mod_sandbox_attestation_delta(&base, &core_removed, 3).expect("plan");
        assert!(matches!(
            apply_mod_sandbox_attestation_delta(&mut working, &patch_rm),
            Err(ModSandboxAttestationDeltaError::ProtectedCoreMutationUnapproved { .. })
        ));
        assert_eq!(working, base);
    }

    #[test]
    fn unit_revocation_rollback_and_sequence_regression_blocked() {
        let rev_key =
            ModSandboxRevocationKey::new(ModSandboxRevocationTargetKind::ModId, "mod_malicious");
        let rev_entry = ModSandboxRevocationEntry::new(
            ModSandboxRevocationSeverity::Critical,
            100,
            "malicious payload",
        );
        let base = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("rev-v1")
            .with_baseline_sequence(10)
            .add_revocation(rev_key, rev_entry)
            .build()
            .expect("base");

        // 1. 尝试解除高危撤销项
        let cleared = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("rev-v1")
            .with_baseline_sequence(11)
            .build()
            .expect("cleared");
        let patch_clear = plan_mod_sandbox_attestation_delta(&base, &cleared, 1).expect("plan");
        let mut working = base.clone();
        assert!(matches!(
            apply_mod_sandbox_attestation_delta(&mut working, &patch_clear),
            Err(ModSandboxAttestationDeltaError::RevocationRollbackUnapproved { .. })
        ));
        assert_eq!(working, base);

        // 2. 尝试序列号倒退（10 -> 9）
        let regressed = ModSandboxTrustBaselineSnapshot::builder()
            .with_baseline_id("rev-v1")
            .with_baseline_sequence(9)
            .add_revocation(
                ModSandboxRevocationKey::new(
                    ModSandboxRevocationTargetKind::ModId,
                    "mod_malicious",
                ),
                ModSandboxRevocationEntry::new(
                    ModSandboxRevocationSeverity::Critical,
                    100,
                    "malicious payload",
                ),
            )
            .build()
            .expect("regressed");
        let patch_reg = plan_mod_sandbox_attestation_delta(&base, &regressed, 2).expect("plan");
        assert!(matches!(
            apply_mod_sandbox_attestation_delta(&mut working, &patch_reg),
            Err(ModSandboxAttestationDeltaError::SequenceRegression {
                base_sequence: 10,
                target_sequence: 9
            })
        ));
        assert_eq!(working, base);
    }
}

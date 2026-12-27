//! Mod 沙箱资源配额策略增量补丁与安全合并校验引擎（Spec #293）。
//!
//! 本模块围绕 [`ModSandboxQuotaPolicy`] 提供确定性、零浮点、零墙钟、零新增依赖的
//! 增量补丁规划、离线预检、结构化诊断、原子应用与单步逆向回滚能力：
//! - **规范化增量补丁数据模型**：支持配额标量字段覆盖与扩展名/挂载前缀/挂载域集合的
//!   新增与移除，支持策略标签与逻辑版本号校验、锁定保护及安全上限约束；
//! - **确定性增量补丁规划**：比较源配额策略与目标配额策略，生成严格有序且绑定基线/目标
//!   摘要与域分离 BLAKE3 自摘要的 [`ModSandboxQuotaDeltaPatch`]；
//! - **离线预检与安全校验**：检测基线摘要失配、自摘要篡改、越界/非法配额数值、重复操作、
//!   未知目标、受保护策略越权放宽及安全上限超限等违规并输出带自摘要的
//!   [`ModSandboxQuotaDeltaDiagnosticReport`]，预检失败时不修改原策略；
//! - **原子应用与单步逆向回滚**：合法补丁原子应用并生成可验证、可执行的
//!   [`ModSandboxQuotaDeltaRollbackPlan`]，保证 `apply` + `revert` 严格可逆还原；
//! - **严格编解码与缓冲复用**：全程规范 LF 换行输出，支持 RON / JSON 严格往返
//!   （拒绝未知字段与重复键）以及 `*_into(&mut String)` 缓冲复用接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_sandbox_quota::{
    MOD_SANDBOX_BASIS_POINTS_SCALE, ModSandboxQuotaPolicy, ModSandboxQuotaPreset,
};

/// Mod 沙箱资源配额增量补丁引擎当前支持的模式版本号。
pub const MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_MOD_SANDBOX_QUOTA_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// 配额增量补丁 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-quota-delta-patch:v1\0";

/// 配额增量预检验证报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-quota-delta-verification:v1\0";

/// 配额增量单步逆向回滚计划 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-quota-delta-rollback:v1\0";

/// 配额增量结构化诊断报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-quota-delta-diagnostic:v1\0";

const POLICY_LABEL_MIN_LEN: usize = 2;
const POLICY_LABEL_MAX_LEN: usize = 64;
const MAX_SET_ENTRY_LEN: usize = 256;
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

/// Mod 沙箱资源配额策略增量补丁引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaError {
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
    /// 策略标签或标识符非法。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// 基线或目标配额策略自身校验失败。
    BasePolicyInvalid { reason: String },
    /// 基线策略 BLAKE3 摘要失配。
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 模拟应用后的目标策略摘要与补丁声明不符。
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 补丁或回滚计划的域分离自摘要被篡改。
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    /// 存在重复的标量或集合增量操作。
    DuplicateOperation { field: &'static str, key: String },
    /// 移除或修改目标不存在。
    UnknownTarget { field: &'static str, key: String },
    /// 增量操作前置条件漂移。
    PreconditionDrift { field: &'static str, reason: String },
    /// 配额数值或字段值非法/越界。
    InvalidQuotaValue { field: &'static str, reason: String },
    /// 未经审批放宽受保护的配额限制或黑名单。
    ProtectedPolicyRelaxationUnapproved { field: &'static str, reason: String },
    /// 超出安全上限约束。
    SafetyCeilingExceeded {
        field: &'static str,
        actual: u64,
        max_allowed: u64,
    },
    /// 增量条目未按规范顺序严格递增排列。
    NonCanonicalOrder { message: String },
    /// 增量条目结构非法。
    InvalidDeltaEntry { subject: String, reason: String },
    /// 补丁统计计数与明细不一致。
    StatsMismatch { reason: String },
}

impl fmt::Display for ModSandboxQuotaDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox quota delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod sandbox quota delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod sandbox quota delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::BasePolicyInvalid { reason } => {
                write!(f, "mod sandbox quota policy is invalid: {reason}")
            }
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base mod sandbox quota policy digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target mod sandbox quota policy digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::DuplicateOperation { field, key } => {
                write!(f, "duplicate delta operation for `{field}` key `{key}`")
            }
            Self::UnknownTarget { field, key } => {
                write!(f, "unknown target `{key}` in `{field}`")
            }
            Self::PreconditionDrift { field, reason } => {
                write!(f, "precondition drift on `{field}`: {reason}")
            }
            Self::InvalidQuotaValue { field, reason } => {
                write!(f, "invalid quota value for `{field}`: {reason}")
            }
            Self::ProtectedPolicyRelaxationUnapproved { field, reason } => {
                write!(f, "unapproved policy relaxation on `{field}`: {reason}")
            }
            Self::SafetyCeilingExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "safety ceiling exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(
                    f,
                    "non-canonical mod sandbox quota delta ordering: {message}"
                )
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "mod sandbox quota delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for ModSandboxQuotaDeltaError {}

/// 配额策略标量字段枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaScalarField {
    Preset,
    MaxFileCount,
    MaxTotalBytes,
    MaxSingleFileBytes,
    MaxPathDepth,
    MaxOverrideRatioBps,
    WarningThresholdBps,
    RequireContentDigest,
}

impl ModSandboxQuotaScalarField {
    /// 返回稳定字段名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preset => "preset",
            Self::MaxFileCount => "max_file_count",
            Self::MaxTotalBytes => "max_total_bytes",
            Self::MaxSingleFileBytes => "max_single_file_bytes",
            Self::MaxPathDepth => "max_path_depth",
            Self::MaxOverrideRatioBps => "max_override_ratio_bps",
            Self::WarningThresholdBps => "warning_threshold_bps",
            Self::RequireContentDigest => "require_content_digest",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "preset" => Ok(Self::Preset),
            "max_file_count" => Ok(Self::MaxFileCount),
            "max_total_bytes" => Ok(Self::MaxTotalBytes),
            "max_single_file_bytes" => Ok(Self::MaxSingleFileBytes),
            "max_path_depth" => Ok(Self::MaxPathDepth),
            "max_override_ratio_bps" => Ok(Self::MaxOverrideRatioBps),
            "warning_threshold_bps" => Ok(Self::WarningThresholdBps),
            "require_content_digest" => Ok(Self::RequireContentDigest),
            other => Err(format!("unknown ModSandboxQuotaScalarField `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Preset => 1,
            Self::MaxFileCount => 2,
            Self::MaxTotalBytes => 3,
            Self::MaxSingleFileBytes => 4,
            Self::MaxPathDepth => 5,
            Self::MaxOverrideRatioBps => 6,
            Self::WarningThresholdBps => 7,
            Self::RequireContentDigest => 8,
        }
    }
}

/// 配额策略集合字段枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaSetField {
    AllowedExtensions,
    DeniedExtensions,
    AllowedMountPrefixes,
    DeniedMountPrefixes,
    AllowedMountDomains,
    DeniedMountDomains,
}

impl ModSandboxQuotaSetField {
    /// 返回稳定字段名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowedExtensions => "allowed_extensions",
            Self::DeniedExtensions => "denied_extensions",
            Self::AllowedMountPrefixes => "allowed_mount_prefixes",
            Self::DeniedMountPrefixes => "denied_mount_prefixes",
            Self::AllowedMountDomains => "allowed_mount_domains",
            Self::DeniedMountDomains => "denied_mount_domains",
        }
    }

    /// 返回该集合是否属于安全拒绝列表（移除需要显式审批）。
    #[must_use]
    pub const fn is_denylist(self) -> bool {
        matches!(
            self,
            Self::DeniedExtensions | Self::DeniedMountPrefixes | Self::DeniedMountDomains
        )
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "allowed_extensions" => Ok(Self::AllowedExtensions),
            "denied_extensions" => Ok(Self::DeniedExtensions),
            "allowed_mount_prefixes" => Ok(Self::AllowedMountPrefixes),
            "denied_mount_prefixes" => Ok(Self::DeniedMountPrefixes),
            "allowed_mount_domains" => Ok(Self::AllowedMountDomains),
            "denied_mount_domains" => Ok(Self::DeniedMountDomains),
            other => Err(format!("unknown ModSandboxQuotaSetField `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::AllowedExtensions => 1,
            Self::DeniedExtensions => 2,
            Self::AllowedMountPrefixes => 3,
            Self::DeniedMountPrefixes => 4,
            Self::AllowedMountDomains => 5,
            Self::DeniedMountDomains => 6,
        }
    }
}

/// 集合条目增量操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaSetOpKind {
    /// 新增集合条目。
    Add,
    /// 移除已有集合条目。
    Remove,
}

impl ModSandboxQuotaSetOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModSandboxQuotaSetOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Remove => 2,
        }
    }
}

/// 离线诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModSandboxQuotaDeltaDiagnosticSeverity {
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
pub enum ModSandboxQuotaDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    InvalidIdentifier,
    BasePolicyInvalid,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    DuplicateOperation,
    UnknownTarget,
    PreconditionDrift,
    InvalidQuotaValue,
    ProtectedPolicyRelaxationUnapproved,
    SafetyCeilingExceeded,
    NonCanonicalOrder,
    InvalidDeltaEntry,
    StatsMismatch,
}

impl ModSandboxQuotaDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::BasePolicyInvalid => "BasePolicyInvalid",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::DuplicateOperation => "DuplicateOperation",
            Self::UnknownTarget => "UnknownTarget",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::InvalidQuotaValue => "InvalidQuotaValue",
            Self::ProtectedPolicyRelaxationUnapproved => "ProtectedPolicyRelaxationUnapproved",
            Self::SafetyCeilingExceeded => "SafetyCeilingExceeded",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
            Self::StatsMismatch => "StatsMismatch",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::InvalidIdentifier => 3,
            Self::BasePolicyInvalid => 4,
            Self::BaseDigestMismatch => 5,
            Self::TargetDigestMismatch => 6,
            Self::SelfDigestMismatch => 7,
            Self::DuplicateOperation => 8,
            Self::UnknownTarget => 9,
            Self::PreconditionDrift => 10,
            Self::InvalidQuotaValue => 11,
            Self::ProtectedPolicyRelaxationUnapproved => 12,
            Self::SafetyCeilingExceeded => 13,
            Self::NonCanonicalOrder => 14,
            Self::InvalidDeltaEntry => 15,
            Self::StatsMismatch => 16,
        }
    }
}

/// 单条配额标量字段增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaScalarDelta {
    pub field: ModSandboxQuotaScalarField,
    pub base_value: String,
    pub target_value: String,
}

/// 单条配额集合字段增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaSetEntryDelta {
    pub field: ModSandboxQuotaSetField,
    pub op: ModSandboxQuotaSetOpKind,
    pub value: String,
}

/// 配额安全上限与受保护拒绝项锁定配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaSafetyCeiling {
    pub max_file_count_ceiling: Option<u64>,
    pub max_total_bytes_ceiling: Option<u64>,
    pub max_single_file_bytes_ceiling: Option<u64>,
    pub max_path_depth_ceiling: Option<u32>,
    pub max_override_ratio_bps_ceiling: Option<u32>,
    pub locked_require_content_digest: bool,
    pub locked_denied_extensions: BTreeSet<String>,
    pub locked_denied_mount_prefixes: BTreeSet<String>,
    pub locked_denied_mount_domains: BTreeSet<String>,
}

/// 离线预检与合并门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPreflightOptions {
    /// 是否放行增大文件数/字节数/路径深度/覆写比例等配额上限（默认 `false`）。
    pub allow_quota_relaxation: bool,
    /// 是否放行从严格档位切换到更宽松档位（默认 `false`）。
    pub allow_preset_downgrade: bool,
    /// 是否放行移除拒绝列表条目（默认 `false`）。
    pub allow_protected_denylist_removal: bool,
    /// 是否放行将 `require_content_digest` 从 `true` 改为 `false`（默认 `false`）。
    pub allow_digest_requirement_relaxation: bool,
    /// 安全上限与锁定保护配置。
    pub safety_ceiling: ModSandboxQuotaDeltaSafetyCeiling,
}

impl ModSandboxQuotaDeltaPreflightOptions {
    /// 构造用于单步逆向回滚的预检选项（允许将已应用的变更精确还原至基线）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_quota_relaxation: true,
            allow_preset_downgrade: true,
            allow_protected_denylist_removal: true,
            allow_digest_requirement_relaxation: true,
            safety_ceiling: ModSandboxQuotaDeltaSafetyCeiling::default(),
        }
    }

    /// 构造放行全部常规审批项的选项（仍执行安全上限与结构/摘要校验）。
    #[must_use]
    pub fn approved_with_ceiling(safety_ceiling: ModSandboxQuotaDeltaSafetyCeiling) -> Self {
        Self {
            allow_quota_relaxation: true,
            allow_preset_downgrade: true,
            allow_protected_denylist_removal: true,
            allow_digest_requirement_relaxation: true,
            safety_ceiling,
        }
    }
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaStats {
    pub scalar_changes: usize,
    pub set_entries_added: usize,
    pub set_entries_removed: usize,
    pub quota_relaxations: usize,
    pub quota_tightenings: usize,
    pub denylist_removals: usize,
    pub allowlist_additions: usize,
    pub preset_changed: bool,
    pub digest_requirement_relaxed: bool,
}

/// Mod 沙箱资源配额策略确定性增量补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub policy_label: String,
    pub base_preset: ModSandboxQuotaPreset,
    pub target_preset: ModSandboxQuotaPreset,
    #[serde(with = "hex32_serde")]
    pub base_policy_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_policy_digest_blake3: [u8; 32],
    pub scalar_deltas: Vec<ModSandboxQuotaScalarDelta>,
    pub set_deltas: Vec<ModSandboxQuotaSetEntryDelta>,
    pub stats: ModSandboxQuotaDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModSandboxQuotaDeltaPatch {
    /// 判断补丁是否为无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.scalar_deltas.is_empty() && self.set_deltas.is_empty()
    }

    /// 将增量补丁编码为确定性规范字节流（供域分离 BLAKE3 计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_QUOTA_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.policy_label);
        encode_str(out, self.base_preset.as_str());
        encode_str(out, self.target_preset.as_str());
        out.extend_from_slice(&self.base_policy_digest_blake3);
        out.extend_from_slice(&self.target_policy_digest_blake3);

        encode_len(out, self.scalar_deltas.len());
        for delta in &self.scalar_deltas {
            out.push(delta.field.discriminant());
            encode_str(out, &delta.base_value);
            encode_str(out, &delta.target_value);
        }

        encode_len(out, self.set_deltas.len());
        for delta in &self.set_deltas {
            out.push(delta.field.discriminant());
            out.push(delta.op.discriminant());
            encode_str(out, &delta.value);
        }

        encode_stats(out, &self.stats);
    }

    /// 复用缓冲区计算补丁的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验补丁自摘要是否完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3
    }

    /// 返回补丁 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    /// 返回基线策略 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn base_policy_digest_hex(&self) -> String {
        format_hex32(&self.base_policy_digest_blake3)
    }

    /// 返回目标策略 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn target_policy_digest_hex(&self) -> String {
        format_hex32(&self.target_policy_digest_blake3)
    }

    /// 严格校验补丁自身结构、规范排序、数值合法性、统计一致性与域分离自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxQuotaDeltaError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION {
            return Err(ModSandboxQuotaDeltaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModSandboxQuotaDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_quota_policy_label("policy_label", &self.policy_label)?;

        let mut prev_scalar: Option<ModSandboxQuotaScalarField> = None;
        let mut quota_relaxations = 0_usize;
        let mut quota_tightenings = 0_usize;
        let mut preset_changed = false;
        let mut digest_requirement_relaxed = false;

        for delta in &self.scalar_deltas {
            if let Some(prev) = prev_scalar {
                if delta.field == prev {
                    return Err(ModSandboxQuotaDeltaError::DuplicateOperation {
                        field: delta.field.as_str(),
                        key: String::from(delta.field.as_str()),
                    });
                }
                if delta.field < prev {
                    return Err(ModSandboxQuotaDeltaError::NonCanonicalOrder {
                        message: format!(
                            "scalar_deltas field `{}` must be strictly greater than `{}`",
                            delta.field.as_str(),
                            prev.as_str()
                        ),
                    });
                }
            }
            prev_scalar = Some(delta.field);

            if delta.base_value == delta.target_value {
                return Err(ModSandboxQuotaDeltaError::InvalidDeltaEntry {
                    subject: String::from(delta.field.as_str()),
                    reason: String::from("base_value and target_value must differ"),
                });
            }

            let change = classify_scalar_change(delta)?;
            if change.is_relaxation {
                quota_relaxations += 1;
            }
            if change.is_tightening {
                quota_tightenings += 1;
            }
            if delta.field == ModSandboxQuotaScalarField::Preset {
                preset_changed = true;
            }
            if delta.field == ModSandboxQuotaScalarField::RequireContentDigest
                && delta.base_value == "true"
                && delta.target_value == "false"
            {
                digest_requirement_relaxed = true;
            }
        }

        let mut prev_set: Option<(ModSandboxQuotaSetField, ModSandboxQuotaSetOpKind, &str)> = None;
        let mut seen_field_values: BTreeSet<(ModSandboxQuotaSetField, &str)> = BTreeSet::new();
        let mut set_entries_added = 0_usize;
        let mut set_entries_removed = 0_usize;
        let mut denylist_removals = 0_usize;
        let mut allowlist_additions = 0_usize;

        for delta in &self.set_deltas {
            validate_normalized_set_value(delta.field, &delta.value)?;
            let current_key = (delta.field, delta.op, delta.value.as_str());
            if let Some(prev) = prev_set {
                if current_key == prev {
                    return Err(ModSandboxQuotaDeltaError::DuplicateOperation {
                        field: delta.field.as_str(),
                        key: delta.value.clone(),
                    });
                }
                if current_key < prev {
                    return Err(ModSandboxQuotaDeltaError::NonCanonicalOrder {
                        message: format!(
                            "set_deltas entry `({}, {}, {})` must follow `({}, {}, {})`",
                            delta.field.as_str(),
                            delta.op.as_str(),
                            delta.value,
                            prev.0.as_str(),
                            prev.1.as_str(),
                            prev.2
                        ),
                    });
                }
            }
            prev_set = Some(current_key);

            if !seen_field_values.insert((delta.field, delta.value.as_str())) {
                return Err(ModSandboxQuotaDeltaError::DuplicateOperation {
                    field: delta.field.as_str(),
                    key: delta.value.clone(),
                });
            }

            match delta.op {
                ModSandboxQuotaSetOpKind::Add => {
                    set_entries_added += 1;
                    if !delta.field.is_denylist() {
                        allowlist_additions += 1;
                    }
                }
                ModSandboxQuotaSetOpKind::Remove => {
                    set_entries_removed += 1;
                    if delta.field.is_denylist() {
                        denylist_removals += 1;
                    }
                }
            }
        }

        if self.stats.scalar_changes != self.scalar_deltas.len()
            || self.stats.set_entries_added != set_entries_added
            || self.stats.set_entries_removed != set_entries_removed
            || self.stats.quota_relaxations != quota_relaxations
            || self.stats.quota_tightenings != quota_tightenings
            || self.stats.denylist_removals != denylist_removals
            || self.stats.allowlist_additions != allowlist_additions
            || self.stats.preset_changed != preset_changed
            || self.stats.digest_requirement_relaxed != digest_requirement_relaxed
        {
            return Err(ModSandboxQuotaDeltaError::StatsMismatch {
                reason: format!(
                    "expected scalar={}, set=+{set_entries_added}/-{set_entries_removed}, relax={quota_relaxations}, tighten={quota_tightenings}, deny_rm={denylist_removals}, allow_add={allowlist_additions}, preset_changed={preset_changed}, digest_relaxed={digest_requirement_relaxed}",
                    self.scalar_deltas.len()
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(ModSandboxQuotaDeltaError::SelfDigestMismatch {
                subject: "mod sandbox quota delta patch",
                expected_hex: self.patch_digest_hex(),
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

    /// 从 RON 字符串严格反序列化并校验补丁（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxQuotaDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModSandboxQuotaDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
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

    /// 从 JSON 字符串严格反序列化并校验补丁（拒绝未知字段与重复键，兼容 CRLF/LF）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxQuotaDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModSandboxQuotaDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_patch_json(&value).map_err(|message| {
            ModSandboxQuotaDeltaError::Deserialize {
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
pub struct ModSandboxQuotaDeltaDiagnostic {
    pub severity: ModSandboxQuotaDeltaDiagnosticSeverity,
    pub code: ModSandboxQuotaDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: ModSandboxQuotaDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModSandboxQuotaDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxQuotaDeltaDiagnosticReport {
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
        out.extend_from_slice(MOD_SANDBOX_QUOTA_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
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

/// 离线预检验证通过后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub scalar_ops_verified: usize,
    pub set_ops_verified: usize,
    pub approved_relaxations: usize,
    pub stats: ModSandboxQuotaDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxQuotaDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_QUOTA_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.scalar_ops_verified);
        encode_len(out, self.set_ops_verified);
        encode_len(out, self.approved_relaxations);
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
pub struct ModSandboxQuotaDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_policy_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_policy_digest_blake3: [u8; 32],
    pub inverse_patch: ModSandboxQuotaDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModSandboxQuotaDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_QUOTA_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_policy_digest_blake3);
        out.extend_from_slice(&self.post_apply_policy_digest_blake3);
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
    pub fn validate_integrity(&self) -> Result<(), ModSandboxQuotaDeltaError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION {
            return Err(ModSandboxQuotaDeltaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModSandboxQuotaDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_policy_digest_blake3 != self.post_apply_policy_digest_blake3 {
            return Err(ModSandboxQuotaDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_policy_digest_blake3),
                actual_hex: self.inverse_patch.base_policy_digest_hex(),
            });
        }
        if self.inverse_patch.target_policy_digest_blake3 != self.pre_apply_policy_digest_blake3 {
            return Err(ModSandboxQuotaDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_policy_digest_blake3),
                actual_hex: self.inverse_patch.target_policy_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModSandboxQuotaDeltaError::SelfDigestMismatch {
                subject: "mod sandbox quota delta rollback plan",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxQuotaDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModSandboxQuotaDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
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
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxQuotaDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModSandboxQuotaDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModSandboxQuotaDeltaError::Deserialize {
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
pub struct ModSandboxQuotaDeltaApplyOutcome {
    pub verification: ModSandboxQuotaDeltaVerificationReport,
    pub rollback: ModSandboxQuotaDeltaRollbackPlan,
}

/// 校验策略标签格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_quota_policy_label(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxQuotaDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < POLICY_LABEL_MIN_LEN || bytes.len() > POLICY_LABEL_MAX_LEN {
        return Err(ModSandboxQuotaDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!(
                "length must be within {POLICY_LABEL_MIN_LEN}..={POLICY_LABEL_MAX_LEN}"
            ),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModSandboxQuotaDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModSandboxQuotaDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 确定性规划两版 [`ModSandboxQuotaPolicy`] 之间的增量补丁。
pub fn plan_mod_sandbox_quota_delta(
    base: &ModSandboxQuotaPolicy,
    target: &ModSandboxQuotaPolicy,
    policy_label: impl Into<String>,
    logical_patch_version: u64,
) -> Result<ModSandboxQuotaDeltaPatch, ModSandboxQuotaDeltaError> {
    if logical_patch_version == 0 {
        return Err(ModSandboxQuotaDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    let policy_label = policy_label.into();
    validate_quota_policy_label("policy_label", &policy_label)?;

    let base_c = base.canonicalized();
    let target_c = target.canonicalized();
    base_c
        .validate()
        .map_err(|err| ModSandboxQuotaDeltaError::BasePolicyInvalid {
            reason: format!("base policy invalid: {err}"),
        })?;
    target_c
        .validate()
        .map_err(|err| ModSandboxQuotaDeltaError::BasePolicyInvalid {
            reason: format!("target policy invalid: {err}"),
        })?;

    let mut scratch = Vec::with_capacity(512);
    let base_digest = base_c.compute_digest_blake3_into(&mut scratch);
    let target_digest = target_c.compute_digest_blake3_into(&mut scratch);

    let mut scalar_deltas = Vec::new();
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::Preset,
        base_c.preset.as_str(),
        target_c.preset.as_str(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::MaxFileCount,
        &base_c.max_file_count.to_string(),
        &target_c.max_file_count.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::MaxTotalBytes,
        &base_c.max_total_bytes.to_string(),
        &target_c.max_total_bytes.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::MaxSingleFileBytes,
        &base_c.max_single_file_bytes.to_string(),
        &target_c.max_single_file_bytes.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::MaxPathDepth,
        &base_c.max_path_depth.to_string(),
        &target_c.max_path_depth.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::MaxOverrideRatioBps,
        &base_c.max_override_ratio_bps.to_string(),
        &target_c.max_override_ratio_bps.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::WarningThresholdBps,
        &base_c.warning_threshold_bps.to_string(),
        &target_c.warning_threshold_bps.to_string(),
    );
    push_scalar_diff(
        &mut scalar_deltas,
        ModSandboxQuotaScalarField::RequireContentDigest,
        bool_str(base_c.require_content_digest),
        bool_str(target_c.require_content_digest),
    );
    scalar_deltas.sort_by_key(|d| d.field);

    let mut set_deltas = Vec::new();
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::AllowedExtensions,
        &base_c.allowed_extensions,
        &target_c.allowed_extensions,
    );
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::DeniedExtensions,
        &base_c.denied_extensions,
        &target_c.denied_extensions,
    );
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::AllowedMountPrefixes,
        &base_c.allowed_mount_prefixes,
        &target_c.allowed_mount_prefixes,
    );
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::DeniedMountPrefixes,
        &base_c.denied_mount_prefixes,
        &target_c.denied_mount_prefixes,
    );
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::AllowedMountDomains,
        &base_c.allowed_mount_domains,
        &target_c.allowed_mount_domains,
    );
    push_set_diff(
        &mut set_deltas,
        ModSandboxQuotaSetField::DeniedMountDomains,
        &base_c.denied_mount_domains,
        &target_c.denied_mount_domains,
    );
    set_deltas.sort_by(|a, b| (a.field, a.op, &a.value).cmp(&(b.field, b.op, &b.value)));

    let mut stats = ModSandboxQuotaDeltaStats {
        scalar_changes: scalar_deltas.len(),
        ..ModSandboxQuotaDeltaStats::default()
    };
    for delta in &scalar_deltas {
        let change = classify_scalar_change(delta)?;
        if change.is_relaxation {
            stats.quota_relaxations += 1;
        }
        if change.is_tightening {
            stats.quota_tightenings += 1;
        }
        if delta.field == ModSandboxQuotaScalarField::Preset {
            stats.preset_changed = true;
        }
        if delta.field == ModSandboxQuotaScalarField::RequireContentDigest
            && delta.base_value == "true"
            && delta.target_value == "false"
        {
            stats.digest_requirement_relaxed = true;
        }
    }
    for delta in &set_deltas {
        match delta.op {
            ModSandboxQuotaSetOpKind::Add => {
                stats.set_entries_added += 1;
                if !delta.field.is_denylist() {
                    stats.allowlist_additions += 1;
                }
            }
            ModSandboxQuotaSetOpKind::Remove => {
                stats.set_entries_removed += 1;
                if delta.field.is_denylist() {
                    stats.denylist_removals += 1;
                }
            }
        }
    }

    let mut patch = ModSandboxQuotaDeltaPatch {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        policy_label,
        base_preset: base_c.preset,
        target_preset: target_c.preset,
        base_policy_digest_blake3: base_digest,
        target_policy_digest_blake3: target_digest,
        scalar_deltas,
        set_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁选项对增量补丁执行离线预检（不修改原策略）。
pub fn verify_mod_sandbox_quota_delta(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
) -> Result<ModSandboxQuotaDeltaVerificationReport, ModSandboxQuotaDeltaError> {
    verify_mod_sandbox_quota_delta_with_options(
        current,
        patch,
        &ModSandboxQuotaDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项对增量补丁执行离线预检（不修改原策略）。
pub fn verify_mod_sandbox_quota_delta_with_options(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<ModSandboxQuotaDeltaVerificationReport, ModSandboxQuotaDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_sandbox_quota_delta(
    current: &mut ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
) -> Result<ModSandboxQuotaDeltaApplyOutcome, ModSandboxQuotaDeltaError> {
    apply_mod_sandbox_quota_delta_with_options(
        current,
        patch,
        &ModSandboxQuotaDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_sandbox_quota_delta_with_options(
    current: &mut ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<ModSandboxQuotaDeltaApplyOutcome, ModSandboxQuotaDeltaError> {
    let (next_policy, outcome) =
        apply_mod_sandbox_quota_delta_cloned_with_options(current, patch, options)?;
    *current = next_policy;
    Ok(outcome)
}

/// 使用默认严格门禁选项在副本上原子应用增量补丁。
pub fn apply_mod_sandbox_quota_delta_cloned(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
) -> Result<(ModSandboxQuotaPolicy, ModSandboxQuotaDeltaApplyOutcome), ModSandboxQuotaDeltaError> {
    apply_mod_sandbox_quota_delta_cloned_with_options(
        current,
        patch,
        &ModSandboxQuotaDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项在副本上原子应用增量补丁，返回新策略与单步逆向回滚计划。
pub fn apply_mod_sandbox_quota_delta_cloned_with_options(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<(ModSandboxQuotaPolicy, ModSandboxQuotaDeltaApplyOutcome), ModSandboxQuotaDeltaError> {
    let (next_policy, verification) = simulate_and_verify_delta(current, patch, options)?;
    let pre_digest = verification.actual_base_digest_blake3;
    let post_digest = verification.simulated_target_digest_blake3;
    let inverse_patch = plan_mod_sandbox_quota_delta(
        &next_policy,
        current,
        patch.policy_label.clone(),
        patch.logical_patch_version,
    )?;
    let mut rollback = ModSandboxQuotaDeltaRollbackPlan {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_policy_digest_blake3: pre_digest,
        post_apply_policy_digest_blake3: post_digest,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_policy,
        ModSandboxQuotaDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行单步逆向回滚计划，精确还原至应用前基线（失败时零副作用）。
pub fn apply_mod_sandbox_quota_delta_rollback(
    current: &mut ModSandboxQuotaPolicy,
    rollback: &ModSandboxQuotaDeltaRollbackPlan,
) -> Result<ModSandboxQuotaDeltaVerificationReport, ModSandboxQuotaDeltaError> {
    let (restored, report) = apply_mod_sandbox_quota_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行单步逆向回滚计划，返回恢复后的策略与验证报告。
pub fn apply_mod_sandbox_quota_delta_rollback_cloned(
    current: &ModSandboxQuotaPolicy,
    rollback: &ModSandboxQuotaDeltaRollbackPlan,
) -> Result<
    (
        ModSandboxQuotaPolicy,
        ModSandboxQuotaDeltaVerificationReport,
    ),
    ModSandboxQuotaDeltaError,
> {
    rollback.validate_integrity()?;
    let current_c = current.canonicalized();
    let mut scratch = Vec::with_capacity(512);
    let current_digest = current_c.compute_digest_blake3_into(&mut scratch);
    if current_digest != rollback.post_apply_policy_digest_blake3 {
        return Err(ModSandboxQuotaDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_policy_digest_blake3),
            actual_hex: format_hex32(&current_digest),
        });
    }
    simulate_and_verify_delta(
        &current_c,
        &rollback.inverse_patch,
        &ModSandboxQuotaDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁选项执行全量离线诊断，输出带域分离 BLAKE3 自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_sandbox_quota_delta(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
) -> ModSandboxQuotaDeltaDiagnosticReport {
    diagnose_mod_sandbox_quota_delta_with_options(
        current,
        patch,
        &ModSandboxQuotaDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_sandbox_quota_delta_with_options(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> ModSandboxQuotaDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();
    let current_c = current.canonicalized();
    let mut scratch = Vec::with_capacity(512);
    let current_digest = current_c.compute_digest_blake3_into(&mut scratch);

    if let Err(err) = current_c.validate() {
        diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
            severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
            code: ModSandboxQuotaDeltaDiagnosticCode::BasePolicyInvalid,
            subject: String::from("base.policy"),
            detail: err.to_string(),
        });
    }
    if patch.schema_version != MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
            severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
            code: ModSandboxQuotaDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
            severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
            code: ModSandboxQuotaDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }
    if let Err(err) = validate_quota_policy_label("policy_label", &patch.policy_label) {
        push_error_diagnostic(&mut diagnostics, "patch.policy_label", &err);
    }
    if current_digest != patch.base_policy_digest_blake3 {
        diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
            severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
            code: ModSandboxQuotaDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.policy_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_policy_digest_hex(),
                format_hex32(&current_digest)
            ),
        });
    }

    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
            severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
            code: ModSandboxQuotaDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    if let Err(err) = patch.validate_integrity() {
        push_error_diagnostic(&mut diagnostics, "patch.integrity", &err);
    }

    // 即使上面有基线摘要不匹配，也继续检查受保护修改与安全上限，方便一次性反馈所有问题。
    for delta in &patch.scalar_deltas {
        if let Err(err) = check_scalar_policy_guard(delta, options) {
            push_error_diagnostic(&mut diagnostics, delta.field.as_str(), &err);
        }
    }
    for delta in &patch.set_deltas {
        if let Err(err) = check_set_policy_guard(delta, &current_c, options) {
            push_error_diagnostic(&mut diagnostics, delta.field.as_str(), &err);
        }
    }

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(&current_c, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = ModSandboxQuotaDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            ModSandboxQuotaDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModSandboxQuotaDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModSandboxQuotaDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = ModSandboxQuotaDeltaDiagnosticReport {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current_digest,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

struct ScalarChangeClass {
    is_relaxation: bool,
    is_tightening: bool,
}

fn classify_scalar_change(
    delta: &ModSandboxQuotaScalarDelta,
) -> Result<ScalarChangeClass, ModSandboxQuotaDeltaError> {
    let field = delta.field;
    match field {
        ModSandboxQuotaScalarField::Preset => {
            let base = parse_preset(&delta.base_value)?;
            let target = parse_preset(&delta.target_value)?;
            let base_rank = preset_strictness_rank(base);
            let target_rank = preset_strictness_rank(target);
            Ok(ScalarChangeClass {
                is_relaxation: target_rank > base_rank,
                is_tightening: target_rank < base_rank,
            })
        }
        ModSandboxQuotaScalarField::MaxFileCount
        | ModSandboxQuotaScalarField::MaxTotalBytes
        | ModSandboxQuotaScalarField::MaxSingleFileBytes => {
            let base = parse_positive_u64(field, &delta.base_value)?;
            let target = parse_positive_u64(field, &delta.target_value)?;
            Ok(ScalarChangeClass {
                is_relaxation: target > base,
                is_tightening: target < base,
            })
        }
        ModSandboxQuotaScalarField::MaxPathDepth => {
            let base = parse_positive_u32(field, &delta.base_value)?;
            let target = parse_positive_u32(field, &delta.target_value)?;
            Ok(ScalarChangeClass {
                is_relaxation: target > base,
                is_tightening: target < base,
            })
        }
        ModSandboxQuotaScalarField::MaxOverrideRatioBps
        | ModSandboxQuotaScalarField::WarningThresholdBps => {
            let base = parse_bps(field, &delta.base_value)?;
            let target = parse_bps(field, &delta.target_value)?;
            Ok(ScalarChangeClass {
                is_relaxation: target > base,
                is_tightening: target < base,
            })
        }
        ModSandboxQuotaScalarField::RequireContentDigest => {
            let base = parse_bool_strict(field, &delta.base_value)?;
            let target = parse_bool_strict(field, &delta.target_value)?;
            Ok(ScalarChangeClass {
                is_relaxation: base && !target,
                is_tightening: !base && target,
            })
        }
    }
}

fn simulate_and_verify_delta(
    current: &ModSandboxQuotaPolicy,
    patch: &ModSandboxQuotaDeltaPatch,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<
    (
        ModSandboxQuotaPolicy,
        ModSandboxQuotaDeltaVerificationReport,
    ),
    ModSandboxQuotaDeltaError,
> {
    let current_c = current.canonicalized();
    current_c
        .validate()
        .map_err(|err| ModSandboxQuotaDeltaError::BasePolicyInvalid {
            reason: err.to_string(),
        })?;
    patch.validate_integrity()?;

    let mut scratch = Vec::with_capacity(512);
    let actual_base_digest = current_c.compute_digest_blake3_into(&mut scratch);
    if actual_base_digest != patch.base_policy_digest_blake3 {
        return Err(ModSandboxQuotaDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_policy_digest_hex(),
            actual_hex: format_hex32(&actual_base_digest),
        });
    }

    if current_c.preset != patch.base_preset {
        return Err(ModSandboxQuotaDeltaError::PreconditionDrift {
            field: "preset",
            reason: format!(
                "expected base preset `{}`, observed `{}`",
                patch.base_preset.as_str(),
                current_c.preset.as_str()
            ),
        });
    }

    let mut staged = current_c;
    let mut approved_relaxations = 0_usize;

    for delta in &patch.scalar_deltas {
        let current_val = read_scalar_field(&staged, delta.field);
        if current_val != delta.base_value {
            return Err(ModSandboxQuotaDeltaError::PreconditionDrift {
                field: delta.field.as_str(),
                reason: format!(
                    "expected base value `{}`, observed `{current_val}`",
                    delta.base_value
                ),
            });
        }
        if check_scalar_policy_guard(delta, options)? {
            approved_relaxations += 1;
        }
        apply_scalar_field(&mut staged, delta.field, &delta.target_value)?;
    }

    for delta in &patch.set_deltas {
        if check_set_policy_guard(delta, &staged, options)? {
            approved_relaxations += 1;
        }
        let target_set = select_set_field_mut(&mut staged, delta.field);
        match delta.op {
            ModSandboxQuotaSetOpKind::Add => {
                if !target_set.insert(delta.value.clone()) {
                    return Err(ModSandboxQuotaDeltaError::PreconditionDrift {
                        field: delta.field.as_str(),
                        reason: format!("entry `{}` already exists before Add", delta.value),
                    });
                }
            }
            ModSandboxQuotaSetOpKind::Remove => {
                if !target_set.remove(&delta.value) {
                    return Err(ModSandboxQuotaDeltaError::UnknownTarget {
                        field: delta.field.as_str(),
                        key: delta.value.clone(),
                    });
                }
            }
        }
    }

    let staged = staged.canonicalized();
    staged
        .validate()
        .map_err(|err| ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: "policy",
            reason: err.to_string(),
        })?;
    enforce_final_safety_ceilings(&staged, &options.safety_ceiling)?;

    if staged.preset != patch.target_preset {
        return Err(ModSandboxQuotaDeltaError::PreconditionDrift {
            field: "preset",
            reason: format!(
                "resulting preset `{}` does not match declared target_preset `{}`",
                staged.preset.as_str(),
                patch.target_preset.as_str()
            ),
        });
    }

    let simulated_target_digest = staged.compute_digest_blake3_into(&mut scratch);
    if simulated_target_digest != patch.target_policy_digest_blake3 {
        return Err(ModSandboxQuotaDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_policy_digest_hex(),
            actual_hex: format_hex32(&simulated_target_digest),
        });
    }

    let mut report = ModSandboxQuotaDeltaVerificationReport {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: actual_base_digest,
        simulated_target_digest_blake3: simulated_target_digest,
        scalar_ops_verified: patch.scalar_deltas.len(),
        set_ops_verified: patch.set_deltas.len(),
        approved_relaxations,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    Ok((staged, report))
}

fn check_scalar_policy_guard(
    delta: &ModSandboxQuotaScalarDelta,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<bool, ModSandboxQuotaDeltaError> {
    let class = classify_scalar_change(delta)?;
    match delta.field {
        ModSandboxQuotaScalarField::Preset => {
            if class.is_relaxation {
                if !options.allow_preset_downgrade {
                    return Err(
                        ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                            field: "preset",
                            reason: format!(
                                "downgrading preset from `{}` to `{}` requires allow_preset_downgrade",
                                delta.base_value, delta.target_value
                            ),
                        },
                    );
                }
                return Ok(true);
            }
        }
        ModSandboxQuotaScalarField::RequireContentDigest => {
            if class.is_relaxation {
                if options.safety_ceiling.locked_require_content_digest {
                    return Err(
                        ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                            field: "require_content_digest",
                            reason: String::from(
                                "require_content_digest is locked by safety ceiling and cannot be disabled",
                            ),
                        },
                    );
                }
                if !options.allow_digest_requirement_relaxation {
                    return Err(
                        ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                            field: "require_content_digest",
                            reason: String::from(
                                "disabling require_content_digest requires allow_digest_requirement_relaxation",
                            ),
                        },
                    );
                }
                return Ok(true);
            }
        }
        ModSandboxQuotaScalarField::MaxFileCount
        | ModSandboxQuotaScalarField::MaxTotalBytes
        | ModSandboxQuotaScalarField::MaxSingleFileBytes
        | ModSandboxQuotaScalarField::MaxPathDepth
        | ModSandboxQuotaScalarField::MaxOverrideRatioBps
        | ModSandboxQuotaScalarField::WarningThresholdBps => {
            if class.is_relaxation {
                if !options.allow_quota_relaxation {
                    return Err(
                        ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                            field: delta.field.as_str(),
                            reason: format!(
                                "increasing `{}` from `{}` to `{}` requires allow_quota_relaxation",
                                delta.field.as_str(),
                                delta.base_value,
                                delta.target_value
                            ),
                        },
                    );
                }
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn check_set_policy_guard(
    delta: &ModSandboxQuotaSetEntryDelta,
    current: &ModSandboxQuotaPolicy,
    options: &ModSandboxQuotaDeltaPreflightOptions,
) -> Result<bool, ModSandboxQuotaDeltaError> {
    if delta.op == ModSandboxQuotaSetOpKind::Remove {
        if !select_set_field(current, delta.field).contains(&delta.value) {
            return Err(ModSandboxQuotaDeltaError::UnknownTarget {
                field: delta.field.as_str(),
                key: delta.value.clone(),
            });
        }
        if delta.field.is_denylist() {
            let is_locked = match delta.field {
                ModSandboxQuotaSetField::DeniedExtensions => options
                    .safety_ceiling
                    .locked_denied_extensions
                    .contains(&delta.value),
                ModSandboxQuotaSetField::DeniedMountPrefixes => options
                    .safety_ceiling
                    .locked_denied_mount_prefixes
                    .contains(&delta.value),
                ModSandboxQuotaSetField::DeniedMountDomains => options
                    .safety_ceiling
                    .locked_denied_mount_domains
                    .contains(&delta.value),
                _ => false,
            };
            if is_locked {
                return Err(
                    ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                        field: delta.field.as_str(),
                        reason: format!(
                            "denylist entry `{}` is locked by safety ceiling",
                            delta.value
                        ),
                    },
                );
            }
            if !options.allow_protected_denylist_removal {
                return Err(
                    ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                        field: delta.field.as_str(),
                        reason: format!(
                            "removing denylist entry `{}` requires allow_protected_denylist_removal",
                            delta.value
                        ),
                    },
                );
            }
            return Ok(true);
        }
    } else if select_set_field(current, delta.field).contains(&delta.value) {
        return Err(ModSandboxQuotaDeltaError::PreconditionDrift {
            field: delta.field.as_str(),
            reason: format!("entry `{}` already exists before Add", delta.value),
        });
    }
    Ok(false)
}

fn enforce_final_safety_ceilings(
    policy: &ModSandboxQuotaPolicy,
    ceiling: &ModSandboxQuotaDeltaSafetyCeiling,
) -> Result<(), ModSandboxQuotaDeltaError> {
    if let Some(max_files) = ceiling.max_file_count_ceiling
        && policy.max_file_count > max_files
    {
        return Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
            field: "max_file_count",
            actual: policy.max_file_count,
            max_allowed: max_files,
        });
    }
    if let Some(max_bytes) = ceiling.max_total_bytes_ceiling
        && policy.max_total_bytes > max_bytes
    {
        return Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
            field: "max_total_bytes",
            actual: policy.max_total_bytes,
            max_allowed: max_bytes,
        });
    }
    if let Some(max_single) = ceiling.max_single_file_bytes_ceiling
        && policy.max_single_file_bytes > max_single
    {
        return Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
            field: "max_single_file_bytes",
            actual: policy.max_single_file_bytes,
            max_allowed: max_single,
        });
    }
    if let Some(max_depth) = ceiling.max_path_depth_ceiling
        && policy.max_path_depth > max_depth
    {
        return Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
            field: "max_path_depth",
            actual: u64::from(policy.max_path_depth),
            max_allowed: u64::from(max_depth),
        });
    }
    if let Some(max_override) = ceiling.max_override_ratio_bps_ceiling
        && policy.max_override_ratio_bps > max_override
    {
        return Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
            field: "max_override_ratio_bps",
            actual: u64::from(policy.max_override_ratio_bps),
            max_allowed: u64::from(max_override),
        });
    }
    if ceiling.locked_require_content_digest && !policy.require_content_digest {
        return Err(
            ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                field: "require_content_digest",
                reason: String::from("require_content_digest is locked by safety ceiling"),
            },
        );
    }
    for locked in &ceiling.locked_denied_extensions {
        if !policy.denied_extensions.contains(locked) {
            return Err(
                ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                    field: "denied_extensions",
                    reason: format!("locked denied extension `{locked}` is missing"),
                },
            );
        }
    }
    for locked in &ceiling.locked_denied_mount_prefixes {
        if !policy.denied_mount_prefixes.contains(locked) {
            return Err(
                ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                    field: "denied_mount_prefixes",
                    reason: format!("locked denied mount prefix `{locked}` is missing"),
                },
            );
        }
    }
    for locked in &ceiling.locked_denied_mount_domains {
        if !policy.denied_mount_domains.contains(locked) {
            return Err(
                ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved {
                    field: "denied_mount_domains",
                    reason: format!("locked denied mount domain `{locked}` is missing"),
                },
            );
        }
    }
    Ok(())
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<ModSandboxQuotaDeltaDiagnostic>,
    subject: &str,
    err: &ModSandboxQuotaDeltaError,
) {
    let code = match err {
        ModSandboxQuotaDeltaError::UnsupportedSchemaVersion { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        ModSandboxQuotaDeltaError::InvalidPatchVersion { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::InvalidPatchVersion
        }
        ModSandboxQuotaDeltaError::InvalidIdentifier { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::InvalidIdentifier
        }
        ModSandboxQuotaDeltaError::BasePolicyInvalid { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::BasePolicyInvalid
        }
        ModSandboxQuotaDeltaError::BaseDigestMismatch { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::BaseDigestMismatch
        }
        ModSandboxQuotaDeltaError::TargetDigestMismatch { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::TargetDigestMismatch
        }
        ModSandboxQuotaDeltaError::SelfDigestMismatch { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::SelfDigestMismatch
        }
        ModSandboxQuotaDeltaError::DuplicateOperation { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::DuplicateOperation
        }
        ModSandboxQuotaDeltaError::UnknownTarget { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::UnknownTarget
        }
        ModSandboxQuotaDeltaError::PreconditionDrift { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::PreconditionDrift
        }
        ModSandboxQuotaDeltaError::InvalidQuotaValue { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::InvalidQuotaValue
        }
        ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::ProtectedPolicyRelaxationUnapproved
        }
        ModSandboxQuotaDeltaError::SafetyCeilingExceeded { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::SafetyCeilingExceeded
        }
        ModSandboxQuotaDeltaError::NonCanonicalOrder { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::NonCanonicalOrder
        }
        ModSandboxQuotaDeltaError::StatsMismatch { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::StatsMismatch
        }
        ModSandboxQuotaDeltaError::InvalidDeltaEntry { .. }
        | ModSandboxQuotaDeltaError::SizeLimitExceeded { .. }
        | ModSandboxQuotaDeltaError::Deserialize { .. } => {
            ModSandboxQuotaDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(ModSandboxQuotaDeltaDiagnostic {
        severity: ModSandboxQuotaDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn push_scalar_diff(
    out: &mut Vec<ModSandboxQuotaScalarDelta>,
    field: ModSandboxQuotaScalarField,
    base_value: &str,
    target_value: &str,
) {
    if base_value != target_value {
        out.push(ModSandboxQuotaScalarDelta {
            field,
            base_value: base_value.to_owned(),
            target_value: target_value.to_owned(),
        });
    }
}

fn push_set_diff(
    out: &mut Vec<ModSandboxQuotaSetEntryDelta>,
    field: ModSandboxQuotaSetField,
    base: &BTreeSet<String>,
    target: &BTreeSet<String>,
) {
    for added in target.difference(base) {
        out.push(ModSandboxQuotaSetEntryDelta {
            field,
            op: ModSandboxQuotaSetOpKind::Add,
            value: added.clone(),
        });
    }
    for removed in base.difference(target) {
        out.push(ModSandboxQuotaSetEntryDelta {
            field,
            op: ModSandboxQuotaSetOpKind::Remove,
            value: removed.clone(),
        });
    }
}

fn read_scalar_field(policy: &ModSandboxQuotaPolicy, field: ModSandboxQuotaScalarField) -> String {
    match field {
        ModSandboxQuotaScalarField::Preset => policy.preset.as_str().to_owned(),
        ModSandboxQuotaScalarField::MaxFileCount => policy.max_file_count.to_string(),
        ModSandboxQuotaScalarField::MaxTotalBytes => policy.max_total_bytes.to_string(),
        ModSandboxQuotaScalarField::MaxSingleFileBytes => policy.max_single_file_bytes.to_string(),
        ModSandboxQuotaScalarField::MaxPathDepth => policy.max_path_depth.to_string(),
        ModSandboxQuotaScalarField::MaxOverrideRatioBps => {
            policy.max_override_ratio_bps.to_string()
        }
        ModSandboxQuotaScalarField::WarningThresholdBps => policy.warning_threshold_bps.to_string(),
        ModSandboxQuotaScalarField::RequireContentDigest => {
            bool_str(policy.require_content_digest).to_owned()
        }
    }
}

fn apply_scalar_field(
    policy: &mut ModSandboxQuotaPolicy,
    field: ModSandboxQuotaScalarField,
    raw: &str,
) -> Result<(), ModSandboxQuotaDeltaError> {
    match field {
        ModSandboxQuotaScalarField::Preset => policy.preset = parse_preset(raw)?,
        ModSandboxQuotaScalarField::MaxFileCount => {
            policy.max_file_count = parse_positive_u64(field, raw)?;
        }
        ModSandboxQuotaScalarField::MaxTotalBytes => {
            policy.max_total_bytes = parse_positive_u64(field, raw)?;
        }
        ModSandboxQuotaScalarField::MaxSingleFileBytes => {
            policy.max_single_file_bytes = parse_positive_u64(field, raw)?;
        }
        ModSandboxQuotaScalarField::MaxPathDepth => {
            policy.max_path_depth = parse_positive_u32(field, raw)?;
        }
        ModSandboxQuotaScalarField::MaxOverrideRatioBps => {
            policy.max_override_ratio_bps = parse_bps(field, raw)?;
        }
        ModSandboxQuotaScalarField::WarningThresholdBps => {
            policy.warning_threshold_bps = parse_bps(field, raw)?;
        }
        ModSandboxQuotaScalarField::RequireContentDigest => {
            policy.require_content_digest = parse_bool_strict(field, raw)?;
        }
    }
    Ok(())
}

fn select_set_field(
    policy: &ModSandboxQuotaPolicy,
    field: ModSandboxQuotaSetField,
) -> &BTreeSet<String> {
    match field {
        ModSandboxQuotaSetField::AllowedExtensions => &policy.allowed_extensions,
        ModSandboxQuotaSetField::DeniedExtensions => &policy.denied_extensions,
        ModSandboxQuotaSetField::AllowedMountPrefixes => &policy.allowed_mount_prefixes,
        ModSandboxQuotaSetField::DeniedMountPrefixes => &policy.denied_mount_prefixes,
        ModSandboxQuotaSetField::AllowedMountDomains => &policy.allowed_mount_domains,
        ModSandboxQuotaSetField::DeniedMountDomains => &policy.denied_mount_domains,
    }
}

fn select_set_field_mut(
    policy: &mut ModSandboxQuotaPolicy,
    field: ModSandboxQuotaSetField,
) -> &mut BTreeSet<String> {
    match field {
        ModSandboxQuotaSetField::AllowedExtensions => &mut policy.allowed_extensions,
        ModSandboxQuotaSetField::DeniedExtensions => &mut policy.denied_extensions,
        ModSandboxQuotaSetField::AllowedMountPrefixes => &mut policy.allowed_mount_prefixes,
        ModSandboxQuotaSetField::DeniedMountPrefixes => &mut policy.denied_mount_prefixes,
        ModSandboxQuotaSetField::AllowedMountDomains => &mut policy.allowed_mount_domains,
        ModSandboxQuotaSetField::DeniedMountDomains => &mut policy.denied_mount_domains,
    }
}

const fn preset_strictness_rank(preset: ModSandboxQuotaPreset) -> u8 {
    match preset {
        ModSandboxQuotaPreset::Strict => 0,
        ModSandboxQuotaPreset::Standard => 1,
        ModSandboxQuotaPreset::Custom => 2,
        ModSandboxQuotaPreset::Permissive => 3,
    }
}

fn parse_preset(raw: &str) -> Result<ModSandboxQuotaPreset, ModSandboxQuotaDeltaError> {
    match raw {
        "Strict" => Ok(ModSandboxQuotaPreset::Strict),
        "Standard" => Ok(ModSandboxQuotaPreset::Standard),
        "Permissive" => Ok(ModSandboxQuotaPreset::Permissive),
        "Custom" => Ok(ModSandboxQuotaPreset::Custom),
        other => Err(ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: "preset",
            reason: format!("unknown ModSandboxQuotaPreset `{other}`"),
        }),
    }
}

fn parse_positive_u64(
    field: ModSandboxQuotaScalarField,
    raw: &str,
) -> Result<u64, ModSandboxQuotaDeltaError> {
    let val = raw
        .parse::<u64>()
        .map_err(|_| ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: format!("expected positive u64, got `{raw}`"),
        })?;
    if val == 0 {
        return Err(ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: String::from("value must be greater than 0"),
        });
    }
    Ok(val)
}

fn parse_positive_u32(
    field: ModSandboxQuotaScalarField,
    raw: &str,
) -> Result<u32, ModSandboxQuotaDeltaError> {
    let val = raw
        .parse::<u32>()
        .map_err(|_| ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: format!("expected positive u32, got `{raw}`"),
        })?;
    if val == 0 {
        return Err(ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: String::from("value must be greater than 0"),
        });
    }
    Ok(val)
}

fn parse_bps(
    field: ModSandboxQuotaScalarField,
    raw: &str,
) -> Result<u32, ModSandboxQuotaDeltaError> {
    let val = raw
        .parse::<u32>()
        .map_err(|_| ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: format!("expected basis points u32, got `{raw}`"),
        })?;
    if val > MOD_SANDBOX_BASIS_POINTS_SCALE {
        return Err(ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: format!("basis points {val} exceeds scale {MOD_SANDBOX_BASIS_POINTS_SCALE}"),
        });
    }
    Ok(val)
}

fn parse_bool_strict(
    field: ModSandboxQuotaScalarField,
    raw: &str,
) -> Result<bool, ModSandboxQuotaDeltaError> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ModSandboxQuotaDeltaError::InvalidQuotaValue {
            field: field.as_str(),
            reason: format!("expected `true` or `false`, got `{other}`"),
        }),
    }
}

fn validate_normalized_set_value(
    field: ModSandboxQuotaSetField,
    value: &str,
) -> Result<(), ModSandboxQuotaDeltaError> {
    if value.is_empty() || value.len() > MAX_SET_ENTRY_LEN {
        return Err(ModSandboxQuotaDeltaError::InvalidDeltaEntry {
            subject: format!("{}:{value}", field.as_str()),
            reason: format!("set entry length must be within 1..={MAX_SET_ENTRY_LEN}"),
        });
    }
    if value.chars().any(char::is_control) || value.trim() != value {
        return Err(ModSandboxQuotaDeltaError::InvalidDeltaEntry {
            subject: format!("{}:{value}", field.as_str()),
            reason: String::from("set entry must be trimmed and contain no control characters"),
        });
    }
    if value.to_ascii_lowercase() != value {
        return Err(ModSandboxQuotaDeltaError::InvalidDeltaEntry {
            subject: format!("{}:{value}", field.as_str()),
            reason: String::from("set entry must be lowercase canonical"),
        });
    }
    if matches!(
        field,
        ModSandboxQuotaSetField::AllowedExtensions | ModSandboxQuotaSetField::DeniedExtensions
    ) && value.starts_with('.')
    {
        return Err(ModSandboxQuotaDeltaError::InvalidDeltaEntry {
            subject: format!("{}:{value}", field.as_str()),
            reason: String::from("extension entry must not start with `.`"),
        });
    }
    Ok(())
}

const fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn check_payload_size(raw: &str) -> Result<(), ModSandboxQuotaDeltaError> {
    if raw.len() > MAX_MOD_SANDBOX_QUOTA_DELTA_BYTES {
        return Err(ModSandboxQuotaDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_SANDBOX_QUOTA_DELTA_BYTES,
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

fn encode_stats(out: &mut Vec<u8>, stats: &ModSandboxQuotaDeltaStats) {
    encode_len(out, stats.scalar_changes);
    encode_len(out, stats.set_entries_added);
    encode_len(out, stats.set_entries_removed);
    encode_len(out, stats.quota_relaxations);
    encode_len(out, stats.quota_tightenings);
    encode_len(out, stats.denylist_removals);
    encode_len(out, stats.allowlist_additions);
    out.push(u8::from(stats.preset_changed));
    out.push(u8::from(stats.digest_requirement_relaxed));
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

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModSandboxQuotaDeltaStats) {
    writer.begin_object();
    writer.field("scalar_changes", true);
    writer.write_usize(stats.scalar_changes);
    writer.field("set_entries_added", false);
    writer.write_usize(stats.set_entries_added);
    writer.field("set_entries_removed", false);
    writer.write_usize(stats.set_entries_removed);
    writer.field("quota_relaxations", false);
    writer.write_usize(stats.quota_relaxations);
    writer.field("quota_tightenings", false);
    writer.write_usize(stats.quota_tightenings);
    writer.field("denylist_removals", false);
    writer.write_usize(stats.denylist_removals);
    writer.field("allowlist_additions", false);
    writer.write_usize(stats.allowlist_additions);
    writer.field("preset_changed", false);
    writer.write_bool(stats.preset_changed);
    writer.field("digest_requirement_relaxed", false);
    writer.write_bool(stats.digest_requirement_relaxed);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &ModSandboxQuotaDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("policy_label", false);
    writer.write_str(&patch.policy_label);
    writer.field("base_preset", false);
    writer.write_str(patch.base_preset.as_str());
    writer.field("target_preset", false);
    writer.write_str(patch.target_preset.as_str());
    writer.field("base_policy_digest_blake3", false);
    writer.write_hex32(&patch.base_policy_digest_blake3);
    writer.field("target_policy_digest_blake3", false);
    writer.write_hex32(&patch.target_policy_digest_blake3);

    writer.field("scalar_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.scalar_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("field", true);
        writer.write_str(delta.field.as_str());
        writer.field("base_value", false);
        writer.write_str(&delta.base_value);
        writer.field("target_value", false);
        writer.write_str(&delta.target_value);
        writer.end_object(false);
    }
    writer.end_array(patch.scalar_deltas.is_empty());

    writer.field("set_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.set_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("field", true);
        writer.write_str(delta.field.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("value", false);
        writer.write_str(&delta.value);
        writer.end_object(false);
    }
    writer.end_array(patch.set_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModSandboxQuotaDeltaVerificationReport,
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
    writer.field("scalar_ops_verified", false);
    writer.write_usize(report.scalar_ops_verified);
    writer.field("set_ops_verified", false);
    writer.write_usize(report.set_ops_verified);
    writer.field("approved_relaxations", false);
    writer.write_usize(report.approved_relaxations);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &ModSandboxQuotaDeltaRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_policy_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_policy_digest_blake3);
    writer.field("post_apply_policy_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_policy_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

fn write_diagnostic_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModSandboxQuotaDeltaDiagnosticReport,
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

fn decode_stats_json(value: &JsonValue) -> Result<ModSandboxQuotaDeltaStats, String> {
    let obj = expect_object(value, "ModSandboxQuotaDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "scalar_changes",
            "set_entries_added",
            "set_entries_removed",
            "quota_relaxations",
            "quota_tightenings",
            "denylist_removals",
            "allowlist_additions",
            "preset_changed",
            "digest_requirement_relaxed",
        ],
        "ModSandboxQuotaDeltaStats",
    )?;
    Ok(ModSandboxQuotaDeltaStats {
        scalar_changes: expect_usize(
            req_field(obj, "scalar_changes", "ModSandboxQuotaDeltaStats")?,
            "scalar_changes",
        )?,
        set_entries_added: expect_usize(
            req_field(obj, "set_entries_added", "ModSandboxQuotaDeltaStats")?,
            "set_entries_added",
        )?,
        set_entries_removed: expect_usize(
            req_field(obj, "set_entries_removed", "ModSandboxQuotaDeltaStats")?,
            "set_entries_removed",
        )?,
        quota_relaxations: expect_usize(
            req_field(obj, "quota_relaxations", "ModSandboxQuotaDeltaStats")?,
            "quota_relaxations",
        )?,
        quota_tightenings: expect_usize(
            req_field(obj, "quota_tightenings", "ModSandboxQuotaDeltaStats")?,
            "quota_tightenings",
        )?,
        denylist_removals: expect_usize(
            req_field(obj, "denylist_removals", "ModSandboxQuotaDeltaStats")?,
            "denylist_removals",
        )?,
        allowlist_additions: expect_usize(
            req_field(obj, "allowlist_additions", "ModSandboxQuotaDeltaStats")?,
            "allowlist_additions",
        )?,
        preset_changed: expect_bool(
            req_field(obj, "preset_changed", "ModSandboxQuotaDeltaStats")?,
            "preset_changed",
        )?,
        digest_requirement_relaxed: expect_bool(
            req_field(
                obj,
                "digest_requirement_relaxed",
                "ModSandboxQuotaDeltaStats",
            )?,
            "digest_requirement_relaxed",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModSandboxQuotaDeltaPatch, String> {
    let obj = expect_object(value, "ModSandboxQuotaDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "policy_label",
            "base_preset",
            "target_preset",
            "base_policy_digest_blake3",
            "target_policy_digest_blake3",
            "scalar_deltas",
            "set_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "ModSandboxQuotaDeltaPatch",
    )?;

    let raw_scalars = expect_array(
        req_field(obj, "scalar_deltas", "ModSandboxQuotaDeltaPatch")?,
        "scalar_deltas",
    )?;
    let mut scalar_deltas = Vec::with_capacity(raw_scalars.len());
    for item in raw_scalars {
        let s_obj = expect_object(item, "ModSandboxQuotaScalarDelta")?;
        check_allowed_fields(
            s_obj,
            &["field", "base_value", "target_value"],
            "ModSandboxQuotaScalarDelta",
        )?;
        scalar_deltas.push(ModSandboxQuotaScalarDelta {
            field: ModSandboxQuotaScalarField::parse_str(expect_str(
                req_field(s_obj, "field", "ModSandboxQuotaScalarDelta")?,
                "field",
            )?)?,
            base_value: expect_str(
                req_field(s_obj, "base_value", "ModSandboxQuotaScalarDelta")?,
                "base_value",
            )?
            .to_owned(),
            target_value: expect_str(
                req_field(s_obj, "target_value", "ModSandboxQuotaScalarDelta")?,
                "target_value",
            )?
            .to_owned(),
        });
    }

    let raw_sets = expect_array(
        req_field(obj, "set_deltas", "ModSandboxQuotaDeltaPatch")?,
        "set_deltas",
    )?;
    let mut set_deltas = Vec::with_capacity(raw_sets.len());
    for item in raw_sets {
        let s_obj = expect_object(item, "ModSandboxQuotaSetEntryDelta")?;
        check_allowed_fields(
            s_obj,
            &["field", "op", "value"],
            "ModSandboxQuotaSetEntryDelta",
        )?;
        set_deltas.push(ModSandboxQuotaSetEntryDelta {
            field: ModSandboxQuotaSetField::parse_str(expect_str(
                req_field(s_obj, "field", "ModSandboxQuotaSetEntryDelta")?,
                "field",
            )?)?,
            op: ModSandboxQuotaSetOpKind::parse_str(expect_str(
                req_field(s_obj, "op", "ModSandboxQuotaSetEntryDelta")?,
                "op",
            )?)?,
            value: expect_str(
                req_field(s_obj, "value", "ModSandboxQuotaSetEntryDelta")?,
                "value",
            )?
            .to_owned(),
        });
    }

    Ok(ModSandboxQuotaDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModSandboxQuotaDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "ModSandboxQuotaDeltaPatch")?,
            "logical_patch_version",
        )?,
        policy_label: expect_str(
            req_field(obj, "policy_label", "ModSandboxQuotaDeltaPatch")?,
            "policy_label",
        )?
        .to_owned(),
        base_preset: parse_preset(expect_str(
            req_field(obj, "base_preset", "ModSandboxQuotaDeltaPatch")?,
            "base_preset",
        )?)
        .map_err(|err| err.to_string())?,
        target_preset: parse_preset(expect_str(
            req_field(obj, "target_preset", "ModSandboxQuotaDeltaPatch")?,
            "target_preset",
        )?)
        .map_err(|err| err.to_string())?,
        base_policy_digest_blake3: expect_hash32(
            req_field(
                obj,
                "base_policy_digest_blake3",
                "ModSandboxQuotaDeltaPatch",
            )?,
            "base_policy_digest_blake3",
        )?,
        target_policy_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_policy_digest_blake3",
                "ModSandboxQuotaDeltaPatch",
            )?,
            "target_policy_digest_blake3",
        )?,
        scalar_deltas,
        set_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "ModSandboxQuotaDeltaPatch")?)?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "ModSandboxQuotaDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(
    value: &JsonValue,
) -> Result<ModSandboxQuotaDeltaRollbackPlan, String> {
    let obj = expect_object(value, "ModSandboxQuotaDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_policy_digest_blake3",
            "post_apply_policy_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "ModSandboxQuotaDeltaRollbackPlan",
    )?;
    Ok(ModSandboxQuotaDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModSandboxQuotaDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModSandboxQuotaDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "ModSandboxQuotaDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_policy_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_policy_digest_blake3",
                "ModSandboxQuotaDeltaRollbackPlan",
            )?,
            "pre_apply_policy_digest_blake3",
        )?,
        post_apply_policy_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_policy_digest_blake3",
                "ModSandboxQuotaDeltaRollbackPlan",
            )?,
            "post_apply_policy_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "ModSandboxQuotaDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "ModSandboxQuotaDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_policy_label_and_noop_plan() {
        assert!(validate_quota_policy_label("policy_label", "sandbox.strict_v1").is_ok());
        assert!(validate_quota_policy_label("policy_label", "a").is_err());
        assert!(validate_quota_policy_label("policy_label", "BadUpper").is_err());

        let base = ModSandboxQuotaPolicy::strict();
        let noop = plan_mod_sandbox_quota_delta(&base, &base, "strict-noop", 1).expect("noop");
        assert!(noop.is_no_op());
        assert!(noop.verify_self_digest());
        let ver = verify_mod_sandbox_quota_delta(&base, &noop).expect("verify noop");
        assert!(ver.verify_self_digest());
        assert_eq!(ver.scalar_ops_verified, 0);
        assert_eq!(ver.set_ops_verified, 0);
    }

    #[test]
    fn unit_tightening_applies_without_relaxation_approval_and_reverts() {
        let base = ModSandboxQuotaPolicy::standard();
        let mut target = base.clone();
        target.max_file_count = 2_048;
        target.max_single_file_bytes = 16 * 1024 * 1024;
        target.require_content_digest = true;
        target.denied_extensions.insert(String::from("wasm"));
        target.allowed_extensions.remove("slang");

        let patch =
            plan_mod_sandbox_quota_delta(&base, &target, "tighten-v1", 2).expect("tighten plan");
        assert_eq!(patch.stats.quota_relaxations, 0);
        assert_eq!(patch.stats.quota_tightenings, 3);
        assert_eq!(patch.stats.denylist_removals, 0);
        assert!(patch.verify_self_digest());

        let mut working = base.clone();
        let outcome = apply_mod_sandbox_quota_delta(&mut working, &patch).expect("apply tighten");
        assert_eq!(working, target);
        assert!(outcome.rollback.verify_self_digest());

        let rb_report =
            apply_mod_sandbox_quota_delta_rollback(&mut working, &outcome.rollback).expect("rb");
        assert_eq!(working, base);
        assert!(rb_report.verify_self_digest());
    }

    #[test]
    fn unit_relaxation_rejected_by_default_and_ceiling_enforced() {
        let base = ModSandboxQuotaPolicy::strict();
        let mut target = base.clone();
        target.preset = ModSandboxQuotaPreset::Standard;
        target.max_file_count = 1_024;
        target.require_content_digest = false;
        target.denied_extensions.remove("wasm");

        let patch =
            plan_mod_sandbox_quota_delta(&base, &target, "relax-v1", 3).expect("relax plan");
        assert!(patch.stats.quota_relaxations > 0);
        assert!(patch.stats.preset_changed);
        assert!(patch.stats.digest_requirement_relaxed);
        assert_eq!(patch.stats.denylist_removals, 1);

        let mut working = base.clone();
        assert!(matches!(
            apply_mod_sandbox_quota_delta(&mut working, &patch),
            Err(ModSandboxQuotaDeltaError::ProtectedPolicyRelaxationUnapproved { .. })
        ));
        assert_eq!(working, base);

        let diag = diagnose_mod_sandbox_quota_delta(&base, &patch);
        assert!(diag.has_errors());
        assert!(diag.verify_self_digest());

        let ceiling = ModSandboxQuotaDeltaSafetyCeiling {
            max_file_count_ceiling: Some(768),
            ..ModSandboxQuotaDeltaSafetyCeiling::default()
        };
        let opts = ModSandboxQuotaDeltaPreflightOptions::approved_with_ceiling(ceiling);
        assert!(matches!(
            apply_mod_sandbox_quota_delta_with_options(&mut working, &patch, &opts),
            Err(ModSandboxQuotaDeltaError::SafetyCeilingExceeded {
                field: "max_file_count",
                actual: 1_024,
                max_allowed: 768,
            })
        ));
        assert_eq!(working, base);
    }
}

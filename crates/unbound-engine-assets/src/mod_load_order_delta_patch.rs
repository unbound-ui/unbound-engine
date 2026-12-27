//! Mod 加载顺序与覆写优先级增量补丁与安全合并校验引擎（Spec #293）。
//!
//! 本模块为 Mod 加载顺序清单提供确定性、零浮点、零墙钟、零新增依赖的增量补丁规划、
//! 离线预检、结构化诊断、原子应用与单步逆向回滚能力：
//! - **确定性增量补丁规划**：比较两版 [`ModLoadOrderManifest`]，生成绑定基线/目标摘要、
//!   零墙钟逻辑版本号（`logical_patch_version >= 1`）与域分离 BLAKE3 自摘要的
//!   [`ModLoadOrderDeltaPatch`]；
//! - **离线预检与结构化诊断**：严格拦截基线漂移、自摘要篡改、锁定/核心基座 Mod 无审批
//!   重排/禁用/移除、依赖顺序环、拓扑顺序违约、重复槽位与重复/非法 `mod_id`，并输出带
//!   域分离摘要的 [`ModLoadOrderDeltaDiagnosticReport`]；
//! - **原子应用与单步逆向回滚**：非法补丁零副作用拒绝，合法补丁原子应用并生成可验证、
//!   可执行的 [`ModLoadOrderDeltaRollbackPlan`]，支持精确恢复至应用前基线；
//! - **确定性与严格序列化**：全程 `BTreeMap`/`BTreeSet`、零浮点、零墙钟，跨输入顺序与
//!   CRLF/LF 逐字节一致；支持规范 LF 结尾的严格 RON / JSON（`#[serde(deny_unknown_fields)]`）
//!   往返与 `*_into(&mut String)` 缓冲复用。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{MAX_ACTIVE_MODS, ModId, is_valid_mod_id};

/// Mod 加载顺序增量补丁引擎当前支持的模式版本号。
pub const MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_MOD_LOAD_ORDER_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// 加载顺序清单 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-load-order-manifest:v1\0";

/// 加载顺序增量补丁 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-load-order-delta-patch:v1\0";

/// 离线预检验证报告 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-load-order-delta-verification:v1\0";

/// 单步逆向回滚计划 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-load-order-delta-rollback:v1\0";

/// 结构化诊断报告 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-load-order-delta-diagnostic:v1\0";

const PROFILE_ID_MIN_LEN: usize = 2;
const PROFILE_ID_MAX_LEN: usize = 64;
const MAX_CONSTRAINTS_PER_MOD: usize = 128;
const MAX_NOTES_LEN: usize = 512;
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

/// Mod 加载顺序与覆写优先级增量补丁引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaError {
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
    /// 配置档案标识符格式非法。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// Mod 标识符非法。
    InvalidModId { value: String, reason: String },
    /// 存在重复的 Mod 标识符或增量键。
    DuplicateModId { mod_id: String },
    /// 存在重复的优先级槽位。
    DuplicatePrioritySlot {
        priority_slot: u32,
        first_mod_id: String,
        second_mod_id: String,
    },
    /// 依赖前后置约束存在有向环（含自环或互为前后置）。
    DependencyCycle { cycle_mods: Vec<String> },
    /// 优先级槽位排布违背了 `before` / `after` 拓扑先后约束。
    TopologicalOrderViolation {
        earlier_mod: String,
        later_mod: String,
        earlier_slot: u32,
        later_slot: u32,
    },
    /// 置顶锁定或核心基座 Mod 未经审批被重排、禁用、降级或移除。
    ProtectedModMutationUnapproved {
        mod_id: String,
        pin_policy: ModLoadOrderPinPolicy,
        op: ModLoadOrderDeltaOpKind,
        reason: String,
    },
    /// 条目或约束数量超过安全上限。
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    /// 单条加载顺序条目字段非法。
    InvalidEntry { mod_id: String, reason: String },
    /// 基线清单自身校验失败。
    BaseManifestInvalid { reason: String },
    /// 基线 `profile_id` 与补丁期望不符。
    BaseProfileIdMismatch { expected: String, actual: String },
    /// 基线 `default_override_policy` 与补丁期望不符。
    BaseDefaultOverridePolicyMismatch {
        expected: ModOverrideConflictPolicy,
        actual: ModOverrideConflictPolicy,
    },
    /// 基线清单 BLAKE3 摘要漂移。
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 模拟应用后的目标清单摘要与补丁声明不符。
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 清单、补丁或回滚计划的域分离自摘要被篡改。
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    /// 单条增量操作前置条件漂移。
    PreconditionDrift { subject: String, reason: String },
    /// 增量条目结构非法。
    InvalidDeltaEntry { subject: String, reason: String },
    /// 增量条目未按规范字典序严格递增排列。
    NonCanonicalOrder { message: String },
    /// 补丁统计计数与增量明细不一致。
    StatsMismatch { reason: String },
}

impl fmt::Display for ModLoadOrderDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod load order delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod load order delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod load order delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::InvalidModId { value, reason } => {
                write!(f, "invalid mod_id `{value}`: {reason}")
            }
            Self::DuplicateModId { mod_id } => {
                write!(f, "duplicate mod_id `{mod_id}`")
            }
            Self::DuplicatePrioritySlot {
                priority_slot,
                first_mod_id,
                second_mod_id,
            } => write!(
                f,
                "duplicate priority_slot {priority_slot} shared by `{first_mod_id}` and `{second_mod_id}`"
            ),
            Self::DependencyCycle { cycle_mods } => write!(
                f,
                "dependency ordering cycle detected among mods: [{}]",
                cycle_mods.join(", ")
            ),
            Self::TopologicalOrderViolation {
                earlier_mod,
                later_mod,
                earlier_slot,
                later_slot,
            } => write!(
                f,
                "topological order violation: `{earlier_mod}` (slot {earlier_slot}) must load before `{later_mod}` (slot {later_slot})"
            ),
            Self::ProtectedModMutationUnapproved {
                mod_id,
                pin_policy,
                op,
                reason,
            } => write!(
                f,
                "unapproved {} of protected mod `{mod_id}` (policy `{}`): {reason}",
                op.as_str(),
                pin_policy.as_str()
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::InvalidEntry { mod_id, reason } => {
                write!(f, "invalid mod load order entry `{mod_id}`: {reason}")
            }
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base mod load order manifest is invalid: {reason}")
            }
            Self::BaseProfileIdMismatch { expected, actual } => write!(
                f,
                "base profile_id mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDefaultOverridePolicyMismatch { expected, actual } => write!(
                f,
                "base default_override_policy mismatch: expected `{}`, actual `{}`",
                expected.as_str(),
                actual.as_str()
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base mod load order manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target mod load order manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PreconditionDrift { subject, reason } => {
                write!(f, "precondition drift at `{subject}`: {reason}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical mod load order delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "mod load order delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for ModLoadOrderDeltaError {}

/// 资源与配置覆写冲突裁决策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModOverrideConflictPolicy {
    /// 后加载的高优先级 Mod 覆写先加载的 Mod（常规覆盖栈语义）。
    LastWins,
    /// 先加载的基座/前置 Mod 锁定目标资源，后加载 Mod 不得覆写。
    FirstWins,
    /// 尝试按结构化字段合并，同键冲突时由高优先级 Mod 胜出。
    MergePreferHigher,
    /// 发现任意覆写冲突即严格拒绝加载。
    StrictFail,
}

impl ModOverrideConflictPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LastWins => "LastWins",
            Self::FirstWins => "FirstWins",
            Self::MergePreferHigher => "MergePreferHigher",
            Self::StrictFail => "StrictFail",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "LastWins" => Ok(Self::LastWins),
            "FirstWins" => Ok(Self::FirstWins),
            "MergePreferHigher" => Ok(Self::MergePreferHigher),
            "StrictFail" => Ok(Self::StrictFail),
            other => Err(format!("unknown ModOverrideConflictPolicy `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::LastWins => 1,
            Self::FirstWins => 2,
            Self::MergePreferHigher => 3,
            Self::StrictFail => 4,
        }
    }
}

/// 置顶锁定与核心基座不可重排保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderPinPolicy {
    /// 普通 Mod，允许自由重排、禁用或移除。
    Unpinned,
    /// 置顶锁定：未经审批禁止改变优先级槽位、降级锁定策略或移除。
    PinnedOrder,
    /// 核心基座锁定：未经审批禁止改变优先级槽位、禁用、降级锁定策略或移除。
    CoreBaseLocked,
}

impl ModLoadOrderPinPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpinned => "Unpinned",
            Self::PinnedOrder => "PinnedOrder",
            Self::CoreBaseLocked => "CoreBaseLocked",
        }
    }

    /// 返回该条目是否受不可重排保护门禁约束。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::PinnedOrder | Self::CoreBaseLocked)
    }

    /// 返回该条目是否为核心基座（额外禁止未经审批禁用）。
    #[must_use]
    pub const fn is_core_base(self) -> bool {
        matches!(self, Self::CoreBaseLocked)
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Unpinned" => Ok(Self::Unpinned),
            "PinnedOrder" => Ok(Self::PinnedOrder),
            "CoreBaseLocked" => Ok(Self::CoreBaseLocked),
            other => Err(format!("unknown ModLoadOrderPinPolicy `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Unpinned => 1,
            Self::PinnedOrder => 2,
            Self::CoreBaseLocked => 3,
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderDeltaOpKind {
    /// 新增 Mod 加载顺序条目。
    Add,
    /// 修改已有 Mod 加载顺序条目。
    Modify,
    /// 移除已有 Mod 加载顺序条目。
    Remove,
}

impl ModLoadOrderDeltaOpKind {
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
            other => Err(format!("unknown ModLoadOrderDeltaOpKind `{other}`")),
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

/// 离线诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderDeltaDiagnosticSeverity {
    /// 信息提示。
    Info,
    /// 告警。
    Warning,
    /// 阻断错误。
    Error,
}

impl ModLoadOrderDeltaDiagnosticSeverity {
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
pub enum ModLoadOrderDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestInvalid,
    BaseProfileIdMismatch,
    BaseDefaultOverridePolicyMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidIdentifier,
    InvalidModId,
    DuplicateModId,
    DuplicatePrioritySlot,
    DependencyCycle,
    TopologicalOrderViolation,
    ProtectedModMutationUnapproved,
    LimitExceeded,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl ModLoadOrderDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseProfileIdMismatch => "BaseProfileIdMismatch",
            Self::BaseDefaultOverridePolicyMismatch => "BaseDefaultOverridePolicyMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::InvalidModId => "InvalidModId",
            Self::DuplicateModId => "DuplicateModId",
            Self::DuplicatePrioritySlot => "DuplicatePrioritySlot",
            Self::DependencyCycle => "DependencyCycle",
            Self::TopologicalOrderViolation => "TopologicalOrderViolation",
            Self::ProtectedModMutationUnapproved => "ProtectedModMutationUnapproved",
            Self::LimitExceeded => "LimitExceeded",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::StatsMismatch => "StatsMismatch",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::BaseManifestInvalid => 3,
            Self::BaseProfileIdMismatch => 4,
            Self::BaseDefaultOverridePolicyMismatch => 5,
            Self::BaseDigestMismatch => 6,
            Self::TargetDigestMismatch => 7,
            Self::SelfDigestMismatch => 8,
            Self::InvalidIdentifier => 9,
            Self::InvalidModId => 10,
            Self::DuplicateModId => 11,
            Self::DuplicatePrioritySlot => 12,
            Self::DependencyCycle => 13,
            Self::TopologicalOrderViolation => 14,
            Self::ProtectedModMutationUnapproved => 15,
            Self::LimitExceeded => 16,
            Self::NonCanonicalOrder => 17,
            Self::PreconditionDrift => 18,
            Self::StatsMismatch => 19,
            Self::InvalidDeltaEntry => 20,
        }
    }
}

/// 单条 Mod 加载顺序与覆写优先级条目。
///
/// `priority_slot` 数值越小越先加载；排在后面的 Mod 在覆写栈中拥有更高覆写优先级。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderEntry {
    /// 规范 Mod 标识符。
    pub mod_id: ModId,
    /// 清单内唯一的优先级加载槽位（升序加载，数值越大覆写优先级越高）。
    pub priority_slot: u32,
    /// 是否启用该 Mod。
    pub enabled: bool,
    /// 置顶锁定 / 核心基座不可重排保护策略。
    pub pin_policy: ModLoadOrderPinPolicy,
    /// 覆写冲突裁决策略。
    pub override_policy: ModOverrideConflictPolicy,
    /// 前置约束集合：本 Mod 必须在集合内所有已存在 Mod 之前加载（`slot < target.slot`）。
    pub load_before: BTreeSet<ModId>,
    /// 后置约束集合：本 Mod 必须在集合内所有已存在 Mod 之后加载（`slot > target.slot`）。
    pub load_after: BTreeSet<ModId>,
    /// 可选人工备注说明（去除首尾空白、无控制字符）。
    pub notes: String,
}

impl ModLoadOrderEntry {
    /// 构造并校验一条 Mod 加载顺序条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: ModId,
        priority_slot: u32,
        enabled: bool,
        pin_policy: ModLoadOrderPinPolicy,
        override_policy: ModOverrideConflictPolicy,
        load_before: impl IntoIterator<Item = ModId>,
        load_after: impl IntoIterator<Item = ModId>,
        notes: impl Into<String>,
    ) -> Result<Self, ModLoadOrderDeltaError> {
        let entry = Self {
            mod_id,
            priority_slot,
            enabled,
            pin_policy,
            override_policy,
            load_before: load_before.into_iter().collect(),
            load_after: load_after.into_iter().collect(),
            notes: normalize_trimmed(&notes.into()),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验单条加载顺序条目的标识符、前后置自洽性与备注边界。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaError> {
        validate_mod_id_strict(&self.mod_id)?;

        if self.load_before.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(ModLoadOrderDeltaError::LimitExceeded {
                field: "entry.load_before",
                actual: self.load_before.len(),
                max_allowed: MAX_CONSTRAINTS_PER_MOD,
            });
        }
        if self.load_after.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(ModLoadOrderDeltaError::LimitExceeded {
                field: "entry.load_after",
                actual: self.load_after.len(),
                max_allowed: MAX_CONSTRAINTS_PER_MOD,
            });
        }

        for target in &self.load_before {
            validate_mod_id_strict(target)?;
            if target == &self.mod_id {
                return Err(ModLoadOrderDeltaError::DependencyCycle {
                    cycle_mods: vec![self.mod_id.as_str().to_owned()],
                });
            }
            if self.load_after.contains(target) {
                let mut cycle = vec![self.mod_id.as_str().to_owned(), target.as_str().to_owned()];
                cycle.sort();
                cycle.dedup();
                return Err(ModLoadOrderDeltaError::DependencyCycle { cycle_mods: cycle });
            }
        }
        for target in &self.load_after {
            validate_mod_id_strict(target)?;
            if target == &self.mod_id {
                return Err(ModLoadOrderDeltaError::DependencyCycle {
                    cycle_mods: vec![self.mod_id.as_str().to_owned()],
                });
            }
        }

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(ModLoadOrderDeltaError::InvalidEntry {
                mod_id: self.mod_id.as_str().to_owned(),
                reason: format!(
                    "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
                ),
            });
        }

        Ok(())
    }
}

/// Mod 加载顺序与覆写优先级清单（零浮点、零墙钟、域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderManifest {
    /// 模式版本号（当前固定为 [`MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 加载顺序配置档案标识符（`[a-z0-9][a-z0-9._-]{1,63}`）。
    pub profile_id: String,
    /// 全局默认覆写冲突裁决策略。
    pub default_override_policy: ModOverrideConflictPolicy,
    /// 按 `ModId` 确定性升序映射的加载顺序条目表。
    pub entries: BTreeMap<ModId, ModLoadOrderEntry>,
    /// 域分离 BLAKE3 清单自摘要。
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

/// [`ModLoadOrderManifest`] 的确定性构建器（跨输入顺序逐字节一致）。
#[derive(Debug, Clone, Default)]
pub struct ModLoadOrderManifestBuilder {
    profile_id: Option<String>,
    default_override_policy: Option<ModOverrideConflictPolicy>,
    entries: Vec<ModLoadOrderEntry>,
}

impl ModLoadOrderManifestBuilder {
    /// 创建空构建器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置配置档案标识符。
    #[must_use]
    pub fn with_profile_id(mut self, profile_id: impl Into<String>) -> Self {
        self.profile_id = Some(profile_id.into());
        self
    }

    /// 设置全局默认覆写冲突裁决策略。
    #[must_use]
    pub fn with_default_override_policy(mut self, policy: ModOverrideConflictPolicy) -> Self {
        self.default_override_policy = Some(policy);
        self
    }

    /// 添加单条 Mod 加载顺序条目。
    #[must_use]
    pub fn add_entry(mut self, entry: ModLoadOrderEntry) -> Self {
        self.entries.push(entry);
        self
    }

    /// 批量添加 Mod 加载顺序条目。
    #[must_use]
    pub fn add_entries(mut self, entries: impl IntoIterator<Item = ModLoadOrderEntry>) -> Self {
        self.entries.extend(entries);
        self
    }

    /// 构建、校验并计算域分离 BLAKE3 自摘要的加载顺序清单。
    pub fn build(self) -> Result<ModLoadOrderManifest, ModLoadOrderDeltaError> {
        let profile_id = self
            .profile_id
            .unwrap_or_else(|| String::from("default-load-order"));
        validate_load_order_profile_id("profile_id", &profile_id)?;
        let default_override_policy = self
            .default_override_policy
            .unwrap_or(ModOverrideConflictPolicy::LastWins);

        if self.entries.len() > MAX_ACTIVE_MODS {
            return Err(ModLoadOrderDeltaError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: MAX_ACTIVE_MODS,
            });
        }

        let mut entries = BTreeMap::new();
        for entry in self.entries {
            validate_mod_id_strict(&entry.mod_id)?;
            let id = entry.mod_id.clone();
            if entries.insert(id.clone(), entry).is_some() {
                return Err(ModLoadOrderDeltaError::DuplicateModId {
                    mod_id: id.as_str().to_owned(),
                });
            }
        }

        let mut manifest = ModLoadOrderManifest {
            schema_version: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
            profile_id,
            default_override_policy,
            entries,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl ModLoadOrderManifest {
    /// 创建清单构建器。
    #[must_use]
    pub fn builder() -> ModLoadOrderManifestBuilder {
        ModLoadOrderManifestBuilder::new()
    }

    /// 按 `(priority_slot, mod_id)` 升序返回所有已启用的 Mod 加载序列。
    #[must_use]
    pub fn resolved_enabled_load_order(&self) -> Vec<ModId> {
        let mut pairs: Vec<(u32, &ModId)> = self
            .entries
            .values()
            .filter(|entry| entry.enabled)
            .map(|entry| (entry.priority_slot, &entry.mod_id))
            .collect();
        pairs.sort();
        pairs.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// 按 `(priority_slot, mod_id)` 升序返回清单内全部 Mod 的槽位排序序列。
    #[must_use]
    pub fn full_ordered_mod_ids(&self) -> Vec<ModId> {
        let mut pairs: Vec<(u32, &ModId)> = self
            .entries
            .values()
            .map(|entry| (entry.priority_slot, &entry.mod_id))
            .collect();
        pairs.sort();
        pairs.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// 统计当前清单中已启用的 Mod 数量。
    #[must_use]
    pub fn enabled_mod_count(&self) -> usize {
        self.entries.values().filter(|entry| entry.enabled).count()
    }

    /// 将清单编码为确定性规范字节流（供域分离 BLAKE3 摘要计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOAD_ORDER_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.profile_id);
        out.push(self.default_override_policy.discriminant());

        encode_len(out, self.entries.len());
        for (key, entry) in &self.entries {
            encode_str(out, key.as_str());
            encode_entry(out, entry);
        }
    }

    /// 复用缓冲区计算清单的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验清单自摘要是否完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    /// 返回清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        format_hex32(&self.manifest_digest_blake3)
    }

    /// 完整校验清单的 schema 版本、语义与拓扑约束及自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModLoadOrderDeltaError> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
            return Err(ModLoadOrderDeltaError::UnsupportedSchemaVersion {
                expected: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(ModLoadOrderDeltaError::SelfDigestMismatch {
                subject: "mod load order manifest",
                expected_hex: self.manifest_digest_hex(),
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

    /// 从 RON 字符串严格反序列化并校验清单（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModLoadOrderDeltaError::Deserialize {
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
        write_manifest_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验清单（兼容 CRLF/LF 输入，拒绝未知字段与重复键）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| ModLoadOrderDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            ModLoadOrderDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 离线预检与合并门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaPreflightOptions {
    /// 是否全局放行对置顶锁定或核心基座 Mod 的槽位重排（默认 `false`）。
    pub allow_protected_reorder: bool,
    /// 是否全局放行对置顶锁定或核心基座 Mod 的禁用、锁定降级或移除（默认 `false`）。
    pub allow_protected_disable_or_remove: bool,
    /// 已获审批允许受保护变更的 `ModId` 白名单。
    pub approved_protected_mod_ids: BTreeSet<ModId>,
}

impl ModLoadOrderDeltaPreflightOptions {
    /// 构造带指定受保护 Mod 审批白名单的预检选项。
    #[must_use]
    pub fn with_approved_protected_mods(mod_ids: impl IntoIterator<Item = ModId>) -> Self {
        Self {
            allow_protected_reorder: false,
            allow_protected_disable_or_remove: false,
            approved_protected_mod_ids: mod_ids.into_iter().collect(),
        }
    }

    /// 构造用于单步逆向回滚的预检选项（允许将已审批修改的受保护 Mod 还原至应用前基线）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_protected_reorder: true,
            allow_protected_disable_or_remove: true,
            approved_protected_mod_ids: BTreeSet::new(),
        }
    }

    fn is_reorder_approved(&self, mod_id: &ModId) -> bool {
        self.allow_protected_reorder || self.approved_protected_mod_ids.contains(mod_id)
    }

    fn is_disable_or_remove_approved(&self, mod_id: &ModId) -> bool {
        self.allow_protected_disable_or_remove || self.approved_protected_mod_ids.contains(mod_id)
    }
}

/// 单条离线诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaDiagnostic {
    /// 严重级别。
    pub severity: ModLoadOrderDeltaDiagnosticSeverity,
    /// 机器可读错误码。
    pub code: ModLoadOrderDeltaDiagnosticCode,
    /// 问题主体标识（字段名或 `mod_id`）。
    pub subject: String,
    /// 人类可读诊断详情。
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: ModLoadOrderDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModLoadOrderDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModLoadOrderDeltaDiagnosticReport {
    /// 返回报告中是否包含任何错误级诊断。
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
        out.extend_from_slice(MOD_LOAD_ORDER_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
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

/// 单条 Mod 加载顺序条目的增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderEntryDelta {
    pub mod_id: ModId,
    pub op: ModLoadOrderDeltaOpKind,
    pub base_entry: Option<ModLoadOrderEntry>,
    pub target_entry: Option<ModLoadOrderEntry>,
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaStats {
    pub mods_added: usize,
    pub mods_modified: usize,
    pub mods_removed: usize,
    pub mods_unchanged: usize,
    pub slots_reordered: usize,
    pub enabled_toggled: usize,
    pub protected_mods_reordered: usize,
    pub protected_mods_disabled_or_removed: usize,
    pub profile_id_changed: bool,
    pub default_override_policy_changed: bool,
    pub base_enabled_mods: usize,
    pub target_enabled_mods: usize,
    pub net_enabled_delta: i64,
}

/// Mod 加载顺序与覆写优先级确定性增量补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_profile_id: String,
    pub target_profile_id: String,
    pub base_default_override_policy: ModOverrideConflictPolicy,
    pub target_default_override_policy: ModOverrideConflictPolicy,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub mod_deltas: Vec<ModLoadOrderEntryDelta>,
    pub stats: ModLoadOrderDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModLoadOrderDeltaPatch {
    /// 判断补丁是否为无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_profile_id == self.target_profile_id
            && self.base_default_override_policy == self.target_default_override_policy
            && self.mod_deltas.is_empty()
    }

    /// 将增量补丁编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOAD_ORDER_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_profile_id);
        encode_str(out, &self.target_profile_id);
        out.push(self.base_default_override_policy.discriminant());
        out.push(self.target_default_override_policy.discriminant());
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.mod_deltas.len());
        for delta in &self.mod_deltas {
            encode_str(out, delta.mod_id.as_str());
            out.push(delta.op.discriminant());
            encode_opt_entry(out, delta.base_entry.as_ref());
            encode_opt_entry(out, delta.target_entry.as_ref());
        }

        encode_delta_stats(out, &self.stats);
    }

    /// 复用缓冲区计算增量补丁的域分离 BLAKE3 摘要。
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

    /// 返回基线清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn base_manifest_digest_hex(&self) -> String {
        format_hex32(&self.base_manifest_digest_blake3)
    }

    /// 返回目标清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn target_manifest_digest_hex(&self) -> String {
        format_hex32(&self.target_manifest_digest_blake3)
    }

    /// 严格校验补丁自身的结构、规范排序、统计一致性与域分离自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModLoadOrderDeltaError> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
            return Err(ModLoadOrderDeltaError::UnsupportedSchemaVersion {
                expected: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModLoadOrderDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_load_order_profile_id("base_profile_id", &self.base_profile_id)?;
        validate_load_order_profile_id("target_profile_id", &self.target_profile_id)?;

        let mut prev_mod: Option<&ModId> = None;
        let mut mods_added = 0_usize;
        let mut mods_modified = 0_usize;
        let mut mods_removed = 0_usize;
        let mut slots_reordered = 0_usize;
        let mut enabled_toggled = 0_usize;
        let mut protected_mods_reordered = 0_usize;
        let mut protected_mods_disabled_or_removed = 0_usize;

        for delta in &self.mod_deltas {
            validate_mod_id_strict(&delta.mod_id)?;
            if let Some(prev) = prev_mod {
                if &delta.mod_id == prev {
                    return Err(ModLoadOrderDeltaError::DuplicateModId {
                        mod_id: delta.mod_id.as_str().to_owned(),
                    });
                }
                if &delta.mod_id < prev {
                    return Err(ModLoadOrderDeltaError::NonCanonicalOrder {
                        message: format!(
                            "mod_deltas key `{}` must be strictly greater than `{}`",
                            delta.mod_id.as_str(),
                            prev.as_str()
                        ),
                    });
                }
            }
            prev_mod = Some(&delta.mod_id);
            validate_entry_delta_structure(delta)?;
            match delta.op {
                ModLoadOrderDeltaOpKind::Add => mods_added += 1,
                ModLoadOrderDeltaOpKind::Modify => {
                    mods_modified += 1;
                    if let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) {
                        if base.priority_slot != target.priority_slot {
                            slots_reordered += 1;
                            if base.pin_policy.is_protected() {
                                protected_mods_reordered += 1;
                            }
                        }
                        if base.enabled != target.enabled {
                            enabled_toggled += 1;
                        }
                        if is_protected_disable_or_downgrade(base, target) {
                            protected_mods_disabled_or_removed += 1;
                        }
                    }
                }
                ModLoadOrderDeltaOpKind::Remove => {
                    mods_removed += 1;
                    if let Some(base) = &delta.base_entry
                        && base.pin_policy.is_protected()
                    {
                        protected_mods_disabled_or_removed += 1;
                    }
                }
            }
        }

        let expected_net = clamp_i128_to_i64(
            i128::from(self.stats.target_enabled_mods as u64)
                - i128::from(self.stats.base_enabled_mods as u64),
        );
        let expected_profile_changed = self.base_profile_id != self.target_profile_id;
        let expected_policy_changed =
            self.base_default_override_policy != self.target_default_override_policy;

        if self.stats.mods_added != mods_added
            || self.stats.mods_modified != mods_modified
            || self.stats.mods_removed != mods_removed
            || self.stats.slots_reordered != slots_reordered
            || self.stats.enabled_toggled != enabled_toggled
            || self.stats.protected_mods_reordered != protected_mods_reordered
            || self.stats.protected_mods_disabled_or_removed != protected_mods_disabled_or_removed
            || self.stats.profile_id_changed != expected_profile_changed
            || self.stats.default_override_policy_changed != expected_policy_changed
            || self.stats.net_enabled_delta != expected_net
        {
            return Err(ModLoadOrderDeltaError::StatsMismatch {
                reason: format!(
                    "stats mismatch: expected mods=+{mods_added}/~{mods_modified}/-{mods_removed}, slots_reordered={slots_reordered}, enabled_toggled={enabled_toggled}, protected_reordered={protected_mods_reordered}, protected_disabled_or_removed={protected_mods_disabled_or_removed}, net_enabled={expected_net}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(ModLoadOrderDeltaError::SelfDigestMismatch {
                subject: "mod load order delta patch",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModLoadOrderDeltaError::Deserialize {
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

    /// 从 JSON 字符串严格反序列化并校验补丁（兼容 CRLF/LF 输入，拒绝未知字段与重复键）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| ModLoadOrderDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| ModLoadOrderDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 离线预检验证通过后的结构化验证报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub mod_ops_verified: usize,
    pub approved_protected_mutations: usize,
    pub stats: ModLoadOrderDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModLoadOrderDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOAD_ORDER_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.mod_ops_verified);
        encode_len(out, self.approved_protected_mutations);
        encode_delta_stats(out, &self.stats);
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
pub struct ModLoadOrderDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: ModLoadOrderDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModLoadOrderDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOAD_ORDER_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.post_apply_manifest_digest_blake3);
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
    pub fn validate_integrity(&self) -> Result<(), ModLoadOrderDeltaError> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
            return Err(ModLoadOrderDeltaError::UnsupportedSchemaVersion {
                expected: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModLoadOrderDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(ModLoadOrderDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(ModLoadOrderDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModLoadOrderDeltaError::SelfDigestMismatch {
                subject: "mod load order delta rollback plan",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModLoadOrderDeltaError::Deserialize {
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
    pub fn from_json_str(raw: &str) -> Result<Self, ModLoadOrderDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| ModLoadOrderDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModLoadOrderDeltaError::Deserialize {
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
pub struct ModLoadOrderDeltaApplyOutcome {
    pub verification: ModLoadOrderDeltaVerificationReport,
    pub rollback: ModLoadOrderDeltaRollbackPlan,
}

/// 校验加载顺序配置档案标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_load_order_profile_id(
    field: &'static str,
    value: &str,
) -> Result<(), ModLoadOrderDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < PROFILE_ID_MIN_LEN || bytes.len() > PROFILE_ID_MAX_LEN {
        return Err(ModLoadOrderDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {PROFILE_ID_MIN_LEN}..={PROFILE_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModLoadOrderDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModLoadOrderDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 确定性规划两版 Mod 加载顺序清单之间的增量补丁。
pub fn plan_mod_load_order_delta(
    base: &ModLoadOrderManifest,
    target: &ModLoadOrderManifest,
    logical_patch_version: u64,
) -> Result<ModLoadOrderDeltaPatch, ModLoadOrderDeltaError> {
    if logical_patch_version == 0 {
        return Err(ModLoadOrderDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_ids = BTreeSet::new();
    for id in base.entries.keys() {
        all_ids.insert(id.clone());
    }
    for id in target.entries.keys() {
        all_ids.insert(id.clone());
    }

    let mut mod_deltas = Vec::new();
    let mut mods_added = 0_usize;
    let mut mods_modified = 0_usize;
    let mut mods_removed = 0_usize;
    let mut mods_unchanged = 0_usize;
    let mut slots_reordered = 0_usize;
    let mut enabled_toggled = 0_usize;
    let mut protected_mods_reordered = 0_usize;
    let mut protected_mods_disabled_or_removed = 0_usize;

    for mod_id in all_ids {
        match (base.entries.get(&mod_id), target.entries.get(&mod_id)) {
            (None, Some(t)) => {
                mods_added += 1;
                mod_deltas.push(ModLoadOrderEntryDelta {
                    mod_id,
                    op: ModLoadOrderDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    mods_unchanged += 1;
                } else {
                    mods_modified += 1;
                    if b.priority_slot != t.priority_slot {
                        slots_reordered += 1;
                        if b.pin_policy.is_protected() {
                            protected_mods_reordered += 1;
                        }
                    }
                    if b.enabled != t.enabled {
                        enabled_toggled += 1;
                    }
                    if is_protected_disable_or_downgrade(b, t) {
                        protected_mods_disabled_or_removed += 1;
                    }
                    mod_deltas.push(ModLoadOrderEntryDelta {
                        mod_id,
                        op: ModLoadOrderDeltaOpKind::Modify,
                        base_entry: Some(b.clone()),
                        target_entry: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                mods_removed += 1;
                if b.pin_policy.is_protected() {
                    protected_mods_disabled_or_removed += 1;
                }
                mod_deltas.push(ModLoadOrderEntryDelta {
                    mod_id,
                    op: ModLoadOrderDeltaOpKind::Remove,
                    base_entry: Some(b.clone()),
                    target_entry: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_enabled_mods = base.enabled_mod_count();
    let target_enabled_mods = target.enabled_mod_count();

    let stats = ModLoadOrderDeltaStats {
        mods_added,
        mods_modified,
        mods_removed,
        mods_unchanged,
        slots_reordered,
        enabled_toggled,
        protected_mods_reordered,
        protected_mods_disabled_or_removed,
        profile_id_changed: base.profile_id != target.profile_id,
        default_override_policy_changed: base.default_override_policy
            != target.default_override_policy,
        base_enabled_mods,
        target_enabled_mods,
        net_enabled_delta: clamp_i128_to_i64(
            i128::from(target_enabled_mods as u64) - i128::from(base_enabled_mods as u64),
        ),
    };

    let mut patch = ModLoadOrderDeltaPatch {
        schema_version: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_profile_id: base.profile_id.clone(),
        target_profile_id: target.profile_id.clone(),
        base_default_override_policy: base.default_override_policy,
        target_default_override_policy: target.default_override_policy,
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        mod_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_mod_load_order_delta(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
) -> Result<ModLoadOrderDeltaVerificationReport, ModLoadOrderDeltaError> {
    verify_mod_load_order_delta_with_options(
        current,
        patch,
        &ModLoadOrderDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_mod_load_order_delta_with_options(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> Result<ModLoadOrderDeltaVerificationReport, ModLoadOrderDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_load_order_delta(
    current: &mut ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
) -> Result<ModLoadOrderDeltaApplyOutcome, ModLoadOrderDeltaError> {
    apply_mod_load_order_delta_with_options(
        current,
        patch,
        &ModLoadOrderDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_load_order_delta_with_options(
    current: &mut ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> Result<ModLoadOrderDeltaApplyOutcome, ModLoadOrderDeltaError> {
    let (next_manifest, outcome) =
        apply_mod_load_order_delta_cloned_with_options(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

/// 使用默认严格门禁选项在副本上原子应用增量补丁，返回新清单与应用结果。
pub fn apply_mod_load_order_delta_cloned(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
) -> Result<(ModLoadOrderManifest, ModLoadOrderDeltaApplyOutcome), ModLoadOrderDeltaError> {
    apply_mod_load_order_delta_cloned_with_options(
        current,
        patch,
        &ModLoadOrderDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项在副本上原子应用增量补丁，返回新清单与包含可执行单步逆向回滚计划的应用结果。
pub fn apply_mod_load_order_delta_cloned_with_options(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> Result<(ModLoadOrderManifest, ModLoadOrderDeltaApplyOutcome), ModLoadOrderDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_mod_load_order_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = ModLoadOrderDeltaRollbackPlan {
        schema_version: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_manifest_digest_blake3: current.manifest_digest_blake3,
        post_apply_manifest_digest_blake3: next_manifest.manifest_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_manifest,
        ModLoadOrderDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行单步逆向回滚计划，精确恢复至应用前基线（失败时零副作用）。
pub fn apply_mod_load_order_delta_rollback(
    current: &mut ModLoadOrderManifest,
    rollback: &ModLoadOrderDeltaRollbackPlan,
) -> Result<ModLoadOrderDeltaVerificationReport, ModLoadOrderDeltaError> {
    let (restored, report) = apply_mod_load_order_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行单步逆向回滚计划，返回恢复后的清单与验证报告。
pub fn apply_mod_load_order_delta_rollback_cloned(
    current: &ModLoadOrderManifest,
    rollback: &ModLoadOrderDeltaRollbackPlan,
) -> Result<(ModLoadOrderManifest, ModLoadOrderDeltaVerificationReport), ModLoadOrderDeltaError> {
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(ModLoadOrderDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &ModLoadOrderDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_load_order_delta(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
) -> ModLoadOrderDeltaDiagnosticReport {
    diagnose_mod_load_order_delta_with_options(
        current,
        patch,
        &ModLoadOrderDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_load_order_delta_with_options(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> ModLoadOrderDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base mod load order manifest self-digest verification failed"),
        });
    }
    if let Err(err) = validate_manifest_semantics(current) {
        push_error_diagnostic(&mut diagnostics, "base.manifest", &err);
    }

    if patch.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }

    if let Err(err) = validate_load_order_profile_id("base_profile_id", &patch.base_profile_id) {
        push_error_diagnostic(&mut diagnostics, "patch.base_profile_id", &err);
    }
    if let Err(err) = validate_load_order_profile_id("target_profile_id", &patch.target_profile_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.target_profile_id", &err);
    }
    if current.profile_id != patch.base_profile_id {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::BaseProfileIdMismatch,
            subject: String::from("base.profile_id"),
            detail: format!(
                "expected base profile_id `{}`, observed `{}`",
                patch.base_profile_id, current.profile_id
            ),
        });
    }
    if current.default_override_policy != patch.base_default_override_policy {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::BaseDefaultOverridePolicyMismatch,
            subject: String::from("base.default_override_policy"),
            detail: format!(
                "expected base default_override_policy `{}`, observed `{}`",
                patch.base_default_override_policy.as_str(),
                current.default_override_policy.as_str()
            ),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.manifest_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_manifest_digest_hex(),
                current.manifest_digest_hex()
            ),
        });
    }

    let mut scratch = Vec::with_capacity(512);
    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(ModLoadOrderDeltaDiagnostic {
            severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
            code: ModLoadOrderDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    diagnose_entry_deltas(current, patch, options, &mut diagnostics);

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = ModLoadOrderDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            ModLoadOrderDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModLoadOrderDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModLoadOrderDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = ModLoadOrderDeltaDiagnosticReport {
        schema_version: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current.manifest_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn diagnose_entry_deltas(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
    diagnostics: &mut Vec<ModLoadOrderDeltaDiagnostic>,
) {
    let mut prev: Option<&ModId> = None;
    for delta in &patch.mod_deltas {
        if let Err(err) = validate_mod_id_strict(&delta.mod_id) {
            push_error_diagnostic(diagnostics, delta.mod_id.as_str(), &err);
        }
        if let Some(p) = prev {
            if &delta.mod_id == p {
                diagnostics.push(ModLoadOrderDeltaDiagnostic {
                    severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                    code: ModLoadOrderDeltaDiagnosticCode::DuplicateModId,
                    subject: delta.mod_id.as_str().to_owned(),
                    detail: format!("duplicate mod delta `{}`", delta.mod_id.as_str()),
                });
            } else if &delta.mod_id < p {
                diagnostics.push(ModLoadOrderDeltaDiagnostic {
                    severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                    code: ModLoadOrderDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.mod_id.as_str().to_owned(),
                    detail: format!(
                        "mod delta `{}` must be strictly greater than `{}`",
                        delta.mod_id.as_str(),
                        p.as_str()
                    ),
                });
            }
        }
        prev = Some(&delta.mod_id);
        if let Err(err) = validate_entry_delta_structure(delta) {
            push_error_diagnostic(diagnostics, delta.mod_id.as_str(), &err);
        }
        let existing = current.entries.get(&delta.mod_id);
        check_precondition_diagnostic(
            diagnostics,
            delta.mod_id.as_str(),
            delta.op,
            existing,
            delta.base_entry.as_ref(),
        );
        if let Some(base_entry) = existing.or(delta.base_entry.as_ref())
            && let Err(err) = check_protected_mod_mutation(
                &delta.mod_id,
                delta.op,
                base_entry,
                delta.target_entry.as_ref(),
                options,
            )
        {
            push_error_diagnostic(diagnostics, delta.mod_id.as_str(), &err);
        }
    }
}

fn check_precondition_diagnostic(
    diagnostics: &mut Vec<ModLoadOrderDeltaDiagnostic>,
    subject: &str,
    op: ModLoadOrderDeltaOpKind,
    current_val: Option<&ModLoadOrderEntry>,
    expected_base: Option<&ModLoadOrderEntry>,
) {
    match op {
        ModLoadOrderDeltaOpKind::Add if current_val.is_some() => {
            diagnostics.push(ModLoadOrderDeltaDiagnostic {
                severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                code: ModLoadOrderDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("mod entry already exists before Add operation"),
            });
        }
        ModLoadOrderDeltaOpKind::Modify => match (current_val, expected_base) {
            (None, _) => diagnostics.push(ModLoadOrderDeltaDiagnostic {
                severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                code: ModLoadOrderDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("mod entry missing before Modify operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(ModLoadOrderDeltaDiagnostic {
                    severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                    code: ModLoadOrderDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: String::from("mod entry drifted from expected base before Modify"),
                });
            }
            _ => {}
        },
        ModLoadOrderDeltaOpKind::Remove => match (current_val, expected_base) {
            (None, _) => diagnostics.push(ModLoadOrderDeltaDiagnostic {
                severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                code: ModLoadOrderDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("mod entry missing before Remove operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(ModLoadOrderDeltaDiagnostic {
                    severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
                    code: ModLoadOrderDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: String::from("mod entry drifted from expected base before Remove"),
                });
            }
            _ => {}
        },
        _ => {}
    }
}

fn is_protected_disable_or_downgrade(base: &ModLoadOrderEntry, target: &ModLoadOrderEntry) -> bool {
    if base.pin_policy.is_core_base() {
        (base.enabled && !target.enabled) || !target.pin_policy.is_core_base()
    } else if base.pin_policy.is_protected() {
        !target.pin_policy.is_protected()
    } else {
        false
    }
}

fn check_protected_mod_mutation(
    mod_id: &ModId,
    op: ModLoadOrderDeltaOpKind,
    base: &ModLoadOrderEntry,
    target: Option<&ModLoadOrderEntry>,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> Result<bool, ModLoadOrderDeltaError> {
    if !base.pin_policy.is_protected() {
        return Ok(false);
    }
    match op {
        ModLoadOrderDeltaOpKind::Add => Ok(false),
        ModLoadOrderDeltaOpKind::Remove => {
            if !options.is_disable_or_remove_approved(mod_id) {
                return Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
                    mod_id: mod_id.as_str().to_owned(),
                    pin_policy: base.pin_policy,
                    op,
                    reason: String::from(
                        "pinned or core-base mod cannot be removed without explicit approval",
                    ),
                });
            }
            Ok(true)
        }
        ModLoadOrderDeltaOpKind::Modify => {
            let Some(next) = target else {
                return Ok(false);
            };
            let mut approved_used = false;
            if base.priority_slot != next.priority_slot {
                if !options.is_reorder_approved(mod_id) {
                    return Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
                        mod_id: mod_id.as_str().to_owned(),
                        pin_policy: base.pin_policy,
                        op,
                        reason: format!(
                            "pinned or core-base mod cannot be reordered from slot {} to {} without explicit approval",
                            base.priority_slot, next.priority_slot
                        ),
                    });
                }
                approved_used = true;
            }
            if is_protected_disable_or_downgrade(base, next) {
                if !options.is_disable_or_remove_approved(mod_id) {
                    return Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved {
                        mod_id: mod_id.as_str().to_owned(),
                        pin_policy: base.pin_policy,
                        op,
                        reason: String::from(
                            "core-base or pinned mod cannot be disabled or unpinned without explicit approval",
                        ),
                    });
                }
                approved_used = true;
            }
            Ok(approved_used)
        }
    }
}

fn simulate_and_verify_delta(
    current: &ModLoadOrderManifest,
    patch: &ModLoadOrderDeltaPatch,
    options: &ModLoadOrderDeltaPreflightOptions,
) -> Result<(ModLoadOrderManifest, ModLoadOrderDeltaVerificationReport), ModLoadOrderDeltaError> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.profile_id != patch.base_profile_id {
        return Err(ModLoadOrderDeltaError::BaseProfileIdMismatch {
            expected: patch.base_profile_id.clone(),
            actual: current.profile_id.clone(),
        });
    }
    if current.default_override_policy != patch.base_default_override_policy {
        return Err(ModLoadOrderDeltaError::BaseDefaultOverridePolicyMismatch {
            expected: patch.base_default_override_policy,
            actual: current.default_override_policy,
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(ModLoadOrderDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged = current.entries.clone();
    let mut approved_protected_mutations = 0_usize;

    for delta in &patch.mod_deltas {
        match delta.op {
            ModLoadOrderDeltaOpKind::Add => {
                if staged.contains_key(&delta.mod_id) {
                    return Err(ModLoadOrderDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod entry already exists before Add operation"),
                    });
                }
                let target = delta.target_entry.clone().ok_or_else(|| {
                    ModLoadOrderDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Add mod delta missing target_entry"),
                    }
                })?;
                staged.insert(delta.mod_id.clone(), target);
            }
            ModLoadOrderDeltaOpKind::Modify => {
                let existing = staged.get(&delta.mod_id).ok_or_else(|| {
                    ModLoadOrderDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod entry missing before Modify operation"),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    ModLoadOrderDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Modify mod delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(ModLoadOrderDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod entry drifted from expected base before Modify"),
                    });
                }
                let target = delta.target_entry.clone().ok_or_else(|| {
                    ModLoadOrderDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Modify mod delta missing target_entry"),
                    }
                })?;
                if check_protected_mod_mutation(
                    &delta.mod_id,
                    delta.op,
                    existing,
                    Some(&target),
                    options,
                )? {
                    approved_protected_mutations += 1;
                }
                staged.insert(delta.mod_id.clone(), target);
            }
            ModLoadOrderDeltaOpKind::Remove => {
                let existing = staged.get(&delta.mod_id).ok_or_else(|| {
                    ModLoadOrderDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod entry missing before Remove operation"),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    ModLoadOrderDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Remove mod delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(ModLoadOrderDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod entry drifted from expected base before Remove"),
                    });
                }
                if check_protected_mod_mutation(&delta.mod_id, delta.op, existing, None, options)? {
                    approved_protected_mutations += 1;
                }
                staged.remove(&delta.mod_id);
            }
        }
    }

    let next_manifest = ModLoadOrderManifest::builder()
        .with_profile_id(patch.target_profile_id.clone())
        .with_default_override_policy(patch.target_default_override_policy)
        .add_entries(staged.into_values())
        .build()?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(ModLoadOrderDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = ModLoadOrderDeltaVerificationReport {
        schema_version: MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        mod_ops_verified: patch.mod_deltas.len(),
        approved_protected_mutations,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<ModLoadOrderDeltaDiagnostic>,
    subject: &str,
    err: &ModLoadOrderDeltaError,
) {
    let code = match err {
        ModLoadOrderDeltaError::UnsupportedSchemaVersion { .. } => {
            ModLoadOrderDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        ModLoadOrderDeltaError::InvalidPatchVersion { .. } => {
            ModLoadOrderDeltaDiagnosticCode::InvalidPatchVersion
        }
        ModLoadOrderDeltaError::BaseManifestInvalid { .. } => {
            ModLoadOrderDeltaDiagnosticCode::BaseManifestInvalid
        }
        ModLoadOrderDeltaError::BaseProfileIdMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::BaseProfileIdMismatch
        }
        ModLoadOrderDeltaError::BaseDefaultOverridePolicyMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::BaseDefaultOverridePolicyMismatch
        }
        ModLoadOrderDeltaError::BaseDigestMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::BaseDigestMismatch
        }
        ModLoadOrderDeltaError::TargetDigestMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::TargetDigestMismatch
        }
        ModLoadOrderDeltaError::SelfDigestMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::SelfDigestMismatch
        }
        ModLoadOrderDeltaError::InvalidIdentifier { .. } => {
            ModLoadOrderDeltaDiagnosticCode::InvalidIdentifier
        }
        ModLoadOrderDeltaError::InvalidModId { .. } => {
            ModLoadOrderDeltaDiagnosticCode::InvalidModId
        }
        ModLoadOrderDeltaError::DuplicateModId { .. } => {
            ModLoadOrderDeltaDiagnosticCode::DuplicateModId
        }
        ModLoadOrderDeltaError::DuplicatePrioritySlot { .. } => {
            ModLoadOrderDeltaDiagnosticCode::DuplicatePrioritySlot
        }
        ModLoadOrderDeltaError::DependencyCycle { .. } => {
            ModLoadOrderDeltaDiagnosticCode::DependencyCycle
        }
        ModLoadOrderDeltaError::TopologicalOrderViolation { .. } => {
            ModLoadOrderDeltaDiagnosticCode::TopologicalOrderViolation
        }
        ModLoadOrderDeltaError::ProtectedModMutationUnapproved { .. } => {
            ModLoadOrderDeltaDiagnosticCode::ProtectedModMutationUnapproved
        }
        ModLoadOrderDeltaError::LimitExceeded { .. } => {
            ModLoadOrderDeltaDiagnosticCode::LimitExceeded
        }
        ModLoadOrderDeltaError::NonCanonicalOrder { .. } => {
            ModLoadOrderDeltaDiagnosticCode::NonCanonicalOrder
        }
        ModLoadOrderDeltaError::PreconditionDrift { .. } => {
            ModLoadOrderDeltaDiagnosticCode::PreconditionDrift
        }
        ModLoadOrderDeltaError::StatsMismatch { .. } => {
            ModLoadOrderDeltaDiagnosticCode::StatsMismatch
        }
        ModLoadOrderDeltaError::InvalidEntry { .. }
        | ModLoadOrderDeltaError::InvalidDeltaEntry { .. }
        | ModLoadOrderDeltaError::SizeLimitExceeded { .. }
        | ModLoadOrderDeltaError::Deserialize { .. } => {
            ModLoadOrderDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(ModLoadOrderDeltaDiagnostic {
        severity: ModLoadOrderDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_mod_id_strict(mod_id: &ModId) -> Result<(), ModLoadOrderDeltaError> {
    if !is_valid_mod_id(mod_id.as_str()) {
        return Err(ModLoadOrderDeltaError::InvalidModId {
            value: mod_id.as_str().to_owned(),
            reason: String::from("expected `[a-z0-9][a-z0-9._-]{1,63}`"),
        });
    }
    Ok(())
}

fn validate_manifest_baseline(
    manifest: &ModLoadOrderManifest,
    label: &str,
) -> Result<(), ModLoadOrderDeltaError> {
    if manifest.schema_version != MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION {
        return Err(ModLoadOrderDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, MOD_LOAD_ORDER_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(ModLoadOrderDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &ModLoadOrderManifest,
) -> Result<(), ModLoadOrderDeltaError> {
    validate_load_order_profile_id("profile_id", &manifest.profile_id)?;

    if manifest.entries.len() > MAX_ACTIVE_MODS {
        return Err(ModLoadOrderDeltaError::LimitExceeded {
            field: "entries",
            actual: manifest.entries.len(),
            max_allowed: MAX_ACTIVE_MODS,
        });
    }

    let mut slot_owners: BTreeMap<u32, &ModId> = BTreeMap::new();
    for (key, entry) in &manifest.entries {
        validate_mod_id_strict(key)?;
        entry.validate()?;
        if key != &entry.mod_id {
            return Err(ModLoadOrderDeltaError::InvalidEntry {
                mod_id: key.as_str().to_owned(),
                reason: format!(
                    "map key `{}` does not match entry.mod_id `{}`",
                    key.as_str(),
                    entry.mod_id.as_str()
                ),
            });
        }
        if let Some(first) = slot_owners.insert(entry.priority_slot, key) {
            return Err(ModLoadOrderDeltaError::DuplicatePrioritySlot {
                priority_slot: entry.priority_slot,
                first_mod_id: first.as_str().to_owned(),
                second_mod_id: key.as_str().to_owned(),
            });
        }
    }

    // 构造确定性有向先后图：边 u -> v 表示 u 必须在 v 之前加载。
    let mut adj: BTreeMap<&ModId, BTreeSet<&ModId>> = BTreeMap::new();
    let mut indegree: BTreeMap<&ModId, usize> = BTreeMap::new();
    for id in manifest.entries.keys() {
        adj.insert(id, BTreeSet::new());
        indegree.insert(id, 0);
    }

    for (id, entry) in &manifest.entries {
        for later in &entry.load_before {
            if let Some((later_key, _)) = manifest.entries.get_key_value(later)
                && adj.get_mut(id).is_some_and(|set| set.insert(later_key))
                && let Some(deg) = indegree.get_mut(later_key)
            {
                *deg += 1;
            }
        }
        for earlier in &entry.load_after {
            if let Some((earlier_key, _)) = manifest.entries.get_key_value(earlier)
                && adj.get_mut(earlier_key).is_some_and(|set| set.insert(id))
                && let Some(deg) = indegree.get_mut(id)
            {
                *deg += 1;
            }
        }
    }

    // Kahn 拓扑排序检测有向依赖环。
    let mut ready: BTreeSet<&ModId> = indegree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut visited = 0_usize;
    while let Some(u) = ready.pop_first() {
        visited += 1;
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                if let Some(deg) = indegree.get_mut(v) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(v);
                    }
                }
            }
        }
    }
    if visited != manifest.entries.len() {
        let cycle_mods: Vec<String> = indegree
            .into_iter()
            .filter(|&(_, deg)| deg > 0)
            .map(|(id, _)| id.as_str().to_owned())
            .collect();
        return Err(ModLoadOrderDeltaError::DependencyCycle { cycle_mods });
    }

    // 校验所有有效先后约束边与当前 priority_slot 拓扑一致。
    for (&earlier, later_set) in &adj {
        let earlier_slot = manifest.entries[earlier].priority_slot;
        for &later in later_set {
            let later_slot = manifest.entries[later].priority_slot;
            if earlier_slot >= later_slot {
                return Err(ModLoadOrderDeltaError::TopologicalOrderViolation {
                    earlier_mod: earlier.as_str().to_owned(),
                    later_mod: later.as_str().to_owned(),
                    earlier_slot,
                    later_slot,
                });
            }
        }
    }

    Ok(())
}

fn validate_entry_delta_structure(
    delta: &ModLoadOrderEntryDelta,
) -> Result<(), ModLoadOrderDeltaError> {
    match delta.op {
        ModLoadOrderDeltaOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(ModLoadOrderDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Add mod delta must have base_entry=None and target_entry=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_entry {
                validate_entry_key(target, &delta.mod_id)?;
            }
        }
        ModLoadOrderDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(ModLoadOrderDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Modify mod delta must include both base_entry and target_entry",
                    ),
                });
            };
            validate_entry_key(base, &delta.mod_id)?;
            validate_entry_key(target, &delta.mod_id)?;
            if base == target {
                return Err(ModLoadOrderDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Modify mod delta base_entry and target_entry must differ",
                    ),
                });
            }
        }
        ModLoadOrderDeltaOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(ModLoadOrderDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Remove mod delta must have base_entry=Some and target_entry=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_entry {
                validate_entry_key(base, &delta.mod_id)?;
            }
        }
    }
    Ok(())
}

fn validate_entry_key(
    entry: &ModLoadOrderEntry,
    expected_mod_id: &ModId,
) -> Result<(), ModLoadOrderDeltaError> {
    if &entry.mod_id != expected_mod_id {
        return Err(ModLoadOrderDeltaError::InvalidDeltaEntry {
            subject: expected_mod_id.as_str().to_owned(),
            reason: format!(
                "entry mod_id `{}` mismatches delta key `{}`",
                entry.mod_id.as_str(),
                expected_mod_id.as_str()
            ),
        });
    }
    entry.validate()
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

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn check_payload_size(raw: &str) -> Result<(), ModLoadOrderDeltaError> {
    if raw.len() > MAX_MOD_LOAD_ORDER_DELTA_BYTES {
        return Err(ModLoadOrderDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_LOAD_ORDER_DELTA_BYTES,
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

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_mod_id_set(out: &mut Vec<u8>, items: &BTreeSet<ModId>) {
    encode_len(out, items.len());
    for item in items {
        encode_str(out, item.as_str());
    }
}

fn encode_entry(out: &mut Vec<u8>, entry: &ModLoadOrderEntry) {
    encode_str(out, entry.mod_id.as_str());
    encode_u32(out, entry.priority_slot);
    out.push(u8::from(entry.enabled));
    out.push(entry.pin_policy.discriminant());
    out.push(entry.override_policy.discriminant());
    encode_mod_id_set(out, &entry.load_before);
    encode_mod_id_set(out, &entry.load_after);
    encode_str(out, &entry.notes);
}

fn encode_opt_entry(out: &mut Vec<u8>, entry: Option<&ModLoadOrderEntry>) {
    match entry {
        Some(v) => {
            out.push(1);
            encode_entry(out, v);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &ModLoadOrderDeltaStats) {
    encode_len(out, stats.mods_added);
    encode_len(out, stats.mods_modified);
    encode_len(out, stats.mods_removed);
    encode_len(out, stats.mods_unchanged);
    encode_len(out, stats.slots_reordered);
    encode_len(out, stats.enabled_toggled);
    encode_len(out, stats.protected_mods_reordered);
    encode_len(out, stats.protected_mods_disabled_or_removed);
    out.push(u8::from(stats.profile_id_changed));
    out.push(u8::from(stats.default_override_policy_changed));
    encode_len(out, stats.base_enabled_mods);
    encode_len(out, stats.target_enabled_mods);
    encode_i64(out, stats.net_enabled_delta);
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

    fn write_i64(&mut self, value: i64) {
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

fn write_mod_id_set_json(writer: &mut JsonWriter<'_>, items: &BTreeSet<ModId>) {
    writer.begin_array();
    for (idx, item) in items.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item.as_str());
    }
    writer.end_array(items.is_empty());
}

fn write_entry_json(writer: &mut JsonWriter<'_>, entry: &ModLoadOrderEntry) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(entry.mod_id.as_str());
    writer.field("priority_slot", false);
    writer.write_u32(entry.priority_slot);
    writer.field("enabled", false);
    writer.write_bool(entry.enabled);
    writer.field("pin_policy", false);
    writer.write_str(entry.pin_policy.as_str());
    writer.field("override_policy", false);
    writer.write_str(entry.override_policy.as_str());
    writer.field("load_before", false);
    write_mod_id_set_json(writer, &entry.load_before);
    writer.field("load_after", false);
    write_mod_id_set_json(writer, &entry.load_after);
    writer.field("notes", false);
    writer.write_str(&entry.notes);
    writer.end_object(false);
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &ModLoadOrderManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("profile_id", false);
    writer.write_str(&manifest.profile_id);
    writer.field("default_override_policy", false);
    writer.write_str(manifest.default_override_policy.as_str());

    writer.field("entries", false);
    writer.begin_object();
    for (idx, (key, entry)) in manifest.entries.iter().enumerate() {
        writer.field(key.as_str(), idx == 0);
        write_entry_json(writer, entry);
    }
    writer.end_object(manifest.entries.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModLoadOrderDeltaStats) {
    writer.begin_object();
    writer.field("mods_added", true);
    writer.write_usize(stats.mods_added);
    writer.field("mods_modified", false);
    writer.write_usize(stats.mods_modified);
    writer.field("mods_removed", false);
    writer.write_usize(stats.mods_removed);
    writer.field("mods_unchanged", false);
    writer.write_usize(stats.mods_unchanged);
    writer.field("slots_reordered", false);
    writer.write_usize(stats.slots_reordered);
    writer.field("enabled_toggled", false);
    writer.write_usize(stats.enabled_toggled);
    writer.field("protected_mods_reordered", false);
    writer.write_usize(stats.protected_mods_reordered);
    writer.field("protected_mods_disabled_or_removed", false);
    writer.write_usize(stats.protected_mods_disabled_or_removed);
    writer.field("profile_id_changed", false);
    writer.write_bool(stats.profile_id_changed);
    writer.field("default_override_policy_changed", false);
    writer.write_bool(stats.default_override_policy_changed);
    writer.field("base_enabled_mods", false);
    writer.write_usize(stats.base_enabled_mods);
    writer.field("target_enabled_mods", false);
    writer.write_usize(stats.target_enabled_mods);
    writer.field("net_enabled_delta", false);
    writer.write_i64(stats.net_enabled_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &ModLoadOrderDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_profile_id", false);
    writer.write_str(&patch.base_profile_id);
    writer.field("target_profile_id", false);
    writer.write_str(&patch.target_profile_id);
    writer.field("base_default_override_policy", false);
    writer.write_str(patch.base_default_override_policy.as_str());
    writer.field("target_default_override_policy", false);
    writer.write_str(patch.target_default_override_policy.as_str());
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("mod_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.mod_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("mod_id", true);
        writer.write_str(delta.mod_id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.mod_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModLoadOrderDeltaVerificationReport,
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
    writer.field("mod_ops_verified", false);
    writer.write_usize(report.mod_ops_verified);
    writer.field("approved_protected_mutations", false);
    writer.write_usize(report.approved_protected_mutations);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &ModLoadOrderDeltaRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_manifest_digest_blake3);
    writer.field("post_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_manifest_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

fn write_diagnostic_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModLoadOrderDeltaDiagnosticReport,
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
            let value = self.parse_value()?;
            items.push(value);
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

fn expect_i64(value: &JsonValue, field: &str) -> Result<i64, String> {
    match value {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("invalid i64 for `{field}`")),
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

fn decode_mod_id_set_json(value: &JsonValue, field: &str) -> Result<BTreeSet<ModId>, String> {
    let arr = expect_array(value, field)?;
    let mut out = BTreeSet::new();
    for item in arr {
        let id = ModId::parse(expect_str(item, field)?)?;
        if !out.insert(id.clone()) {
            return Err(format!("duplicate mod_id `{}` in `{field}`", id.as_str()));
        }
    }
    Ok(out)
}

fn decode_entry_json(value: &JsonValue) -> Result<ModLoadOrderEntry, String> {
    let obj = expect_object(value, "ModLoadOrderEntry")?;
    check_allowed_fields(
        obj,
        &[
            "mod_id",
            "priority_slot",
            "enabled",
            "pin_policy",
            "override_policy",
            "load_before",
            "load_after",
            "notes",
        ],
        "ModLoadOrderEntry",
    )?;
    Ok(ModLoadOrderEntry {
        mod_id: ModId::parse(expect_str(
            req_field(obj, "mod_id", "ModLoadOrderEntry")?,
            "mod_id",
        )?)?,
        priority_slot: expect_u32(
            req_field(obj, "priority_slot", "ModLoadOrderEntry")?,
            "priority_slot",
        )?,
        enabled: expect_bool(req_field(obj, "enabled", "ModLoadOrderEntry")?, "enabled")?,
        pin_policy: ModLoadOrderPinPolicy::parse_str(expect_str(
            req_field(obj, "pin_policy", "ModLoadOrderEntry")?,
            "pin_policy",
        )?)?,
        override_policy: ModOverrideConflictPolicy::parse_str(expect_str(
            req_field(obj, "override_policy", "ModLoadOrderEntry")?,
            "override_policy",
        )?)?,
        load_before: decode_mod_id_set_json(
            req_field(obj, "load_before", "ModLoadOrderEntry")?,
            "load_before",
        )?,
        load_after: decode_mod_id_set_json(
            req_field(obj, "load_after", "ModLoadOrderEntry")?,
            "load_after",
        )?,
        notes: expect_str(req_field(obj, "notes", "ModLoadOrderEntry")?, "notes")?.to_owned(),
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<ModLoadOrderManifest, String> {
    let obj = expect_object(value, "ModLoadOrderManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "profile_id",
            "default_override_policy",
            "entries",
            "manifest_digest_blake3",
        ],
        "ModLoadOrderManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModLoadOrderManifest")?,
        "schema_version",
    )?;
    let profile_id = expect_str(
        req_field(obj, "profile_id", "ModLoadOrderManifest")?,
        "profile_id",
    )?
    .to_owned();
    let default_override_policy = ModOverrideConflictPolicy::parse_str(expect_str(
        req_field(obj, "default_override_policy", "ModLoadOrderManifest")?,
        "default_override_policy",
    )?)?;
    let entries_obj = expect_object(
        req_field(obj, "entries", "ModLoadOrderManifest")?,
        "entries",
    )?;
    let mut entries = BTreeMap::new();
    for (k, v) in entries_obj {
        let id = ModId::parse(k.as_str())?;
        entries.insert(id, decode_entry_json(v)?);
    }
    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "ModLoadOrderManifest")?,
        "manifest_digest_blake3",
    )?;

    Ok(ModLoadOrderManifest {
        schema_version,
        profile_id,
        default_override_policy,
        entries,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModLoadOrderDeltaStats, String> {
    let obj = expect_object(value, "ModLoadOrderDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "mods_added",
            "mods_modified",
            "mods_removed",
            "mods_unchanged",
            "slots_reordered",
            "enabled_toggled",
            "protected_mods_reordered",
            "protected_mods_disabled_or_removed",
            "profile_id_changed",
            "default_override_policy_changed",
            "base_enabled_mods",
            "target_enabled_mods",
            "net_enabled_delta",
        ],
        "ModLoadOrderDeltaStats",
    )?;
    Ok(ModLoadOrderDeltaStats {
        mods_added: expect_usize(
            req_field(obj, "mods_added", "ModLoadOrderDeltaStats")?,
            "mods_added",
        )?,
        mods_modified: expect_usize(
            req_field(obj, "mods_modified", "ModLoadOrderDeltaStats")?,
            "mods_modified",
        )?,
        mods_removed: expect_usize(
            req_field(obj, "mods_removed", "ModLoadOrderDeltaStats")?,
            "mods_removed",
        )?,
        mods_unchanged: expect_usize(
            req_field(obj, "mods_unchanged", "ModLoadOrderDeltaStats")?,
            "mods_unchanged",
        )?,
        slots_reordered: expect_usize(
            req_field(obj, "slots_reordered", "ModLoadOrderDeltaStats")?,
            "slots_reordered",
        )?,
        enabled_toggled: expect_usize(
            req_field(obj, "enabled_toggled", "ModLoadOrderDeltaStats")?,
            "enabled_toggled",
        )?,
        protected_mods_reordered: expect_usize(
            req_field(obj, "protected_mods_reordered", "ModLoadOrderDeltaStats")?,
            "protected_mods_reordered",
        )?,
        protected_mods_disabled_or_removed: expect_usize(
            req_field(
                obj,
                "protected_mods_disabled_or_removed",
                "ModLoadOrderDeltaStats",
            )?,
            "protected_mods_disabled_or_removed",
        )?,
        profile_id_changed: expect_bool(
            req_field(obj, "profile_id_changed", "ModLoadOrderDeltaStats")?,
            "profile_id_changed",
        )?,
        default_override_policy_changed: expect_bool(
            req_field(
                obj,
                "default_override_policy_changed",
                "ModLoadOrderDeltaStats",
            )?,
            "default_override_policy_changed",
        )?,
        base_enabled_mods: expect_usize(
            req_field(obj, "base_enabled_mods", "ModLoadOrderDeltaStats")?,
            "base_enabled_mods",
        )?,
        target_enabled_mods: expect_usize(
            req_field(obj, "target_enabled_mods", "ModLoadOrderDeltaStats")?,
            "target_enabled_mods",
        )?,
        net_enabled_delta: expect_i64(
            req_field(obj, "net_enabled_delta", "ModLoadOrderDeltaStats")?,
            "net_enabled_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModLoadOrderDeltaPatch, String> {
    let obj = expect_object(value, "ModLoadOrderDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_profile_id",
            "target_profile_id",
            "base_default_override_policy",
            "target_default_override_policy",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "mod_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "ModLoadOrderDeltaPatch",
    )?;

    let raw_deltas = expect_array(
        req_field(obj, "mod_deltas", "ModLoadOrderDeltaPatch")?,
        "mod_deltas",
    )?;
    let mut mod_deltas = Vec::with_capacity(raw_deltas.len());
    for item in raw_deltas {
        let d_obj = expect_object(item, "ModLoadOrderEntryDelta")?;
        check_allowed_fields(
            d_obj,
            &["mod_id", "op", "base_entry", "target_entry"],
            "ModLoadOrderEntryDelta",
        )?;
        let base_entry = match req_field(d_obj, "base_entry", "ModLoadOrderEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_entry_json(v)?),
        };
        let target_entry = match req_field(d_obj, "target_entry", "ModLoadOrderEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_entry_json(v)?),
        };
        mod_deltas.push(ModLoadOrderEntryDelta {
            mod_id: ModId::parse(expect_str(
                req_field(d_obj, "mod_id", "ModLoadOrderEntryDelta")?,
                "mod_id",
            )?)?,
            op: ModLoadOrderDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "ModLoadOrderEntryDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    Ok(ModLoadOrderDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModLoadOrderDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "ModLoadOrderDeltaPatch")?,
            "logical_patch_version",
        )?,
        base_profile_id: expect_str(
            req_field(obj, "base_profile_id", "ModLoadOrderDeltaPatch")?,
            "base_profile_id",
        )?
        .to_owned(),
        target_profile_id: expect_str(
            req_field(obj, "target_profile_id", "ModLoadOrderDeltaPatch")?,
            "target_profile_id",
        )?
        .to_owned(),
        base_default_override_policy: ModOverrideConflictPolicy::parse_str(expect_str(
            req_field(
                obj,
                "base_default_override_policy",
                "ModLoadOrderDeltaPatch",
            )?,
            "base_default_override_policy",
        )?)?,
        target_default_override_policy: ModOverrideConflictPolicy::parse_str(expect_str(
            req_field(
                obj,
                "target_default_override_policy",
                "ModLoadOrderDeltaPatch",
            )?,
            "target_default_override_policy",
        )?)?,
        base_manifest_digest_blake3: expect_hash32(
            req_field(obj, "base_manifest_digest_blake3", "ModLoadOrderDeltaPatch")?,
            "base_manifest_digest_blake3",
        )?,
        target_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_manifest_digest_blake3",
                "ModLoadOrderDeltaPatch",
            )?,
            "target_manifest_digest_blake3",
        )?,
        mod_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "ModLoadOrderDeltaPatch")?)?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "ModLoadOrderDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<ModLoadOrderDeltaRollbackPlan, String> {
    let obj = expect_object(value, "ModLoadOrderDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_manifest_digest_blake3",
            "post_apply_manifest_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "ModLoadOrderDeltaRollbackPlan",
    )?;
    Ok(ModLoadOrderDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModLoadOrderDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModLoadOrderDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "ModLoadOrderDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "ModLoadOrderDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "ModLoadOrderDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "ModLoadOrderDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "ModLoadOrderDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn entry(
        id: &str,
        slot: u32,
        enabled: bool,
        pin: ModLoadOrderPinPolicy,
        override_policy: ModOverrideConflictPolicy,
        before: &[&str],
        after: &[&str],
    ) -> ModLoadOrderEntry {
        ModLoadOrderEntry::new(
            mod_id(id),
            slot,
            enabled,
            pin,
            override_policy,
            before.iter().map(|s| mod_id(s)),
            after.iter().map(|s| mod_id(s)),
            "unit test entry",
        )
        .expect("valid entry")
    }

    #[test]
    fn unit_cycle_topology_duplicate_slot_and_profile_id_validation() {
        assert!(validate_load_order_profile_id("profile_id", "campaign.main_01").is_ok());
        assert!(validate_load_order_profile_id("profile_id", "x").is_err());
        assert!(validate_load_order_profile_id("profile_id", "BadUpper").is_err());

        // 自引用拦截
        assert!(matches!(
            ModLoadOrderEntry::new(
                mod_id("core.base"),
                10,
                true,
                ModLoadOrderPinPolicy::CoreBaseLocked,
                ModOverrideConflictPolicy::FirstWins,
                [mod_id("core.base")],
                [],
                "self loop",
            ),
            Err(ModLoadOrderDeltaError::DependencyCycle { .. })
        ));

        // 重复优先级槽位拦截
        let dup_slot = ModLoadOrderManifest::builder()
            .with_profile_id("dup-slot")
            .add_entry(entry(
                "core.base",
                10,
                true,
                ModLoadOrderPinPolicy::CoreBaseLocked,
                ModOverrideConflictPolicy::FirstWins,
                &[],
                &[],
            ))
            .add_entry(entry(
                "mod.alpha",
                10,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                &[],
                &[],
            ))
            .build();
        assert!(matches!(
            dup_slot,
            Err(ModLoadOrderDeltaError::DuplicatePrioritySlot {
                priority_slot: 10,
                ..
            })
        ));

        // 依赖环拦截（A before B, B before A）
        let cycle = ModLoadOrderManifest::builder()
            .with_profile_id("cycle-test")
            .add_entry(entry(
                "mod.alpha",
                10,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                &["mod.beta"],
                &[],
            ))
            .add_entry(entry(
                "mod.beta",
                20,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                &["mod.alpha"],
                &[],
            ))
            .build();
        assert!(matches!(
            cycle,
            Err(ModLoadOrderDeltaError::DependencyCycle { .. })
        ));

        // 拓扑顺序违约拦截（mod.alpha 声明 after mod.beta，但槽位更小）
        let topo_bad = ModLoadOrderManifest::builder()
            .with_profile_id("topo-bad")
            .add_entry(entry(
                "mod.alpha",
                10,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                &[],
                &["mod.beta"],
            ))
            .add_entry(entry(
                "mod.beta",
                20,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                &[],
                &[],
            ))
            .build();
        assert!(matches!(
            topo_bad,
            Err(ModLoadOrderDeltaError::TopologicalOrderViolation { .. })
        ));
    }

    #[test]
    fn unit_protected_core_base_guard_and_rollback_lifecycle() {
        let base = ModLoadOrderManifest::builder()
            .with_profile_id("profile-v1")
            .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
            .add_entry(entry(
                "core.engine",
                10,
                true,
                ModLoadOrderPinPolicy::CoreBaseLocked,
                ModOverrideConflictPolicy::FirstWins,
                &["mod.combat"],
                &[],
            ))
            .add_entry(entry(
                "mod.combat",
                20,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::MergePreferHigher,
                &[],
                &["core.engine"],
            ))
            .build()
            .expect("base");

        let target = ModLoadOrderManifest::builder()
            .with_profile_id("profile-v2")
            .with_default_override_policy(ModOverrideConflictPolicy::MergePreferHigher)
            .add_entry(entry(
                "core.engine",
                15,
                false,
                ModLoadOrderPinPolicy::CoreBaseLocked,
                ModOverrideConflictPolicy::FirstWins,
                &["mod.combat"],
                &[],
            ))
            .add_entry(entry(
                "mod.combat",
                30,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::MergePreferHigher,
                &[],
                &["core.engine"],
            ))
            .build()
            .expect("target");

        let patch = plan_mod_load_order_delta(&base, &target, 1).expect("plan");
        assert_eq!(patch.stats.protected_mods_reordered, 1);
        assert_eq!(patch.stats.protected_mods_disabled_or_removed, 1);

        // 默认门禁拦截未审批核心基座重排/禁用且零副作用
        let mut working = base.clone();
        assert!(matches!(
            apply_mod_load_order_delta(&mut working, &patch),
            Err(ModLoadOrderDeltaError::ProtectedModMutationUnapproved { .. })
        ));
        assert_eq!(working, base);

        // 审批白名单放行后原子应用并支持单步逆向回滚
        let opts = ModLoadOrderDeltaPreflightOptions::with_approved_protected_mods([mod_id(
            "core.engine",
        )]);
        let outcome =
            apply_mod_load_order_delta_with_options(&mut working, &patch, &opts).expect("apply");
        assert_eq!(working, target);
        assert_eq!(outcome.verification.approved_protected_mutations, 1);
        assert!(outcome.rollback.verify_self_digest());

        let rb_report =
            apply_mod_load_order_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
        assert_eq!(working, base);
        assert!(rb_report.verify_self_digest());
    }
}

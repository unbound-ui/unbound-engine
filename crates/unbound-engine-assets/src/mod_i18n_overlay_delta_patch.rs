//! Mod 本地化覆写层增量补丁与安全合并校验引擎（Spec #297 / Spec #293）。
//!
//! 本模块直接配对 [`crate::mod_i18n_overlay`]（[`ModI18nOverlay`]、[`ModId`]、BCP-47 语言标签
//! 规范化与命名占位符提取），提供确定性、零浮点、零墙钟、零新增依赖的增量补丁规划、离线预检、
//! 结构化诊断、原子应用与单步逆向回滚能力：
//! - **强类型确定性模型**：全程 `BTreeMap`/`BTreeSet`、零浮点、零墙钟（仅 `logical_patch_version >= 1`），
//!   覆盖 Mod 层优先级、BCP-47 语言覆写条目、命名空间/键名锁定保护策略与受保护基线键防篡改策略；
//! - **确定性增量补丁规划**：[`plan_mod_i18n_overlay_delta`] 由基线与目标覆写层清单推导严格升序、
//!   跨输入顺序逐字节一致的 [`ModI18nOverlayDeltaPatch`]；
//! - **载荷与信封域分离 BLAKE3 自摘要**：载荷摘要与信封摘要采用独立域分离前缀，拦截任何位级篡改；
//! - **离线预检与结构化诊断**：[`diagnose_mod_i18n_overlay_delta`] 与
//!   [`verify_mod_i18n_overlay_delta`] 检测基线摘要失配、自摘要篡改、非法 BCP-47 语言标签或空键名、
//!   重复操作、未知删除目标、受保护/锁定命名空间或键名越权覆写及占位符契约破坏，失败时零副作用；
//! - **原子应用与单步逆向回滚**：[`apply_mod_i18n_overlay_delta`] 与
//!   [`apply_mod_i18n_overlay_delta_rollback`] 保证 `apply` + `rollback` 严格可逆还原至原始基线；
//! - **规范 LF RON / JSON 严格往返与缓冲复用**：拒绝未知字段与 JSON 重复键，提供
//!   `*_into(&mut String)` 缓冲复用导出接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, MAX_I18N_KEY_LEN, MAX_I18N_LOCALE_LEN, ModI18nOverlay,
    extract_named_placeholders, normalize_locale_tag, validate_i18n_key,
};
use crate::mod_manifest::ModId;

/// Mod 本地化覆写层增量补丁引擎当前支持的模式版本号。
pub const MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_MOD_I18N_OVERLAY_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// Mod 本地化覆写层清单 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-manifest:v1\0";

/// Mod 本地化覆写层增量补丁载荷 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-delta-payload:v1\0";

/// Mod 本地化覆写层增量补丁信封 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-delta-patch:v1\0";

/// 离线预检验证报告 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-delta-verification:v1\0";

/// 单步逆向回滚计划 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-delta-rollback:v1\0";

/// 结构化诊断报告 BLAKE3 域分离前缀。
pub const MOD_I18N_OVERLAY_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-i18n-overlay-delta-diagnostic:v1\0";

const MANIFEST_ID_MIN_LEN: usize = 2;
const MANIFEST_ID_MAX_LEN: usize = 64;
const MAX_NAMESPACE_LEN: usize = 128;
const MAX_TRANSLATION_LEN: usize = 4096;
const MAX_PLACEHOLDER_NAME_LEN: usize = 64;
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

/// Mod 本地化覆写层增量补丁与安全合并校验引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaError {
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
    /// 清单标识符或命名空间标识符格式非法。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// `ModId` 非法。
    InvalidModId { mod_id: String },
    /// BCP-47 语种标签非法或未规范化。
    InvalidLocale { locale: String, reason: String },
    /// 本地化键名非法或为空。
    InvalidKey { key: String, reason: String },
    /// 译文内容非法（为空、未裁剪或包含非法控制字符）。
    InvalidTranslation {
        mod_id: String,
        locale: String,
        key: String,
        reason: String,
    },
    /// 译文包含格式错误的占位符语法。
    MalformedPlaceholder {
        mod_id: String,
        locale: String,
        key: String,
        reason: String,
    },
    /// 译文破坏受保护基线键的命名占位符契约。
    PlaceholderContractViolation {
        mod_id: String,
        locale: String,
        key: String,
        expected: BTreeSet<String>,
        actual: BTreeSet<String>,
    },
    /// 未经审批覆写、新增或删除锁定命名空间或锁定键下的条目。
    LockedOverrideUnapproved {
        mod_id: String,
        locale: String,
        key: String,
        reason: String,
    },
    /// 未经审批放宽或移除锁定命名空间、锁定键或受保护基线键防篡改策略。
    ProtectedPolicyRelaxationUnapproved {
        scope: ModI18nProtectionScope,
        target: String,
        reason: String,
    },
    /// 基线覆写层清单自身校验失败。
    BaseManifestInvalid { reason: String },
    /// 基线 `manifest_id` 与补丁期望不符。
    BaseManifestIdMismatch { expected: String, actual: String },
    /// 基线 `default_locale` 与补丁期望不符。
    BaseDefaultLocaleMismatch { expected: String, actual: String },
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
    /// 载荷域分离摘要被篡改。
    PayloadDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 清单、补丁信封或回滚计划的域分离自摘要被篡改。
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

impl fmt::Display for ModI18nOverlayDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod i18n overlay delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod i18n overlay delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize mod i18n overlay delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::InvalidModId { mod_id } => {
                write!(f, "invalid mod id `{mod_id}` in mod i18n overlay delta")
            }
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid BCP-47 locale `{locale}`: {reason}")
            }
            Self::InvalidKey { key, reason } => {
                write!(f, "invalid i18n key `{key}`: {reason}")
            }
            Self::InvalidTranslation {
                mod_id,
                locale,
                key,
                reason,
            } => write!(
                f,
                "invalid translation for mod `{mod_id}` `{locale}`/`{key}`: {reason}"
            ),
            Self::MalformedPlaceholder {
                mod_id,
                locale,
                key,
                reason,
            } => write!(
                f,
                "malformed placeholder in mod `{mod_id}` `{locale}`/`{key}`: {reason}"
            ),
            Self::PlaceholderContractViolation {
                mod_id,
                locale,
                key,
                expected,
                actual,
            } => write!(
                f,
                "placeholder contract violation in mod `{mod_id}` `{locale}`/`{key}`: expected {expected:?}, got {actual:?}"
            ),
            Self::LockedOverrideUnapproved {
                mod_id,
                locale,
                key,
                reason,
            } => write!(
                f,
                "unapproved override on locked target by mod `{mod_id}` `{locale}`/`{key}`: {reason}"
            ),
            Self::ProtectedPolicyRelaxationUnapproved {
                scope,
                target,
                reason,
            } => write!(
                f,
                "unapproved protection policy relaxation on `{}` `{target}`: {reason}",
                scope.as_str()
            ),
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base mod i18n overlay manifest is invalid: {reason}")
            }
            Self::BaseManifestIdMismatch { expected, actual } => write!(
                f,
                "base manifest_id mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDefaultLocaleMismatch { expected, actual } => write!(
                f,
                "base default_locale mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base mod i18n overlay manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target mod i18n overlay manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PayloadDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "mod i18n overlay delta payload digest mismatch: expected {expected_hex}, computed {actual_hex}"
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
                write!(
                    f,
                    "non-canonical mod i18n overlay delta ordering: {message}"
                )
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "mod i18n overlay delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for ModI18nOverlayDeltaError {}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayDeltaOpKind {
    /// 新增条目或策略。
    Add,
    /// 修改已有条目或策略。
    Modify,
    /// 删除已有条目或策略。
    Remove,
}

impl ModI18nOverlayDeltaOpKind {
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
            other => Err(format!("unknown ModI18nOverlayDeltaOpKind `{other}`")),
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

/// 本地化保护策略作用域类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nProtectionScope {
    /// 锁定命名空间前缀（例如 `system.`、`legal.`）。
    LockedNamespace,
    /// 锁定单个精确键名（例如 `legal.eula`）。
    LockedKey,
    /// 受保护基线键（含必选命名占位符契约集合）。
    ProtectedBaseKey,
}

impl ModI18nProtectionScope {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockedNamespace => "locked_namespace",
            Self::LockedKey => "locked_key",
            Self::ProtectedBaseKey => "protected_base_key",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "locked_namespace" => Ok(Self::LockedNamespace),
            "locked_key" => Ok(Self::LockedKey),
            "protected_base_key" => Ok(Self::ProtectedBaseKey),
            other => Err(format!("unknown ModI18nProtectionScope `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::LockedNamespace => 1,
            Self::LockedKey => 2,
            Self::ProtectedBaseKey => 3,
        }
    }
}

/// 离线诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModI18nOverlayDeltaDiagnosticSeverity {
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
pub enum ModI18nOverlayDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    InvalidIdentifier,
    InvalidModId,
    InvalidLocale,
    InvalidKey,
    InvalidTranslation,
    MalformedPlaceholder,
    PlaceholderContractViolation,
    LockedOverrideUnapproved,
    ProtectedPolicyRelaxationUnapproved,
    BaseManifestInvalid,
    BaseManifestIdMismatch,
    BaseDefaultLocaleMismatch,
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

impl ModI18nOverlayDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::InvalidModId => "InvalidModId",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidKey => "InvalidKey",
            Self::InvalidTranslation => "InvalidTranslation",
            Self::MalformedPlaceholder => "MalformedPlaceholder",
            Self::PlaceholderContractViolation => "PlaceholderContractViolation",
            Self::LockedOverrideUnapproved => "LockedOverrideUnapproved",
            Self::ProtectedPolicyRelaxationUnapproved => "ProtectedPolicyRelaxationUnapproved",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseManifestIdMismatch => "BaseManifestIdMismatch",
            Self::BaseDefaultLocaleMismatch => "BaseDefaultLocaleMismatch",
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
            Self::InvalidIdentifier => 3,
            Self::InvalidModId => 4,
            Self::InvalidLocale => 5,
            Self::InvalidKey => 6,
            Self::InvalidTranslation => 7,
            Self::MalformedPlaceholder => 8,
            Self::PlaceholderContractViolation => 9,
            Self::LockedOverrideUnapproved => 10,
            Self::ProtectedPolicyRelaxationUnapproved => 11,
            Self::BaseManifestInvalid => 12,
            Self::BaseManifestIdMismatch => 13,
            Self::BaseDefaultLocaleMismatch => 14,
            Self::BaseDigestMismatch => 15,
            Self::TargetDigestMismatch => 16,
            Self::PayloadDigestMismatch => 17,
            Self::SelfDigestMismatch => 18,
            Self::DuplicateOperation => 19,
            Self::UnknownTarget => 20,
            Self::PreconditionDrift => 21,
            Self::NonCanonicalOrder => 22,
            Self::InvalidDeltaEntry => 23,
            Self::StatsMismatch => 24,
        }
    }
}

/// 单个 Mod 的规范化本地化覆写层（与 [`ModI18nOverlay`] 一一对应）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayLayer {
    pub mod_id: ModId,
    pub priority: i32,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
}

impl ModI18nOverlayLayer {
    /// 创建指定 `mod_id` 与优先级的空覆写层。
    pub fn new(mod_id: ModId, priority: i32) -> Result<Self, ModI18nOverlayDeltaError> {
        if !mod_id.is_valid() {
            return Err(ModI18nOverlayDeltaError::InvalidModId {
                mod_id: mod_id.as_str().to_owned(),
            });
        }
        Ok(Self {
            mod_id,
            priority,
            locales: BTreeMap::new(),
        })
    }

    /// 从 [`ModI18nOverlay`] 规范化构造覆写层（规范化 BCP-47 语种标签、校验键名与译文）。
    pub fn from_overlay(overlay: &ModI18nOverlay) -> Result<Self, ModI18nOverlayDeltaError> {
        if !overlay.mod_id.is_valid() {
            return Err(ModI18nOverlayDeltaError::InvalidModId {
                mod_id: overlay.mod_id.as_str().to_owned(),
            });
        }
        let mut locales: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (raw_locale, key_map) in &overlay.locales {
            let locale = normalize_overlay_locale(raw_locale)?;
            let target_map = locales.entry(locale.clone()).or_default();
            for (key, raw_val) in key_map {
                validate_overlay_key(key)?;
                let value = normalize_trimmed(raw_val);
                validate_translation_value(overlay.mod_id.as_str(), &locale, key, &value)?;
                target_map.insert(key.clone(), value);
            }
        }
        Ok(Self {
            mod_id: overlay.mod_id.clone(),
            priority: overlay.priority,
            locales,
        })
    }

    /// 转换为 [`ModI18nOverlay`]，可直接传入 [`crate::mod_i18n_overlay::merge_mod_i18n_overlays`]。
    #[must_use]
    pub fn to_overlay(&self) -> ModI18nOverlay {
        ModI18nOverlay {
            mod_id: self.mod_id.clone(),
            priority: self.priority,
            locales: self.locales.clone(),
        }
    }

    /// 插入单条规范化语种覆写条目。
    pub fn insert_entry(
        &mut self,
        locale: &str,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), ModI18nOverlayDeltaError> {
        let canonical_locale = normalize_overlay_locale(locale)?;
        let key = key.into();
        validate_overlay_key(&key)?;
        let value = normalize_trimmed(&value.into());
        validate_translation_value(self.mod_id.as_str(), &canonical_locale, &key, &value)?;
        self.locales
            .entry(canonical_locale)
            .or_default()
            .insert(key, value);
        Ok(())
    }

    /// 统计该 Mod 层中的本地化覆写条目总数。
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.locales.values().map(BTreeMap::len).sum()
    }
}

/// Mod 本地化覆写层确定性清单（含多 Mod 层、命名空间/键名锁定与受保护基线键防篡改策略）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayManifest {
    pub schema_version: u32,
    pub manifest_id: String,
    pub default_locale: String,
    pub mod_layers: BTreeMap<ModId, ModI18nOverlayLayer>,
    pub locked_namespaces: BTreeSet<String>,
    pub locked_keys: BTreeSet<String>,
    pub protected_base_keys: BTreeMap<String, BTreeSet<String>>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

/// [`ModI18nOverlayManifest`] 的确定性构建器（跨输入顺序逐字节一致）。
#[derive(Debug, Clone, Default)]
pub struct ModI18nOverlayManifestBuilder {
    manifest_id: Option<String>,
    default_locale: Option<String>,
    mod_layers: Vec<ModI18nOverlayLayer>,
    locked_namespaces: BTreeSet<String>,
    locked_keys: BTreeSet<String>,
    protected_base_keys: BTreeMap<String, BTreeSet<String>>,
}

impl ModI18nOverlayManifestBuilder {
    /// 创建空构建器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置清单标识符。
    #[must_use]
    pub fn with_manifest_id(mut self, manifest_id: impl Into<String>) -> Self {
        self.manifest_id = Some(manifest_id.into());
        self
    }

    /// 设置默认回退语种标签（自动规范化为 BCP-47）。
    #[must_use]
    pub fn with_default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = Some(locale.into());
        self
    }

    /// 添加单个规范化 Mod 覆写层。
    #[must_use]
    pub fn add_layer(mut self, layer: ModI18nOverlayLayer) -> Self {
        self.mod_layers.push(layer);
        self
    }

    /// 批量添加规范化 Mod 覆写层。
    #[must_use]
    pub fn add_layers(mut self, layers: impl IntoIterator<Item = ModI18nOverlayLayer>) -> Self {
        self.mod_layers.extend(layers);
        self
    }

    /// 添加锁定命名空间前缀（例如 `"system."`）。
    #[must_use]
    pub fn add_locked_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.locked_namespaces.insert(namespace.into());
        self
    }

    /// 添加锁定精确键名（例如 `"legal.eula"`）。
    #[must_use]
    pub fn add_locked_key(mut self, key: impl Into<String>) -> Self {
        self.locked_keys.insert(key.into());
        self
    }

    /// 添加受保护基线键及其必选命名占位符契约集合。
    #[must_use]
    pub fn add_protected_base_key(
        mut self,
        key: impl Into<String>,
        placeholders: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.protected_base_keys.insert(
            key.into(),
            placeholders.into_iter().map(Into::into).collect(),
        );
        self
    }

    /// 构建、校验并计算域分离 BLAKE3 自摘要的清单。
    pub fn build(self) -> Result<ModI18nOverlayManifest, ModI18nOverlayDeltaError> {
        let manifest_id = self
            .manifest_id
            .unwrap_or_else(|| String::from("mod-i18n-overlay-default"));
        validate_manifest_identifier("manifest_id", &manifest_id)?;
        let default_locale = normalize_overlay_locale(
            self.default_locale
                .as_deref()
                .unwrap_or(DEFAULT_FALLBACK_LOCALE),
        )?;

        let mut mod_layers: BTreeMap<ModId, ModI18nOverlayLayer> = BTreeMap::new();
        for layer in self.mod_layers {
            if !layer.mod_id.is_valid() {
                return Err(ModI18nOverlayDeltaError::InvalidModId {
                    mod_id: layer.mod_id.as_str().to_owned(),
                });
            }
            if mod_layers.contains_key(&layer.mod_id) {
                return Err(ModI18nOverlayDeltaError::DuplicateOperation {
                    scope: "mod_layers",
                    key: layer.mod_id.as_str().to_owned(),
                });
            }
            let mut normalized_locales: BTreeMap<String, BTreeMap<String, String>> =
                BTreeMap::new();
            for (raw_locale, key_map) in layer.locales {
                let locale = normalize_overlay_locale(&raw_locale)?;
                if key_map.is_empty() {
                    continue;
                }
                let target_map = normalized_locales.entry(locale.clone()).or_default();
                for (key, raw_val) in key_map {
                    validate_overlay_key(&key)?;
                    let value = normalize_trimmed(&raw_val);
                    validate_translation_value(layer.mod_id.as_str(), &locale, &key, &value)?;
                    target_map.insert(key, value);
                }
            }
            mod_layers.insert(
                layer.mod_id.clone(),
                ModI18nOverlayLayer {
                    mod_id: layer.mod_id,
                    priority: layer.priority,
                    locales: normalized_locales,
                },
            );
        }

        let mut manifest = ModI18nOverlayManifest {
            schema_version: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
            manifest_id,
            default_locale,
            mod_layers,
            locked_namespaces: self.locked_namespaces,
            locked_keys: self.locked_keys,
            protected_base_keys: self.protected_base_keys,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl ModI18nOverlayManifest {
    /// 创建清单构建器。
    #[must_use]
    pub fn builder() -> ModI18nOverlayManifestBuilder {
        ModI18nOverlayManifestBuilder::new()
    }

    /// 导出按 `(priority, mod_id)` 确定性升序排列的 [`ModI18nOverlay`] 列表，供运行时合并使用。
    #[must_use]
    pub fn to_mod_i18n_overlays(&self) -> Vec<ModI18nOverlay> {
        let mut overlays: Vec<ModI18nOverlay> = self
            .mod_layers
            .values()
            .map(ModI18nOverlayLayer::to_overlay)
            .collect();
        overlays.sort_by(|a, b| (a.priority, &a.mod_id).cmp(&(b.priority, &b.mod_id)));
        overlays
    }

    /// 统计清单中所有 Mod 层的覆写条目总数。
    #[must_use]
    pub fn total_entry_count(&self) -> usize {
        self.mod_layers
            .values()
            .map(ModI18nOverlayLayer::entry_count)
            .sum()
    }

    /// 将清单编码为确定性规范字节流（供域分离 BLAKE3 摘要计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.manifest_id);
        encode_str(out, &self.default_locale);

        encode_len(out, self.mod_layers.len());
        for (mod_id, layer) in &self.mod_layers {
            encode_str(out, mod_id.as_str());
            encode_i32(out, layer.priority);
            encode_len(out, layer.locales.len());
            for (locale, key_map) in &layer.locales {
                encode_str(out, locale);
                encode_len(out, key_map.len());
                for (key, value) in key_map {
                    encode_str(out, key);
                    encode_str(out, value);
                }
            }
        }

        encode_str_set(out, &self.locked_namespaces);
        encode_str_set(out, &self.locked_keys);

        encode_len(out, self.protected_base_keys.len());
        for (key, placeholders) in &self.protected_base_keys {
            encode_str(out, key);
            encode_str_set(out, placeholders);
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

    /// 完整校验清单的模式版本、语义约束与自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModI18nOverlayDeltaError> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
            return Err(ModI18nOverlayDeltaError::UnsupportedSchemaVersion {
                expected: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(ModI18nOverlayDeltaError::SelfDigestMismatch {
                subject: "mod i18n overlay manifest",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModI18nOverlayDeltaError::Deserialize {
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

    /// 从 JSON 字符串严格反序列化并校验清单（拒绝未知字段与重复键，兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModI18nOverlayDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            ModI18nOverlayDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 单个 Mod 覆写层的优先级增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nLayerDelta {
    pub mod_id: ModId,
    pub op: ModI18nOverlayDeltaOpKind,
    pub base_priority: Option<i32>,
    pub target_priority: Option<i32>,
}

/// 单条 BCP-47 语言覆写条目的增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nEntryDelta {
    pub mod_id: ModId,
    pub locale: String,
    pub key: String,
    pub op: ModI18nOverlayDeltaOpKind,
    pub base_value: Option<String>,
    pub target_value: Option<String>,
}

/// 单条命名空间/键名锁定或受保护基线键防篡改策略的增/改/删变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nProtectionDelta {
    pub scope: ModI18nProtectionScope,
    pub target: String,
    pub op: ModI18nOverlayDeltaOpKind,
    pub base_placeholders: Option<BTreeSet<String>>,
    pub target_placeholders: Option<BTreeSet<String>>,
}

/// 离线预检与安全合并门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPreflightOptions {
    /// 是否全局放行对锁定命名空间的覆写条目变更（默认 `false`）。
    pub allow_locked_namespace_override: bool,
    /// 已获审批允许覆写的锁定命名空间白名单。
    pub approved_locked_namespaces: BTreeSet<String>,
    /// 是否全局放行对锁定键的覆写条目变更（默认 `false`）。
    pub allow_locked_key_override: bool,
    /// 已获审批允许覆写的锁定键白名单。
    pub approved_locked_keys: BTreeSet<String>,
    /// 是否放行移除锁定命名空间/锁定键或移除/变更受保护基线键契约（默认 `false`）。
    pub allow_protected_policy_relaxation: bool,
    /// 是否放行破坏受保护基线键占位符契约的条目（默认 `false`，强烈建议保持关闭）。
    pub allow_placeholder_contract_override: bool,
    /// 运行时额外强制锁定的命名空间前缀。
    pub extra_locked_namespaces: BTreeSet<String>,
    /// 运行时额外强制锁定的键名。
    pub extra_locked_keys: BTreeSet<String>,
}

impl ModI18nOverlayDeltaPreflightOptions {
    /// 构造用于单步逆向回滚的预检选项（允许将已应用的变更精确还原至应用前基线）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_namespace_override: true,
            approved_locked_namespaces: BTreeSet::new(),
            allow_locked_key_override: true,
            approved_locked_keys: BTreeSet::new(),
            allow_protected_policy_relaxation: true,
            allow_placeholder_contract_override: true,
            extra_locked_namespaces: BTreeSet::new(),
            extra_locked_keys: BTreeSet::new(),
        }
    }

    /// 构造放行受保护策略放宽与锁定覆写审批的选项（仍强制校验占位符契约与完整性）。
    #[must_use]
    pub fn approved_policy_changes() -> Self {
        Self {
            allow_locked_namespace_override: true,
            approved_locked_namespaces: BTreeSet::new(),
            allow_locked_key_override: true,
            approved_locked_keys: BTreeSet::new(),
            allow_protected_policy_relaxation: true,
            allow_placeholder_contract_override: false,
            extra_locked_namespaces: BTreeSet::new(),
            extra_locked_keys: BTreeSet::new(),
        }
    }

    fn is_namespace_override_approved(&self, namespace: &str) -> bool {
        self.allow_locked_namespace_override || self.approved_locked_namespaces.contains(namespace)
    }

    fn is_key_override_approved(&self, key: &str) -> bool {
        self.allow_locked_key_override || self.approved_locked_keys.contains(key)
    }
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaStats {
    pub layers_added: usize,
    pub layers_modified: usize,
    pub layers_removed: usize,
    pub entries_added: usize,
    pub entries_modified: usize,
    pub entries_removed: usize,
    pub protections_added: usize,
    pub protections_modified: usize,
    pub protections_removed: usize,
    pub manifest_id_changed: bool,
    pub default_locale_changed: bool,
}

/// Mod 本地化覆写层确定性增量补丁（含载荷与信封双重域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_manifest_id: String,
    pub target_manifest_id: String,
    pub base_default_locale: String,
    pub target_default_locale: String,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub layer_deltas: Vec<ModI18nLayerDelta>,
    pub entry_deltas: Vec<ModI18nEntryDelta>,
    pub protection_deltas: Vec<ModI18nProtectionDelta>,
    pub stats: ModI18nOverlayDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModI18nOverlayDeltaPatch {
    /// 判断补丁是否为无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_manifest_id == self.target_manifest_id
            && self.base_default_locale == self.target_default_locale
            && self.layer_deltas.is_empty()
            && self.entry_deltas.is_empty()
            && self.protection_deltas.is_empty()
    }

    /// 将补丁载荷（层变更、条目变更、保护策略变更）编码为确定性规范字节流（载荷域分离）。
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_DELTA_PAYLOAD_DIGEST_DOMAIN);

        encode_len(out, self.layer_deltas.len());
        for delta in &self.layer_deltas {
            encode_str(out, delta.mod_id.as_str());
            out.push(delta.op.discriminant());
            encode_opt_i32(out, delta.base_priority);
            encode_opt_i32(out, delta.target_priority);
        }

        encode_len(out, self.entry_deltas.len());
        for delta in &self.entry_deltas {
            encode_str(out, delta.mod_id.as_str());
            encode_str(out, &delta.locale);
            encode_str(out, &delta.key);
            out.push(delta.op.discriminant());
            encode_opt_str(out, delta.base_value.as_deref());
            encode_opt_str(out, delta.target_value.as_deref());
        }

        encode_len(out, self.protection_deltas.len());
        for delta in &self.protection_deltas {
            out.push(delta.scope.discriminant());
            encode_str(out, &delta.target);
            out.push(delta.op.discriminant());
            encode_opt_str_set(out, delta.base_placeholders.as_ref());
            encode_opt_str_set(out, delta.target_placeholders.as_ref());
        }
    }

    /// 复用缓冲区计算补丁载荷的域分离 BLAKE3 摘要。
    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 将补丁信封（元信息 + 基线/目标摘要 + 载荷摘要 + 统计）编码为确定性规范字节流（信封域分离）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_manifest_id);
        encode_str(out, &self.target_manifest_id);
        encode_str(out, &self.base_default_locale);
        encode_str(out, &self.target_default_locale);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);
        out.extend_from_slice(&self.payload_digest_blake3);
        encode_stats(out, &self.stats);
    }

    /// 复用缓冲区计算补丁信封的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 同时校验载荷域分离摘要与信封域分离摘要是否均完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let payload_ok =
            self.compute_payload_digest_blake3_into(&mut scratch) == self.payload_digest_blake3;
        let envelope_ok = self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3;
        payload_ok && envelope_ok
    }

    /// 返回补丁信封 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    /// 返回补丁载荷 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        format_hex32(&self.payload_digest_blake3)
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

    /// 严格校验补丁自身结构、规范排序、统计一致性及载荷/信封双重域分离自摘要。
    pub fn validate_integrity(&self) -> Result<(), ModI18nOverlayDeltaError> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
            return Err(ModI18nOverlayDeltaError::UnsupportedSchemaVersion {
                expected: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModI18nOverlayDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_manifest_identifier("base_manifest_id", &self.base_manifest_id)?;
        validate_manifest_identifier("target_manifest_id", &self.target_manifest_id)?;
        validate_canonical_locale(&self.base_default_locale)?;
        validate_canonical_locale(&self.target_default_locale)?;

        // 1. 校验 layer_deltas 严格递增与结构合法性
        let mut prev_layer: Option<&ModId> = None;
        let mut layers_added = 0_usize;
        let mut layers_modified = 0_usize;
        let mut layers_removed = 0_usize;
        for delta in &self.layer_deltas {
            if !delta.mod_id.is_valid() {
                return Err(ModI18nOverlayDeltaError::InvalidModId {
                    mod_id: delta.mod_id.as_str().to_owned(),
                });
            }
            if let Some(prev) = prev_layer {
                if &delta.mod_id == prev {
                    return Err(ModI18nOverlayDeltaError::DuplicateOperation {
                        scope: "layer_deltas",
                        key: delta.mod_id.as_str().to_owned(),
                    });
                }
                if &delta.mod_id < prev {
                    return Err(ModI18nOverlayDeltaError::NonCanonicalOrder {
                        message: format!(
                            "layer_deltas mod_id `{}` must be strictly greater than `{prev}`",
                            delta.mod_id
                        ),
                    });
                }
            }
            prev_layer = Some(&delta.mod_id);
            validate_layer_delta_structure(delta)?;
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add => layers_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => layers_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => layers_removed += 1,
            }
        }

        // 2. 校验 entry_deltas 严格递增与结构合法性
        let mut prev_entry: Option<(&ModId, &str, &str)> = None;
        let mut entries_added = 0_usize;
        let mut entries_modified = 0_usize;
        let mut entries_removed = 0_usize;
        for delta in &self.entry_deltas {
            if !delta.mod_id.is_valid() {
                return Err(ModI18nOverlayDeltaError::InvalidModId {
                    mod_id: delta.mod_id.as_str().to_owned(),
                });
            }
            validate_canonical_locale(&delta.locale)?;
            validate_overlay_key(&delta.key)?;
            let current_key = (&delta.mod_id, delta.locale.as_str(), delta.key.as_str());
            if let Some(prev) = prev_entry {
                if current_key == prev {
                    return Err(ModI18nOverlayDeltaError::DuplicateOperation {
                        scope: "entry_deltas",
                        key: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                    });
                }
                if current_key < prev {
                    return Err(ModI18nOverlayDeltaError::NonCanonicalOrder {
                        message: format!(
                            "entry_deltas `({},{},{})` must follow `({},{},{})`",
                            delta.mod_id, delta.locale, delta.key, prev.0, prev.1, prev.2
                        ),
                    });
                }
            }
            prev_entry = Some(current_key);
            validate_entry_delta_structure(delta)?;
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add => entries_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => entries_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => entries_removed += 1,
            }
        }

        // 3. 校验 protection_deltas 严格递增与结构合法性
        let mut prev_prot: Option<(ModI18nProtectionScope, &str)> = None;
        let mut protections_added = 0_usize;
        let mut protections_modified = 0_usize;
        let mut protections_removed = 0_usize;
        for delta in &self.protection_deltas {
            validate_protection_target(delta.scope, &delta.target)?;
            let current_key = (delta.scope, delta.target.as_str());
            if let Some(prev) = prev_prot {
                if current_key == prev {
                    return Err(ModI18nOverlayDeltaError::DuplicateOperation {
                        scope: "protection_deltas",
                        key: format!("{}:{}", delta.scope.as_str(), delta.target),
                    });
                }
                if current_key < prev {
                    return Err(ModI18nOverlayDeltaError::NonCanonicalOrder {
                        message: format!(
                            "protection_deltas `({},{})` must follow `({},{})`",
                            delta.scope.as_str(),
                            delta.target,
                            prev.0.as_str(),
                            prev.1
                        ),
                    });
                }
            }
            prev_prot = Some(current_key);
            validate_protection_delta_structure(delta)?;
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add => protections_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => protections_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => protections_removed += 1,
            }
        }

        let expected_id_changed = self.base_manifest_id != self.target_manifest_id;
        let expected_locale_changed = self.base_default_locale != self.target_default_locale;
        if self.stats.layers_added != layers_added
            || self.stats.layers_modified != layers_modified
            || self.stats.layers_removed != layers_removed
            || self.stats.entries_added != entries_added
            || self.stats.entries_modified != entries_modified
            || self.stats.entries_removed != entries_removed
            || self.stats.protections_added != protections_added
            || self.stats.protections_modified != protections_modified
            || self.stats.protections_removed != protections_removed
            || self.stats.manifest_id_changed != expected_id_changed
            || self.stats.default_locale_changed != expected_locale_changed
        {
            return Err(ModI18nOverlayDeltaError::StatsMismatch {
                reason: format!(
                    "expected layers=+{layers_added}/~{layers_modified}/-{layers_removed}, entries=+{entries_added}/~{entries_modified}/-{entries_removed}, protections=+{protections_added}/~{protections_modified}/-{protections_removed}"
                ),
            });
        }

        // 4. 载荷与信封双重域分离 BLAKE3 校验
        let mut scratch = Vec::with_capacity(512);
        let computed_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if computed_payload != self.payload_digest_blake3 {
            return Err(ModI18nOverlayDeltaError::PayloadDigestMismatch {
                expected_hex: self.payload_digest_hex(),
                actual_hex: format_hex32(&computed_payload),
            });
        }
        let computed_envelope = self.compute_digest_blake3_into(&mut scratch);
        if computed_envelope != self.patch_digest_blake3 {
            return Err(ModI18nOverlayDeltaError::SelfDigestMismatch {
                subject: "mod i18n overlay delta patch",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModI18nOverlayDeltaError::Deserialize {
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

    /// 从 JSON 字符串严格反序列化并校验补丁（拒绝未知字段与重复键，兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModI18nOverlayDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| ModI18nOverlayDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 单条离线诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaDiagnostic {
    pub severity: ModI18nOverlayDeltaDiagnosticSeverity,
    pub code: ModI18nOverlayDeltaDiagnosticCode,
    pub subject: String,
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: ModI18nOverlayDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModI18nOverlayDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModI18nOverlayDeltaDiagnosticReport {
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
        out.extend_from_slice(MOD_I18N_OVERLAY_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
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
pub struct ModI18nOverlayDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub layer_ops_verified: usize,
    pub entry_ops_verified: usize,
    pub protection_ops_verified: usize,
    pub approved_locked_overrides: usize,
    pub approved_policy_relaxations: usize,
    pub stats: ModI18nOverlayDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModI18nOverlayDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.layer_ops_verified);
        encode_len(out, self.entry_ops_verified);
        encode_len(out, self.protection_ops_verified);
        encode_len(out, self.approved_locked_overrides);
        encode_len(out, self.approved_policy_relaxations);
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
pub struct ModI18nOverlayDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: ModI18nOverlayDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModI18nOverlayDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_I18N_OVERLAY_DELTA_ROLLBACK_DIGEST_DOMAIN);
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
    pub fn validate_integrity(&self) -> Result<(), ModI18nOverlayDeltaError> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
            return Err(ModI18nOverlayDeltaError::UnsupportedSchemaVersion {
                expected: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(ModI18nOverlayDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(ModI18nOverlayDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(ModI18nOverlayDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(ModI18nOverlayDeltaError::SelfDigestMismatch {
                subject: "mod i18n overlay delta rollback plan",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModI18nOverlayDeltaError::Deserialize {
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
    pub fn from_json_str(raw: &str) -> Result<Self, ModI18nOverlayDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModI18nOverlayDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            ModI18nOverlayDeltaError::Deserialize {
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
pub struct ModI18nOverlayDeltaApplyOutcome {
    pub verification: ModI18nOverlayDeltaVerificationReport,
    pub rollback: ModI18nOverlayDeltaRollbackPlan,
}

/// 校验清单标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_manifest_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), ModI18nOverlayDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < MANIFEST_ID_MIN_LEN || bytes.len() > MANIFEST_ID_MAX_LEN {
        return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {MANIFEST_ID_MIN_LEN}..={MANIFEST_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验锁定命名空间前缀格式（长度 1..=128，无空白与控制字符，允许 `.`/`/`/`_`/`-`）。
pub fn validate_locked_namespace(namespace: &str) -> Result<(), ModI18nOverlayDeltaError> {
    if namespace.is_empty() || namespace.len() > MAX_NAMESPACE_LEN {
        return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
            field: "locked_namespace",
            value: namespace.to_owned(),
            reason: format!("length must be within 1..={MAX_NAMESPACE_LEN}"),
        });
    }
    if namespace
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
            field: "locked_namespace",
            value: namespace.to_owned(),
            reason: String::from("namespace must not contain whitespace or control characters"),
        });
    }
    Ok(())
}

/// 确定性规划两版 [`ModI18nOverlayManifest`] 之间的增量补丁（严格升序、跨输入顺序稳定）。
pub fn plan_mod_i18n_overlay_delta(
    base: &ModI18nOverlayManifest,
    target: &ModI18nOverlayManifest,
    logical_patch_version: u64,
) -> Result<ModI18nOverlayDeltaPatch, ModI18nOverlayDeltaError> {
    if logical_patch_version == 0 {
        return Err(ModI18nOverlayDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    // 1. Mod 层增/改/删
    let mut all_mods: BTreeSet<&ModId> = BTreeSet::new();
    for mod_id in base.mod_layers.keys() {
        all_mods.insert(mod_id);
    }
    for mod_id in target.mod_layers.keys() {
        all_mods.insert(mod_id);
    }

    let mut layer_deltas = Vec::new();
    let mut entry_deltas = Vec::new();
    let mut layers_added = 0_usize;
    let mut layers_modified = 0_usize;
    let mut layers_removed = 0_usize;
    let mut entries_added = 0_usize;
    let mut entries_modified = 0_usize;
    let mut entries_removed = 0_usize;

    for mod_id in all_mods {
        match (base.mod_layers.get(mod_id), target.mod_layers.get(mod_id)) {
            (None, Some(t_layer)) => {
                layers_added += 1;
                layer_deltas.push(ModI18nLayerDelta {
                    mod_id: mod_id.clone(),
                    op: ModI18nOverlayDeltaOpKind::Add,
                    base_priority: None,
                    target_priority: Some(t_layer.priority),
                });
                for (locale, key_map) in &t_layer.locales {
                    for (key, value) in key_map {
                        entries_added += 1;
                        entry_deltas.push(ModI18nEntryDelta {
                            mod_id: mod_id.clone(),
                            locale: locale.clone(),
                            key: key.clone(),
                            op: ModI18nOverlayDeltaOpKind::Add,
                            base_value: None,
                            target_value: Some(value.clone()),
                        });
                    }
                }
            }
            (Some(b_layer), None) => {
                layers_removed += 1;
                layer_deltas.push(ModI18nLayerDelta {
                    mod_id: mod_id.clone(),
                    op: ModI18nOverlayDeltaOpKind::Remove,
                    base_priority: Some(b_layer.priority),
                    target_priority: None,
                });
                for (locale, key_map) in &b_layer.locales {
                    for (key, value) in key_map {
                        entries_removed += 1;
                        entry_deltas.push(ModI18nEntryDelta {
                            mod_id: mod_id.clone(),
                            locale: locale.clone(),
                            key: key.clone(),
                            op: ModI18nOverlayDeltaOpKind::Remove,
                            base_value: Some(value.clone()),
                            target_value: None,
                        });
                    }
                }
            }
            (Some(b_layer), Some(t_layer)) => {
                if b_layer.priority != t_layer.priority {
                    layers_modified += 1;
                    layer_deltas.push(ModI18nLayerDelta {
                        mod_id: mod_id.clone(),
                        op: ModI18nOverlayDeltaOpKind::Modify,
                        base_priority: Some(b_layer.priority),
                        target_priority: Some(t_layer.priority),
                    });
                }
                let mut all_locales: BTreeSet<&str> = BTreeSet::new();
                for locale in b_layer.locales.keys() {
                    all_locales.insert(locale.as_str());
                }
                for locale in t_layer.locales.keys() {
                    all_locales.insert(locale.as_str());
                }
                for locale in all_locales {
                    let b_keys = b_layer.locales.get(locale);
                    let t_keys = t_layer.locales.get(locale);
                    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
                    if let Some(m) = b_keys {
                        for k in m.keys() {
                            all_keys.insert(k.as_str());
                        }
                    }
                    if let Some(m) = t_keys {
                        for k in m.keys() {
                            all_keys.insert(k.as_str());
                        }
                    }
                    for key in all_keys {
                        let b_val = b_keys.and_then(|m| m.get(key));
                        let t_val = t_keys.and_then(|m| m.get(key));
                        match (b_val, t_val) {
                            (None, Some(tv)) => {
                                entries_added += 1;
                                entry_deltas.push(ModI18nEntryDelta {
                                    mod_id: mod_id.clone(),
                                    locale: locale.to_owned(),
                                    key: key.to_owned(),
                                    op: ModI18nOverlayDeltaOpKind::Add,
                                    base_value: None,
                                    target_value: Some(tv.clone()),
                                });
                            }
                            (Some(bv), Some(tv)) if bv != tv => {
                                entries_modified += 1;
                                entry_deltas.push(ModI18nEntryDelta {
                                    mod_id: mod_id.clone(),
                                    locale: locale.to_owned(),
                                    key: key.to_owned(),
                                    op: ModI18nOverlayDeltaOpKind::Modify,
                                    base_value: Some(bv.clone()),
                                    target_value: Some(tv.clone()),
                                });
                            }
                            (Some(bv), None) => {
                                entries_removed += 1;
                                entry_deltas.push(ModI18nEntryDelta {
                                    mod_id: mod_id.clone(),
                                    locale: locale.to_owned(),
                                    key: key.to_owned(),
                                    op: ModI18nOverlayDeltaOpKind::Remove,
                                    base_value: Some(bv.clone()),
                                    target_value: None,
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    // 2. 保护策略增/改/删
    let mut protection_deltas = Vec::new();
    let mut protections_added = 0_usize;
    let mut protections_modified = 0_usize;
    let mut protections_removed = 0_usize;

    for ns in target.locked_namespaces.difference(&base.locked_namespaces) {
        protections_added += 1;
        protection_deltas.push(ModI18nProtectionDelta {
            scope: ModI18nProtectionScope::LockedNamespace,
            target: ns.clone(),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_placeholders: None,
            target_placeholders: None,
        });
    }
    for ns in base.locked_namespaces.difference(&target.locked_namespaces) {
        protections_removed += 1;
        protection_deltas.push(ModI18nProtectionDelta {
            scope: ModI18nProtectionScope::LockedNamespace,
            target: ns.clone(),
            op: ModI18nOverlayDeltaOpKind::Remove,
            base_placeholders: None,
            target_placeholders: None,
        });
    }

    for key in target.locked_keys.difference(&base.locked_keys) {
        protections_added += 1;
        protection_deltas.push(ModI18nProtectionDelta {
            scope: ModI18nProtectionScope::LockedKey,
            target: key.clone(),
            op: ModI18nOverlayDeltaOpKind::Add,
            base_placeholders: None,
            target_placeholders: None,
        });
    }
    for key in base.locked_keys.difference(&target.locked_keys) {
        protections_removed += 1;
        protection_deltas.push(ModI18nProtectionDelta {
            scope: ModI18nProtectionScope::LockedKey,
            target: key.clone(),
            op: ModI18nOverlayDeltaOpKind::Remove,
            base_placeholders: None,
            target_placeholders: None,
        });
    }

    let mut all_protected_keys: BTreeSet<&str> = BTreeSet::new();
    for k in base.protected_base_keys.keys() {
        all_protected_keys.insert(k.as_str());
    }
    for k in target.protected_base_keys.keys() {
        all_protected_keys.insert(k.as_str());
    }
    for key in all_protected_keys {
        match (
            base.protected_base_keys.get(key),
            target.protected_base_keys.get(key),
        ) {
            (None, Some(tp)) => {
                protections_added += 1;
                protection_deltas.push(ModI18nProtectionDelta {
                    scope: ModI18nProtectionScope::ProtectedBaseKey,
                    target: key.to_owned(),
                    op: ModI18nOverlayDeltaOpKind::Add,
                    base_placeholders: None,
                    target_placeholders: Some(tp.clone()),
                });
            }
            (Some(bp), Some(tp)) if bp != tp => {
                protections_modified += 1;
                protection_deltas.push(ModI18nProtectionDelta {
                    scope: ModI18nProtectionScope::ProtectedBaseKey,
                    target: key.to_owned(),
                    op: ModI18nOverlayDeltaOpKind::Modify,
                    base_placeholders: Some(bp.clone()),
                    target_placeholders: Some(tp.clone()),
                });
            }
            (Some(bp), None) => {
                protections_removed += 1;
                protection_deltas.push(ModI18nProtectionDelta {
                    scope: ModI18nProtectionScope::ProtectedBaseKey,
                    target: key.to_owned(),
                    op: ModI18nOverlayDeltaOpKind::Remove,
                    base_placeholders: Some(bp.clone()),
                    target_placeholders: None,
                });
            }
            _ => {}
        }
    }

    protection_deltas.sort_by(|a, b| (a.scope, &a.target).cmp(&(b.scope, &b.target)));

    let stats = ModI18nOverlayDeltaStats {
        layers_added,
        layers_modified,
        layers_removed,
        entries_added,
        entries_modified,
        entries_removed,
        protections_added,
        protections_modified,
        protections_removed,
        manifest_id_changed: base.manifest_id != target.manifest_id,
        default_locale_changed: base.default_locale != target.default_locale,
    };

    let mut patch = ModI18nOverlayDeltaPatch {
        schema_version: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_manifest_id: base.manifest_id.clone(),
        target_manifest_id: target.manifest_id.clone(),
        base_default_locale: base.default_locale.clone(),
        target_default_locale: target.default_locale.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        layer_deltas,
        entry_deltas,
        protection_deltas,
        stats,
        payload_digest_blake3: [0_u8; 32],
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_mod_i18n_overlay_delta(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
) -> Result<ModI18nOverlayDeltaVerificationReport, ModI18nOverlayDeltaError> {
    verify_mod_i18n_overlay_delta_with_options(
        current,
        patch,
        &ModI18nOverlayDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_mod_i18n_overlay_delta_with_options(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<ModI18nOverlayDeltaVerificationReport, ModI18nOverlayDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_i18n_overlay_delta(
    current: &mut ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
) -> Result<ModI18nOverlayDeltaApplyOutcome, ModI18nOverlayDeltaError> {
    apply_mod_i18n_overlay_delta_with_options(
        current,
        patch,
        &ModI18nOverlayDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_mod_i18n_overlay_delta_with_options(
    current: &mut ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<ModI18nOverlayDeltaApplyOutcome, ModI18nOverlayDeltaError> {
    let (next_manifest, outcome) =
        apply_mod_i18n_overlay_delta_cloned_with_options(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

/// 使用默认严格门禁选项在副本上原子应用增量补丁。
pub fn apply_mod_i18n_overlay_delta_cloned(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
) -> Result<(ModI18nOverlayManifest, ModI18nOverlayDeltaApplyOutcome), ModI18nOverlayDeltaError> {
    apply_mod_i18n_overlay_delta_cloned_with_options(
        current,
        patch,
        &ModI18nOverlayDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项在副本上原子应用增量补丁，返回新清单与可执行单步逆向回滚计划。
pub fn apply_mod_i18n_overlay_delta_cloned_with_options(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<(ModI18nOverlayManifest, ModI18nOverlayDeltaApplyOutcome), ModI18nOverlayDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_mod_i18n_overlay_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = ModI18nOverlayDeltaRollbackPlan {
        schema_version: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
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
        ModI18nOverlayDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行单步逆向回滚计划，精确还原至应用前基线（失败时零副作用）。
pub fn apply_mod_i18n_overlay_delta_rollback(
    current: &mut ModI18nOverlayManifest,
    rollback: &ModI18nOverlayDeltaRollbackPlan,
) -> Result<ModI18nOverlayDeltaVerificationReport, ModI18nOverlayDeltaError> {
    let (restored, report) = apply_mod_i18n_overlay_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行单步逆向回滚计划，返回恢复后的清单与验证报告。
pub fn apply_mod_i18n_overlay_delta_rollback_cloned(
    current: &ModI18nOverlayManifest,
    rollback: &ModI18nOverlayDeltaRollbackPlan,
) -> Result<
    (
        ModI18nOverlayManifest,
        ModI18nOverlayDeltaVerificationReport,
    ),
    ModI18nOverlayDeltaError,
> {
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(ModI18nOverlayDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &ModI18nOverlayDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁选项执行全量离线诊断，输出带域分离 BLAKE3 自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_i18n_overlay_delta(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
) -> ModI18nOverlayDeltaDiagnosticReport {
    diagnose_mod_i18n_overlay_delta_with_options(
        current,
        patch,
        &ModI18nOverlayDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_mod_i18n_overlay_delta_with_options(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> ModI18nOverlayDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    if current.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base mod i18n overlay manifest self-digest verification failed"),
        });
    }
    if let Err(err) = validate_manifest_semantics(current) {
        push_error_diagnostic(&mut diagnostics, "base.manifest", &err);
    }

    if patch.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }
    if let Err(err) = validate_manifest_identifier("base_manifest_id", &patch.base_manifest_id) {
        push_error_diagnostic(&mut diagnostics, "patch.base_manifest_id", &err);
    }
    if let Err(err) = validate_manifest_identifier("target_manifest_id", &patch.target_manifest_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.target_manifest_id", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.base_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_default_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_default_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_default_locale", &err);
    }

    if current.manifest_id != patch.base_manifest_id {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::BaseManifestIdMismatch,
            subject: String::from("base.manifest_id"),
            detail: format!(
                "expected base manifest_id `{}`, observed `{}`",
                patch.base_manifest_id, current.manifest_id
            ),
        });
    }
    if current.default_locale != patch.base_default_locale {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::BaseDefaultLocaleMismatch,
            subject: String::from("base.default_locale"),
            detail: format!(
                "expected base default_locale `{}`, observed `{}`",
                patch.base_default_locale, current.default_locale
            ),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.manifest_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_manifest_digest_hex(),
                current.manifest_digest_hex()
            ),
        });
    }

    let computed_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
    if computed_payload != patch.payload_digest_blake3 {
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::PayloadDigestMismatch,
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
        diagnostics.push(ModI18nOverlayDeltaDiagnostic {
            severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
            code: ModI18nOverlayDeltaDiagnosticCode::SelfDigestMismatch,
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

    // 检查各层/条目/保护策略门禁，方便离线一次性暴露全部问题
    for delta in &patch.protection_deltas {
        if let Err(err) = check_protection_policy_guard(delta, current, options) {
            push_error_diagnostic(
                &mut diagnostics,
                &format!("{}:{}", delta.scope.as_str(), delta.target),
                &err,
            );
        }
    }

    let effective_locked_ns = collect_effective_locked_namespaces(current, patch, options);
    let effective_locked_keys = collect_effective_locked_keys(current, patch, options);
    let effective_protected_keys = collect_effective_protected_base_keys(current, patch);

    for delta in &patch.entry_deltas {
        let subject = format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key);
        if let Err(err) = validate_canonical_locale(&delta.locale) {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
        if let Err(err) = validate_overlay_key(&delta.key) {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
        if let Err(err) =
            check_entry_locked_guard(delta, &effective_locked_ns, &effective_locked_keys, options)
        {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
        if let Some(target_val) = &delta.target_value
            && let Err(err) = check_entry_placeholder_contract(
                delta.mod_id.as_str(),
                &delta.locale,
                &delta.key,
                target_val,
                &effective_protected_keys,
                options,
            )
        {
            push_error_diagnostic(&mut diagnostics, &subject, &err);
        }
        if delta.op == ModI18nOverlayDeltaOpKind::Remove {
            let exists = current
                .mod_layers
                .get(&delta.mod_id)
                .and_then(|l| l.locales.get(&delta.locale))
                .is_some_and(|m| m.contains_key(&delta.key));
            if !exists {
                diagnostics.push(ModI18nOverlayDeltaDiagnostic {
                    severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
                    code: ModI18nOverlayDeltaDiagnosticCode::UnknownTarget,
                    subject,
                    detail: format!(
                        "unknown target `{}:{}:{}` for Remove operation",
                        delta.mod_id, delta.locale, delta.key
                    ),
                });
            }
        }
    }

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = ModI18nOverlayDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            ModI18nOverlayDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModI18nOverlayDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModI18nOverlayDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = ModI18nOverlayDeltaDiagnosticReport {
        schema_version: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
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

fn simulate_and_verify_delta(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<
    (
        ModI18nOverlayManifest,
        ModI18nOverlayDeltaVerificationReport,
    ),
    ModI18nOverlayDeltaError,
> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.manifest_id != patch.base_manifest_id {
        return Err(ModI18nOverlayDeltaError::BaseManifestIdMismatch {
            expected: patch.base_manifest_id.clone(),
            actual: current.manifest_id.clone(),
        });
    }
    if current.default_locale != patch.base_default_locale {
        return Err(ModI18nOverlayDeltaError::BaseDefaultLocaleMismatch {
            expected: patch.base_default_locale.clone(),
            actual: current.default_locale.clone(),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(ModI18nOverlayDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged_layers = current.mod_layers.clone();
    let mut staged_locked_ns = current.locked_namespaces.clone();
    let mut staged_locked_keys = current.locked_keys.clone();
    let mut staged_protected_keys = current.protected_base_keys.clone();
    let mut approved_locked_overrides = 0_usize;
    let mut approved_policy_relaxations = 0_usize;

    // 1. 先检查并应用保护策略变更
    for delta in &patch.protection_deltas {
        if check_protection_policy_guard(delta, current, options)? {
            approved_policy_relaxations += 1;
        }
        match delta.scope {
            ModI18nProtectionScope::LockedNamespace => match delta.op {
                ModI18nOverlayDeltaOpKind::Add => {
                    if !staged_locked_ns.insert(delta.target.clone()) {
                        return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                            subject: format!("locked_namespace:{}", delta.target),
                            reason: String::from("locked namespace already exists before Add"),
                        });
                    }
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    if !staged_locked_ns.remove(&delta.target) {
                        return Err(ModI18nOverlayDeltaError::UnknownTarget {
                            scope: "locked_namespaces",
                            key: delta.target.clone(),
                        });
                    }
                }
                ModI18nOverlayDeltaOpKind::Modify => {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.target.clone(),
                        reason: String::from("LockedNamespace does not support Modify"),
                    });
                }
            },
            ModI18nProtectionScope::LockedKey => match delta.op {
                ModI18nOverlayDeltaOpKind::Add => {
                    if !staged_locked_keys.insert(delta.target.clone()) {
                        return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                            subject: format!("locked_key:{}", delta.target),
                            reason: String::from("locked key already exists before Add"),
                        });
                    }
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    if !staged_locked_keys.remove(&delta.target) {
                        return Err(ModI18nOverlayDeltaError::UnknownTarget {
                            scope: "locked_keys",
                            key: delta.target.clone(),
                        });
                    }
                }
                ModI18nOverlayDeltaOpKind::Modify => {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.target.clone(),
                        reason: String::from("LockedKey does not support Modify"),
                    });
                }
            },
            ModI18nProtectionScope::ProtectedBaseKey => match delta.op {
                ModI18nOverlayDeltaOpKind::Add => {
                    if staged_protected_keys.contains_key(&delta.target) {
                        return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                            subject: format!("protected_base_key:{}", delta.target),
                            reason: String::from("protected base key already exists before Add"),
                        });
                    }
                    let placeholders = delta.target_placeholders.clone().ok_or_else(|| {
                        ModI18nOverlayDeltaError::InvalidDeltaEntry {
                            subject: delta.target.clone(),
                            reason: String::from(
                                "Add ProtectedBaseKey missing target_placeholders",
                            ),
                        }
                    })?;
                    staged_protected_keys.insert(delta.target.clone(), placeholders);
                }
                ModI18nOverlayDeltaOpKind::Modify => {
                    let existing = staged_protected_keys.get(&delta.target).ok_or_else(|| {
                        ModI18nOverlayDeltaError::UnknownTarget {
                            scope: "protected_base_keys",
                            key: delta.target.clone(),
                        }
                    })?;
                    let expected = delta.base_placeholders.as_ref().ok_or_else(|| {
                        ModI18nOverlayDeltaError::InvalidDeltaEntry {
                            subject: delta.target.clone(),
                            reason: String::from(
                                "Modify ProtectedBaseKey missing base_placeholders",
                            ),
                        }
                    })?;
                    if existing != expected {
                        return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                            subject: format!("protected_base_key:{}", delta.target),
                            reason: String::from("protected base key placeholders drifted"),
                        });
                    }
                    let next_ph = delta.target_placeholders.clone().ok_or_else(|| {
                        ModI18nOverlayDeltaError::InvalidDeltaEntry {
                            subject: delta.target.clone(),
                            reason: String::from(
                                "Modify ProtectedBaseKey missing target_placeholders",
                            ),
                        }
                    })?;
                    staged_protected_keys.insert(delta.target.clone(), next_ph);
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    let existing = staged_protected_keys.get(&delta.target).ok_or_else(|| {
                        ModI18nOverlayDeltaError::UnknownTarget {
                            scope: "protected_base_keys",
                            key: delta.target.clone(),
                        }
                    })?;
                    let expected = delta.base_placeholders.as_ref().ok_or_else(|| {
                        ModI18nOverlayDeltaError::InvalidDeltaEntry {
                            subject: delta.target.clone(),
                            reason: String::from(
                                "Remove ProtectedBaseKey missing base_placeholders",
                            ),
                        }
                    })?;
                    if existing != expected {
                        return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                            subject: format!("protected_base_key:{}", delta.target),
                            reason: String::from(
                                "protected base key placeholders drifted before Remove",
                            ),
                        });
                    }
                    staged_protected_keys.remove(&delta.target);
                }
            },
        }
    }

    // 2. 记录待移除的 Mod 层集合，先执行 Add/Modify 层，再执行条目变更，最后移除 Remove 层
    let mut layers_to_remove: BTreeSet<ModId> = BTreeSet::new();
    for delta in &patch.layer_deltas {
        match delta.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if staged_layers.contains_key(&delta.mod_id) {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("mod layer already exists before Add"),
                    });
                }
                let priority = delta.target_priority.ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Add layer delta missing target_priority"),
                    }
                })?;
                staged_layers.insert(
                    delta.mod_id.clone(),
                    ModI18nOverlayLayer {
                        mod_id: delta.mod_id.clone(),
                        priority,
                        locales: BTreeMap::new(),
                    },
                );
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let layer = staged_layers.get_mut(&delta.mod_id).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "mod_layers",
                        key: delta.mod_id.as_str().to_owned(),
                    }
                })?;
                let expected = delta.base_priority.ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Modify layer delta missing base_priority"),
                    }
                })?;
                if layer.priority != expected {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: format!(
                            "expected base priority {expected}, observed {}",
                            layer.priority
                        ),
                    });
                }
                let next_priority = delta.target_priority.ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Modify layer delta missing target_priority"),
                    }
                })?;
                layer.priority = next_priority;
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                let layer = staged_layers.get(&delta.mod_id).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "mod_layers",
                        key: delta.mod_id.as_str().to_owned(),
                    }
                })?;
                let expected = delta.base_priority.ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: String::from("Remove layer delta missing base_priority"),
                    }
                })?;
                if layer.priority != expected {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: delta.mod_id.as_str().to_owned(),
                        reason: format!(
                            "expected base priority {expected}, observed {}",
                            layer.priority
                        ),
                    });
                }
                layers_to_remove.insert(delta.mod_id.clone());
            }
        }
    }

    // 3. 构造联合锁定集合（基线 + 变更后 + 选项额外锁定）用于条目门禁检查
    let mut effective_locked_ns = staged_locked_ns.clone();
    effective_locked_ns.extend(options.extra_locked_namespaces.iter().cloned());
    let mut effective_locked_keys = staged_locked_keys.clone();
    effective_locked_keys.extend(options.extra_locked_keys.iter().cloned());

    for delta in &patch.entry_deltas {
        if check_entry_locked_guard(delta, &effective_locked_ns, &effective_locked_keys, options)? {
            approved_locked_overrides += 1;
        }
        let layer = staged_layers.get_mut(&delta.mod_id).ok_or_else(|| {
            ModI18nOverlayDeltaError::UnknownTarget {
                scope: "mod_layers",
                key: delta.mod_id.as_str().to_owned(),
            }
        })?;
        match delta.op {
            ModI18nOverlayDeltaOpKind::Add => {
                let target_val = delta.target_value.as_ref().ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("Add entry delta missing target_value"),
                    }
                })?;
                check_entry_placeholder_contract(
                    delta.mod_id.as_str(),
                    &delta.locale,
                    &delta.key,
                    target_val,
                    &staged_protected_keys,
                    options,
                )?;
                let key_map = layer.locales.entry(delta.locale.clone()).or_default();
                if key_map.contains_key(&delta.key) {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("entry already exists before Add"),
                    });
                }
                key_map.insert(delta.key.clone(), target_val.clone());
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let expected = delta.base_value.as_ref().ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("Modify entry delta missing base_value"),
                    }
                })?;
                let target_val = delta.target_value.as_ref().ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("Modify entry delta missing target_value"),
                    }
                })?;
                let key_map = layer.locales.get_mut(&delta.locale).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "entry_deltas",
                        key: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                    }
                })?;
                let existing = key_map.get(&delta.key).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "entry_deltas",
                        key: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                    }
                })?;
                if existing != expected {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("entry value drifted from expected base_value"),
                    });
                }
                check_entry_placeholder_contract(
                    delta.mod_id.as_str(),
                    &delta.locale,
                    &delta.key,
                    target_val,
                    &staged_protected_keys,
                    options,
                )?;
                key_map.insert(delta.key.clone(), target_val.clone());
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                let expected = delta.base_value.as_ref().ok_or_else(|| {
                    ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("Remove entry delta missing base_value"),
                    }
                })?;
                let key_map = layer.locales.get_mut(&delta.locale).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "entry_deltas",
                        key: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                    }
                })?;
                let existing = key_map.get(&delta.key).ok_or_else(|| {
                    ModI18nOverlayDeltaError::UnknownTarget {
                        scope: "entry_deltas",
                        key: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                    }
                })?;
                if existing != expected {
                    return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                        subject: format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key),
                        reason: String::from("entry value drifted before Remove"),
                    });
                }
                key_map.remove(&delta.key);
                if key_map.is_empty() {
                    layer.locales.remove(&delta.locale);
                }
            }
        }
    }

    for mod_id in layers_to_remove {
        if let Some(layer) = staged_layers.get(&mod_id)
            && !layer.locales.is_empty()
        {
            return Err(ModI18nOverlayDeltaError::PreconditionDrift {
                subject: mod_id.as_str().to_owned(),
                reason: String::from(
                    "removed mod layer still has remaining locale entries not cleared by entry_deltas",
                ),
            });
        }
        staged_layers.remove(&mod_id);
    }

    // 4. 全量校验目标清单中所有留存条目是否满足受保护基线键占位符契约
    if !options.allow_placeholder_contract_override {
        for (mod_id, layer) in &staged_layers {
            for (locale, key_map) in &layer.locales {
                for (key, value) in key_map {
                    check_entry_placeholder_contract(
                        mod_id.as_str(),
                        locale,
                        key,
                        value,
                        &staged_protected_keys,
                        options,
                    )?;
                }
            }
        }
    }

    let mut builder = ModI18nOverlayManifest::builder()
        .with_manifest_id(patch.target_manifest_id.clone())
        .with_default_locale(patch.target_default_locale.clone())
        .add_layers(staged_layers.into_values());
    for ns in staged_locked_ns {
        builder = builder.add_locked_namespace(ns);
    }
    for key in staged_locked_keys {
        builder = builder.add_locked_key(key);
    }
    for (key, placeholders) in staged_protected_keys {
        builder = builder.add_protected_base_key(key, placeholders);
    }
    let next_manifest = builder.build()?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(ModI18nOverlayDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = ModI18nOverlayDeltaVerificationReport {
        schema_version: MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        layer_ops_verified: patch.layer_deltas.len(),
        entry_ops_verified: patch.entry_deltas.len(),
        protection_ops_verified: patch.protection_deltas.len(),
        approved_locked_overrides,
        approved_policy_relaxations,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn check_protection_policy_guard(
    delta: &ModI18nProtectionDelta,
    current: &ModI18nOverlayManifest,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<bool, ModI18nOverlayDeltaError> {
    let is_relaxation = match delta.op {
        ModI18nOverlayDeltaOpKind::Add => false,
        ModI18nOverlayDeltaOpKind::Remove => {
            let exists = match delta.scope {
                ModI18nProtectionScope::LockedNamespace => {
                    current.locked_namespaces.contains(&delta.target)
                }
                ModI18nProtectionScope::LockedKey => current.locked_keys.contains(&delta.target),
                ModI18nProtectionScope::ProtectedBaseKey => {
                    current.protected_base_keys.contains_key(&delta.target)
                }
            };
            if !exists {
                return Err(ModI18nOverlayDeltaError::UnknownTarget {
                    scope: delta.scope.as_str(),
                    key: delta.target.clone(),
                });
            }
            true
        }
        ModI18nOverlayDeltaOpKind::Modify => true,
    };

    if is_relaxation {
        if !options.allow_protected_policy_relaxation {
            return Err(
                ModI18nOverlayDeltaError::ProtectedPolicyRelaxationUnapproved {
                    scope: delta.scope,
                    target: delta.target.clone(),
                    reason: format!(
                        "{} on `{}` `{}` requires allow_protected_policy_relaxation",
                        delta.op.as_str(),
                        delta.scope.as_str(),
                        delta.target
                    ),
                },
            );
        }
        return Ok(true);
    }
    Ok(false)
}

fn check_entry_locked_guard(
    delta: &ModI18nEntryDelta,
    locked_namespaces: &BTreeSet<String>,
    locked_keys: &BTreeSet<String>,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<bool, ModI18nOverlayDeltaError> {
    let mut used_approval = false;
    for ns in locked_namespaces {
        if delta.key.starts_with(ns.as_str()) {
            if !options.is_namespace_override_approved(ns) {
                return Err(ModI18nOverlayDeltaError::LockedOverrideUnapproved {
                    mod_id: delta.mod_id.as_str().to_owned(),
                    locale: delta.locale.clone(),
                    key: delta.key.clone(),
                    reason: format!("key `{}` falls under locked namespace `{ns}`", delta.key),
                });
            }
            used_approval = true;
        }
    }
    if locked_keys.contains(&delta.key) {
        if !options.is_key_override_approved(&delta.key) {
            return Err(ModI18nOverlayDeltaError::LockedOverrideUnapproved {
                mod_id: delta.mod_id.as_str().to_owned(),
                locale: delta.locale.clone(),
                key: delta.key.clone(),
                reason: format!("key `{}` is explicitly locked", delta.key),
            });
        }
        used_approval = true;
    }
    Ok(used_approval)
}

fn check_entry_placeholder_contract(
    mod_id: &str,
    locale: &str,
    key: &str,
    value: &str,
    protected_base_keys: &BTreeMap<String, BTreeSet<String>>,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> Result<(), ModI18nOverlayDeltaError> {
    let actual = extract_named_placeholders(value).map_err(|err| {
        ModI18nOverlayDeltaError::MalformedPlaceholder {
            mod_id: mod_id.to_owned(),
            locale: locale.to_owned(),
            key: key.to_owned(),
            reason: err.to_string(),
        }
    })?;
    if !options.allow_placeholder_contract_override
        && let Some(expected) = protected_base_keys.get(key)
        && &actual != expected
    {
        return Err(ModI18nOverlayDeltaError::PlaceholderContractViolation {
            mod_id: mod_id.to_owned(),
            locale: locale.to_owned(),
            key: key.to_owned(),
            expected: expected.clone(),
            actual,
        });
    }
    Ok(())
}

fn collect_effective_locked_namespaces(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> BTreeSet<String> {
    let mut out = current.locked_namespaces.clone();
    for delta in &patch.protection_deltas {
        if delta.scope == ModI18nProtectionScope::LockedNamespace {
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add => {
                    out.insert(delta.target.clone());
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    if options.allow_protected_policy_relaxation {
                        out.remove(&delta.target);
                    }
                }
                ModI18nOverlayDeltaOpKind::Modify => {}
            }
        }
    }
    out.extend(options.extra_locked_namespaces.iter().cloned());
    out
}

fn collect_effective_locked_keys(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
    options: &ModI18nOverlayDeltaPreflightOptions,
) -> BTreeSet<String> {
    let mut out = current.locked_keys.clone();
    for delta in &patch.protection_deltas {
        if delta.scope == ModI18nProtectionScope::LockedKey {
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add => {
                    out.insert(delta.target.clone());
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    if options.allow_protected_policy_relaxation {
                        out.remove(&delta.target);
                    }
                }
                ModI18nOverlayDeltaOpKind::Modify => {}
            }
        }
    }
    out.extend(options.extra_locked_keys.iter().cloned());
    out
}

fn collect_effective_protected_base_keys(
    current: &ModI18nOverlayManifest,
    patch: &ModI18nOverlayDeltaPatch,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = current.protected_base_keys.clone();
    for delta in &patch.protection_deltas {
        if delta.scope == ModI18nProtectionScope::ProtectedBaseKey {
            match delta.op {
                ModI18nOverlayDeltaOpKind::Add | ModI18nOverlayDeltaOpKind::Modify => {
                    if let Some(ph) = &delta.target_placeholders {
                        out.insert(delta.target.clone(), ph.clone());
                    }
                }
                ModI18nOverlayDeltaOpKind::Remove => {
                    out.remove(&delta.target);
                }
            }
        }
    }
    out
}

fn validate_manifest_baseline(
    manifest: &ModI18nOverlayManifest,
    label: &str,
) -> Result<(), ModI18nOverlayDeltaError> {
    if manifest.schema_version != MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION {
        return Err(ModI18nOverlayDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, MOD_I18N_OVERLAY_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(ModI18nOverlayDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &ModI18nOverlayManifest,
) -> Result<(), ModI18nOverlayDeltaError> {
    validate_manifest_identifier("manifest_id", &manifest.manifest_id)?;
    validate_canonical_locale(&manifest.default_locale)?;

    for (map_mod_id, layer) in &manifest.mod_layers {
        if !map_mod_id.is_valid() {
            return Err(ModI18nOverlayDeltaError::InvalidModId {
                mod_id: map_mod_id.as_str().to_owned(),
            });
        }
        if map_mod_id != &layer.mod_id {
            return Err(ModI18nOverlayDeltaError::BaseManifestInvalid {
                reason: format!(
                    "mod_layers map key `{map_mod_id}` mismatches layer.mod_id `{}`",
                    layer.mod_id
                ),
            });
        }
        for (locale, key_map) in &layer.locales {
            validate_canonical_locale(locale)?;
            for (key, value) in key_map {
                validate_overlay_key(key)?;
                validate_translation_value(map_mod_id.as_str(), locale, key, value)?;
            }
        }
    }

    for ns in &manifest.locked_namespaces {
        validate_locked_namespace(ns)?;
    }
    for key in &manifest.locked_keys {
        validate_overlay_key(key)?;
    }
    for (key, placeholders) in &manifest.protected_base_keys {
        validate_overlay_key(key)?;
        validate_placeholder_set(key, placeholders)?;
    }
    Ok(())
}

fn validate_layer_delta_structure(
    delta: &ModI18nLayerDelta,
) -> Result<(), ModI18nOverlayDeltaError> {
    match delta.op {
        ModI18nOverlayDeltaOpKind::Add => {
            if delta.base_priority.is_some() || delta.target_priority.is_none() {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Add layer delta must have base_priority=None and target_priority=Some",
                    ),
                });
            }
        }
        ModI18nOverlayDeltaOpKind::Modify => {
            let (Some(b), Some(t)) = (delta.base_priority, delta.target_priority) else {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Modify layer delta must have both base_priority and target_priority",
                    ),
                });
            };
            if b == t {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from("Modify layer delta priorities must differ"),
                });
            }
        }
        ModI18nOverlayDeltaOpKind::Remove => {
            if delta.base_priority.is_none() || delta.target_priority.is_some() {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject: delta.mod_id.as_str().to_owned(),
                    reason: String::from(
                        "Remove layer delta must have base_priority=Some and target_priority=None",
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_entry_delta_structure(
    delta: &ModI18nEntryDelta,
) -> Result<(), ModI18nOverlayDeltaError> {
    let subject = format!("{}:{}:{}", delta.mod_id, delta.locale, delta.key);
    match delta.op {
        ModI18nOverlayDeltaOpKind::Add => {
            if delta.base_value.is_some() || delta.target_value.is_none() {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Add entry delta must have base_value=None and target_value=Some",
                    ),
                });
            }
            if let Some(val) = &delta.target_value {
                validate_translation_value(delta.mod_id.as_str(), &delta.locale, &delta.key, val)?;
            }
        }
        ModI18nOverlayDeltaOpKind::Modify => {
            let (Some(b), Some(t)) = (&delta.base_value, &delta.target_value) else {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Modify entry delta must have both base_value and target_value",
                    ),
                });
            };
            if b == t {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("Modify entry delta base_value and target_value differ"),
                });
            }
            validate_translation_value(delta.mod_id.as_str(), &delta.locale, &delta.key, b)?;
            validate_translation_value(delta.mod_id.as_str(), &delta.locale, &delta.key, t)?;
        }
        ModI18nOverlayDeltaOpKind::Remove => {
            if delta.base_value.is_none() || delta.target_value.is_some() {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "Remove entry delta must have base_value=Some and target_value=None",
                    ),
                });
            }
            if let Some(val) = &delta.base_value {
                validate_translation_value(delta.mod_id.as_str(), &delta.locale, &delta.key, val)?;
            }
        }
    }
    Ok(())
}

fn validate_protection_target(
    scope: ModI18nProtectionScope,
    target: &str,
) -> Result<(), ModI18nOverlayDeltaError> {
    match scope {
        ModI18nProtectionScope::LockedNamespace => validate_locked_namespace(target),
        ModI18nProtectionScope::LockedKey | ModI18nProtectionScope::ProtectedBaseKey => {
            validate_overlay_key(target)
        }
    }
}

fn validate_protection_delta_structure(
    delta: &ModI18nProtectionDelta,
) -> Result<(), ModI18nOverlayDeltaError> {
    let subject = format!("{}:{}", delta.scope.as_str(), delta.target);
    match delta.scope {
        ModI18nProtectionScope::LockedNamespace | ModI18nProtectionScope::LockedKey => {
            if delta.op == ModI18nOverlayDeltaOpKind::Modify {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from("LockedNamespace/LockedKey does not support Modify"),
                });
            }
            if delta.base_placeholders.is_some() || delta.target_placeholders.is_some() {
                return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                    subject,
                    reason: String::from(
                        "LockedNamespace/LockedKey delta must not specify placeholder sets",
                    ),
                });
            }
        }
        ModI18nProtectionScope::ProtectedBaseKey => match delta.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if delta.base_placeholders.is_some() || delta.target_placeholders.is_none() {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject,
                        reason: String::from(
                            "Add ProtectedBaseKey must have base_placeholders=None and target_placeholders=Some",
                        ),
                    });
                }
                if let Some(ph) = &delta.target_placeholders {
                    validate_placeholder_set(&delta.target, ph)?;
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(b), Some(t)) = (&delta.base_placeholders, &delta.target_placeholders)
                else {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject,
                        reason: String::from(
                            "Modify ProtectedBaseKey must have both base_placeholders and target_placeholders",
                        ),
                    });
                };
                if b == t {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject,
                        reason: String::from(
                            "Modify ProtectedBaseKey base_placeholders and target_placeholders must differ",
                        ),
                    });
                }
                validate_placeholder_set(&delta.target, b)?;
                validate_placeholder_set(&delta.target, t)?;
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if delta.base_placeholders.is_none() || delta.target_placeholders.is_some() {
                    return Err(ModI18nOverlayDeltaError::InvalidDeltaEntry {
                        subject,
                        reason: String::from(
                            "Remove ProtectedBaseKey must have base_placeholders=Some and target_placeholders=None",
                        ),
                    });
                }
                if let Some(ph) = &delta.base_placeholders {
                    validate_placeholder_set(&delta.target, ph)?;
                }
            }
        },
    }
    Ok(())
}

fn validate_placeholder_set(
    key: &str,
    placeholders: &BTreeSet<String>,
) -> Result<(), ModI18nOverlayDeltaError> {
    for name in placeholders {
        let bytes = name.as_bytes();
        let valid = !bytes.is_empty()
            && bytes.len() <= MAX_PLACEHOLDER_NAME_LEN
            && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
        if !valid {
            return Err(ModI18nOverlayDeltaError::InvalidIdentifier {
                field: "protected_base_key.placeholder",
                value: format!("{key}:{{{name}}}"),
                reason: String::from("invalid placeholder identifier"),
            });
        }
    }
    Ok(())
}

fn normalize_overlay_locale(raw: &str) -> Result<String, ModI18nOverlayDeltaError> {
    if raw.trim().len() > MAX_I18N_LOCALE_LEN {
        return Err(ModI18nOverlayDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_I18N_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| ModI18nOverlayDeltaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_canonical_locale(raw: &str) -> Result<(), ModI18nOverlayDeltaError> {
    let normalized = normalize_overlay_locale(raw)?;
    if normalized != raw {
        return Err(ModI18nOverlayDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("expected canonical BCP-47 locale `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_overlay_key(key: &str) -> Result<(), ModI18nOverlayDeltaError> {
    validate_i18n_key(key).map_err(|err| ModI18nOverlayDeltaError::InvalidKey {
        key: key.to_owned(),
        reason: err.to_string(),
    })?;
    if key.len() > MAX_I18N_KEY_LEN {
        return Err(ModI18nOverlayDeltaError::InvalidKey {
            key: key.to_owned(),
            reason: format!("key exceeds max length {MAX_I18N_KEY_LEN}"),
        });
    }
    Ok(())
}

fn validate_translation_value(
    mod_id: &str,
    locale: &str,
    key: &str,
    value: &str,
) -> Result<(), ModI18nOverlayDeltaError> {
    if value.is_empty()
        || value.len() > MAX_TRANSLATION_LEN
        || value.chars().any(char::is_control)
        || value.trim() != value
    {
        return Err(ModI18nOverlayDeltaError::InvalidTranslation {
            mod_id: mod_id.to_owned(),
            locale: locale.to_owned(),
            key: key.to_owned(),
            reason: format!(
                "translation must be non-empty, trimmed, <= {MAX_TRANSLATION_LEN} bytes, and contain no control characters"
            ),
        });
    }
    let _ = extract_named_placeholders(value).map_err(|err| {
        ModI18nOverlayDeltaError::MalformedPlaceholder {
            mod_id: mod_id.to_owned(),
            locale: locale.to_owned(),
            key: key.to_owned(),
            reason: err.to_string(),
        }
    })?;
    Ok(())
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

fn check_payload_size(raw: &str) -> Result<(), ModI18nOverlayDeltaError> {
    if raw.len() > MAX_MOD_I18N_OVERLAY_DELTA_BYTES {
        return Err(ModI18nOverlayDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_I18N_OVERLAY_DELTA_BYTES,
        });
    }
    Ok(())
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<ModI18nOverlayDeltaDiagnostic>,
    subject: &str,
    err: &ModI18nOverlayDeltaError,
) {
    let code = match err {
        ModI18nOverlayDeltaError::UnsupportedSchemaVersion { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        ModI18nOverlayDeltaError::InvalidPatchVersion { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidPatchVersion
        }
        ModI18nOverlayDeltaError::InvalidIdentifier { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidIdentifier
        }
        ModI18nOverlayDeltaError::InvalidModId { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidModId
        }
        ModI18nOverlayDeltaError::InvalidLocale { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidLocale
        }
        ModI18nOverlayDeltaError::InvalidKey { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidKey
        }
        ModI18nOverlayDeltaError::InvalidTranslation { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidTranslation
        }
        ModI18nOverlayDeltaError::MalformedPlaceholder { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::MalformedPlaceholder
        }
        ModI18nOverlayDeltaError::PlaceholderContractViolation { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::PlaceholderContractViolation
        }
        ModI18nOverlayDeltaError::LockedOverrideUnapproved { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::LockedOverrideUnapproved
        }
        ModI18nOverlayDeltaError::ProtectedPolicyRelaxationUnapproved { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::ProtectedPolicyRelaxationUnapproved
        }
        ModI18nOverlayDeltaError::BaseManifestInvalid { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::BaseManifestInvalid
        }
        ModI18nOverlayDeltaError::BaseManifestIdMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::BaseManifestIdMismatch
        }
        ModI18nOverlayDeltaError::BaseDefaultLocaleMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::BaseDefaultLocaleMismatch
        }
        ModI18nOverlayDeltaError::BaseDigestMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::BaseDigestMismatch
        }
        ModI18nOverlayDeltaError::TargetDigestMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::TargetDigestMismatch
        }
        ModI18nOverlayDeltaError::PayloadDigestMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::PayloadDigestMismatch
        }
        ModI18nOverlayDeltaError::SelfDigestMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::SelfDigestMismatch
        }
        ModI18nOverlayDeltaError::DuplicateOperation { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::DuplicateOperation
        }
        ModI18nOverlayDeltaError::UnknownTarget { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::UnknownTarget
        }
        ModI18nOverlayDeltaError::PreconditionDrift { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::PreconditionDrift
        }
        ModI18nOverlayDeltaError::NonCanonicalOrder { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::NonCanonicalOrder
        }
        ModI18nOverlayDeltaError::StatsMismatch { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::StatsMismatch
        }
        ModI18nOverlayDeltaError::InvalidDeltaEntry { .. }
        | ModI18nOverlayDeltaError::SizeLimitExceeded { .. }
        | ModI18nOverlayDeltaError::Deserialize { .. } => {
            ModI18nOverlayDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(ModI18nOverlayDeltaDiagnostic {
        severity: ModI18nOverlayDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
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

fn encode_opt_i32(out: &mut Vec<u8>, value: Option<i32>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_i32(out, v);
        }
        None => out.push(0),
    }
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_str(out, v);
        }
        None => out.push(0),
    }
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    encode_len(out, set.len());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_opt_str_set(out: &mut Vec<u8>, set: Option<&BTreeSet<String>>) {
    match set {
        Some(s) => {
            out.push(1);
            encode_str_set(out, s);
        }
        None => out.push(0),
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &ModI18nOverlayDeltaStats) {
    encode_len(out, stats.layers_added);
    encode_len(out, stats.layers_modified);
    encode_len(out, stats.layers_removed);
    encode_len(out, stats.entries_added);
    encode_len(out, stats.entries_modified);
    encode_len(out, stats.entries_removed);
    encode_len(out, stats.protections_added);
    encode_len(out, stats.protections_modified);
    encode_len(out, stats.protections_removed);
    out.push(u8::from(stats.manifest_id_changed));
    out.push(u8::from(stats.default_locale_changed));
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

    fn write_i32(&mut self, value: i32) {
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

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &ModI18nOverlayManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("manifest_id", false);
    writer.write_str(&manifest.manifest_id);
    writer.field("default_locale", false);
    writer.write_str(&manifest.default_locale);

    writer.field("mod_layers", false);
    writer.begin_object();
    for (m_idx, (mod_id, layer)) in manifest.mod_layers.iter().enumerate() {
        writer.field(mod_id.as_str(), m_idx == 0);
        writer.begin_object();
        writer.field("mod_id", true);
        writer.write_str(layer.mod_id.as_str());
        writer.field("priority", false);
        writer.write_i32(layer.priority);
        writer.field("locales", false);
        writer.begin_object();
        for (l_idx, (locale, key_map)) in layer.locales.iter().enumerate() {
            writer.field(locale, l_idx == 0);
            writer.begin_object();
            for (k_idx, (key, value)) in key_map.iter().enumerate() {
                writer.field(key, k_idx == 0);
                writer.write_str(value);
            }
            writer.end_object(key_map.is_empty());
        }
        writer.end_object(layer.locales.is_empty());
        writer.end_object(false);
    }
    writer.end_object(manifest.mod_layers.is_empty());

    writer.field("locked_namespaces", false);
    write_str_set_json(writer, &manifest.locked_namespaces);

    writer.field("locked_keys", false);
    write_str_set_json(writer, &manifest.locked_keys);

    writer.field("protected_base_keys", false);
    writer.begin_object();
    for (idx, (key, placeholders)) in manifest.protected_base_keys.iter().enumerate() {
        writer.field(key, idx == 0);
        write_str_set_json(writer, placeholders);
    }
    writer.end_object(manifest.protected_base_keys.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModI18nOverlayDeltaStats) {
    writer.begin_object();
    writer.field("layers_added", true);
    writer.write_usize(stats.layers_added);
    writer.field("layers_modified", false);
    writer.write_usize(stats.layers_modified);
    writer.field("layers_removed", false);
    writer.write_usize(stats.layers_removed);
    writer.field("entries_added", false);
    writer.write_usize(stats.entries_added);
    writer.field("entries_modified", false);
    writer.write_usize(stats.entries_modified);
    writer.field("entries_removed", false);
    writer.write_usize(stats.entries_removed);
    writer.field("protections_added", false);
    writer.write_usize(stats.protections_added);
    writer.field("protections_modified", false);
    writer.write_usize(stats.protections_modified);
    writer.field("protections_removed", false);
    writer.write_usize(stats.protections_removed);
    writer.field("manifest_id_changed", false);
    writer.write_bool(stats.manifest_id_changed);
    writer.field("default_locale_changed", false);
    writer.write_bool(stats.default_locale_changed);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &ModI18nOverlayDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_manifest_id", false);
    writer.write_str(&patch.base_manifest_id);
    writer.field("target_manifest_id", false);
    writer.write_str(&patch.target_manifest_id);
    writer.field("base_default_locale", false);
    writer.write_str(&patch.base_default_locale);
    writer.field("target_default_locale", false);
    writer.write_str(&patch.target_default_locale);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("layer_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.layer_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("mod_id", true);
        writer.write_str(delta.mod_id.as_str());
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_priority", false);
        match delta.base_priority {
            Some(p) => writer.write_i32(p),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_priority", false);
        match delta.target_priority {
            Some(p) => writer.write_i32(p),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.layer_deltas.is_empty());

    writer.field("entry_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.entry_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("mod_id", true);
        writer.write_str(delta.mod_id.as_str());
        writer.field("locale", false);
        writer.write_str(&delta.locale);
        writer.field("key", false);
        writer.write_str(&delta.key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_value", false);
        match &delta.base_value {
            Some(v) => writer.write_str(v),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_value", false);
        match &delta.target_value {
            Some(v) => writer.write_str(v),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.entry_deltas.is_empty());

    writer.field("protection_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.protection_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("scope", true);
        writer.write_str(delta.scope.as_str());
        writer.field("target", false);
        writer.write_str(&delta.target);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_placeholders", false);
        match &delta.base_placeholders {
            Some(set) => write_str_set_json(writer, set),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_placeholders", false);
        match &delta.target_placeholders {
            Some(set) => write_str_set_json(writer, set),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.protection_deltas.is_empty());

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
    report: &ModI18nOverlayDeltaVerificationReport,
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
    writer.field("layer_ops_verified", false);
    writer.write_usize(report.layer_ops_verified);
    writer.field("entry_ops_verified", false);
    writer.write_usize(report.entry_ops_verified);
    writer.field("protection_ops_verified", false);
    writer.write_usize(report.protection_ops_verified);
    writer.field("approved_locked_overrides", false);
    writer.write_usize(report.approved_locked_overrides);
    writer.field("approved_policy_relaxations", false);
    writer.write_usize(report.approved_policy_relaxations);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &ModI18nOverlayDeltaRollbackPlan) {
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
    report: &ModI18nOverlayDeltaDiagnosticReport,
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

fn expect_i32(value: &JsonValue, field: &str) -> Result<i32, String> {
    match value {
        JsonValue::Int(n) => i32::try_from(*n).map_err(|_| format!("invalid i32 for `{field}`")),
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

fn decode_manifest_json(value: &JsonValue) -> Result<ModI18nOverlayManifest, String> {
    let obj = expect_object(value, "ModI18nOverlayManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "manifest_id",
            "default_locale",
            "mod_layers",
            "locked_namespaces",
            "locked_keys",
            "protected_base_keys",
            "manifest_digest_blake3",
        ],
        "ModI18nOverlayManifest",
    )?;

    let layers_obj = expect_object(
        req_field(obj, "mod_layers", "ModI18nOverlayManifest")?,
        "mod_layers",
    )?;
    let mut mod_layers = BTreeMap::new();
    for (k, v) in layers_obj {
        let map_id = decode_mod_id(k)?;
        let l_obj = expect_object(v, "ModI18nOverlayLayer")?;
        check_allowed_fields(
            l_obj,
            &["mod_id", "priority", "locales"],
            "ModI18nOverlayLayer",
        )?;
        let layer_id = decode_mod_id(expect_str(
            req_field(l_obj, "mod_id", "ModI18nOverlayLayer")?,
            "mod_id",
        )?)?;
        let priority = expect_i32(
            req_field(l_obj, "priority", "ModI18nOverlayLayer")?,
            "priority",
        )?;
        let locales_obj = expect_object(
            req_field(l_obj, "locales", "ModI18nOverlayLayer")?,
            "locales",
        )?;
        let mut locales = BTreeMap::new();
        for (locale, km_val) in locales_obj {
            let km_obj = expect_object(km_val, "locale_entries")?;
            let mut key_map = BTreeMap::new();
            for (ek, ev) in km_obj {
                key_map.insert(ek.clone(), expect_str(ev, "entry_value")?.to_owned());
            }
            locales.insert(locale.clone(), key_map);
        }
        mod_layers.insert(
            map_id,
            ModI18nOverlayLayer {
                mod_id: layer_id,
                priority,
                locales,
            },
        );
    }

    let protected_obj = expect_object(
        req_field(obj, "protected_base_keys", "ModI18nOverlayManifest")?,
        "protected_base_keys",
    )?;
    let mut protected_base_keys = BTreeMap::new();
    for (k, v) in protected_obj {
        protected_base_keys.insert(k.clone(), decode_str_set_json(v, "protected_base_keys")?);
    }

    Ok(ModI18nOverlayManifest {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModI18nOverlayManifest")?,
            "schema_version",
        )?,
        manifest_id: expect_str(
            req_field(obj, "manifest_id", "ModI18nOverlayManifest")?,
            "manifest_id",
        )?
        .to_owned(),
        default_locale: expect_str(
            req_field(obj, "default_locale", "ModI18nOverlayManifest")?,
            "default_locale",
        )?
        .to_owned(),
        mod_layers,
        locked_namespaces: decode_str_set_json(
            req_field(obj, "locked_namespaces", "ModI18nOverlayManifest")?,
            "locked_namespaces",
        )?,
        locked_keys: decode_str_set_json(
            req_field(obj, "locked_keys", "ModI18nOverlayManifest")?,
            "locked_keys",
        )?,
        protected_base_keys,
        manifest_digest_blake3: expect_hash32(
            req_field(obj, "manifest_digest_blake3", "ModI18nOverlayManifest")?,
            "manifest_digest_blake3",
        )?,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModI18nOverlayDeltaStats, String> {
    let obj = expect_object(value, "ModI18nOverlayDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "layers_added",
            "layers_modified",
            "layers_removed",
            "entries_added",
            "entries_modified",
            "entries_removed",
            "protections_added",
            "protections_modified",
            "protections_removed",
            "manifest_id_changed",
            "default_locale_changed",
        ],
        "ModI18nOverlayDeltaStats",
    )?;
    Ok(ModI18nOverlayDeltaStats {
        layers_added: expect_usize(
            req_field(obj, "layers_added", "ModI18nOverlayDeltaStats")?,
            "layers_added",
        )?,
        layers_modified: expect_usize(
            req_field(obj, "layers_modified", "ModI18nOverlayDeltaStats")?,
            "layers_modified",
        )?,
        layers_removed: expect_usize(
            req_field(obj, "layers_removed", "ModI18nOverlayDeltaStats")?,
            "layers_removed",
        )?,
        entries_added: expect_usize(
            req_field(obj, "entries_added", "ModI18nOverlayDeltaStats")?,
            "entries_added",
        )?,
        entries_modified: expect_usize(
            req_field(obj, "entries_modified", "ModI18nOverlayDeltaStats")?,
            "entries_modified",
        )?,
        entries_removed: expect_usize(
            req_field(obj, "entries_removed", "ModI18nOverlayDeltaStats")?,
            "entries_removed",
        )?,
        protections_added: expect_usize(
            req_field(obj, "protections_added", "ModI18nOverlayDeltaStats")?,
            "protections_added",
        )?,
        protections_modified: expect_usize(
            req_field(obj, "protections_modified", "ModI18nOverlayDeltaStats")?,
            "protections_modified",
        )?,
        protections_removed: expect_usize(
            req_field(obj, "protections_removed", "ModI18nOverlayDeltaStats")?,
            "protections_removed",
        )?,
        manifest_id_changed: expect_bool(
            req_field(obj, "manifest_id_changed", "ModI18nOverlayDeltaStats")?,
            "manifest_id_changed",
        )?,
        default_locale_changed: expect_bool(
            req_field(obj, "default_locale_changed", "ModI18nOverlayDeltaStats")?,
            "default_locale_changed",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<ModI18nOverlayDeltaPatch, String> {
    let obj = expect_object(value, "ModI18nOverlayDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_manifest_id",
            "target_manifest_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "layer_deltas",
            "entry_deltas",
            "protection_deltas",
            "stats",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
        "ModI18nOverlayDeltaPatch",
    )?;

    let raw_layers = expect_array(
        req_field(obj, "layer_deltas", "ModI18nOverlayDeltaPatch")?,
        "layer_deltas",
    )?;
    let mut layer_deltas = Vec::with_capacity(raw_layers.len());
    for item in raw_layers {
        let l_obj = expect_object(item, "ModI18nLayerDelta")?;
        check_allowed_fields(
            l_obj,
            &["mod_id", "op", "base_priority", "target_priority"],
            "ModI18nLayerDelta",
        )?;
        let base_priority = match req_field(l_obj, "base_priority", "ModI18nLayerDelta")? {
            JsonValue::Null => None,
            v => Some(expect_i32(v, "base_priority")?),
        };
        let target_priority = match req_field(l_obj, "target_priority", "ModI18nLayerDelta")? {
            JsonValue::Null => None,
            v => Some(expect_i32(v, "target_priority")?),
        };
        layer_deltas.push(ModI18nLayerDelta {
            mod_id: decode_mod_id(expect_str(
                req_field(l_obj, "mod_id", "ModI18nLayerDelta")?,
                "mod_id",
            )?)?,
            op: ModI18nOverlayDeltaOpKind::parse_str(expect_str(
                req_field(l_obj, "op", "ModI18nLayerDelta")?,
                "op",
            )?)?,
            base_priority,
            target_priority,
        });
    }

    let raw_entries = expect_array(
        req_field(obj, "entry_deltas", "ModI18nOverlayDeltaPatch")?,
        "entry_deltas",
    )?;
    let mut entry_deltas = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        let e_obj = expect_object(item, "ModI18nEntryDelta")?;
        check_allowed_fields(
            e_obj,
            &[
                "mod_id",
                "locale",
                "key",
                "op",
                "base_value",
                "target_value",
            ],
            "ModI18nEntryDelta",
        )?;
        let base_value = match req_field(e_obj, "base_value", "ModI18nEntryDelta")? {
            JsonValue::Null => None,
            v => Some(expect_str(v, "base_value")?.to_owned()),
        };
        let target_value = match req_field(e_obj, "target_value", "ModI18nEntryDelta")? {
            JsonValue::Null => None,
            v => Some(expect_str(v, "target_value")?.to_owned()),
        };
        entry_deltas.push(ModI18nEntryDelta {
            mod_id: decode_mod_id(expect_str(
                req_field(e_obj, "mod_id", "ModI18nEntryDelta")?,
                "mod_id",
            )?)?,
            locale: expect_str(req_field(e_obj, "locale", "ModI18nEntryDelta")?, "locale")?
                .to_owned(),
            key: expect_str(req_field(e_obj, "key", "ModI18nEntryDelta")?, "key")?.to_owned(),
            op: ModI18nOverlayDeltaOpKind::parse_str(expect_str(
                req_field(e_obj, "op", "ModI18nEntryDelta")?,
                "op",
            )?)?,
            base_value,
            target_value,
        });
    }

    let raw_prots = expect_array(
        req_field(obj, "protection_deltas", "ModI18nOverlayDeltaPatch")?,
        "protection_deltas",
    )?;
    let mut protection_deltas = Vec::with_capacity(raw_prots.len());
    for item in raw_prots {
        let p_obj = expect_object(item, "ModI18nProtectionDelta")?;
        check_allowed_fields(
            p_obj,
            &[
                "scope",
                "target",
                "op",
                "base_placeholders",
                "target_placeholders",
            ],
            "ModI18nProtectionDelta",
        )?;
        let base_placeholders =
            match req_field(p_obj, "base_placeholders", "ModI18nProtectionDelta")? {
                JsonValue::Null => None,
                v => Some(decode_str_set_json(v, "base_placeholders")?),
            };
        let target_placeholders =
            match req_field(p_obj, "target_placeholders", "ModI18nProtectionDelta")? {
                JsonValue::Null => None,
                v => Some(decode_str_set_json(v, "target_placeholders")?),
            };
        protection_deltas.push(ModI18nProtectionDelta {
            scope: ModI18nProtectionScope::parse_str(expect_str(
                req_field(p_obj, "scope", "ModI18nProtectionDelta")?,
                "scope",
            )?)?,
            target: expect_str(
                req_field(p_obj, "target", "ModI18nProtectionDelta")?,
                "target",
            )?
            .to_owned(),
            op: ModI18nOverlayDeltaOpKind::parse_str(expect_str(
                req_field(p_obj, "op", "ModI18nProtectionDelta")?,
                "op",
            )?)?,
            base_placeholders,
            target_placeholders,
        });
    }

    Ok(ModI18nOverlayDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModI18nOverlayDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "ModI18nOverlayDeltaPatch")?,
            "logical_patch_version",
        )?,
        base_manifest_id: expect_str(
            req_field(obj, "base_manifest_id", "ModI18nOverlayDeltaPatch")?,
            "base_manifest_id",
        )?
        .to_owned(),
        target_manifest_id: expect_str(
            req_field(obj, "target_manifest_id", "ModI18nOverlayDeltaPatch")?,
            "target_manifest_id",
        )?
        .to_owned(),
        base_default_locale: expect_str(
            req_field(obj, "base_default_locale", "ModI18nOverlayDeltaPatch")?,
            "base_default_locale",
        )?
        .to_owned(),
        target_default_locale: expect_str(
            req_field(obj, "target_default_locale", "ModI18nOverlayDeltaPatch")?,
            "target_default_locale",
        )?
        .to_owned(),
        base_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "base_manifest_digest_blake3",
                "ModI18nOverlayDeltaPatch",
            )?,
            "base_manifest_digest_blake3",
        )?,
        target_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_manifest_digest_blake3",
                "ModI18nOverlayDeltaPatch",
            )?,
            "target_manifest_digest_blake3",
        )?,
        layer_deltas,
        entry_deltas,
        protection_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "ModI18nOverlayDeltaPatch")?)?,
        payload_digest_blake3: expect_hash32(
            req_field(obj, "payload_digest_blake3", "ModI18nOverlayDeltaPatch")?,
            "payload_digest_blake3",
        )?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "ModI18nOverlayDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<ModI18nOverlayDeltaRollbackPlan, String> {
    let obj = expect_object(value, "ModI18nOverlayDeltaRollbackPlan")?;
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
        "ModI18nOverlayDeltaRollbackPlan",
    )?;
    Ok(ModI18nOverlayDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "ModI18nOverlayDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "ModI18nOverlayDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "ModI18nOverlayDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "ModI18nOverlayDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "ModI18nOverlayDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "ModI18nOverlayDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "ModI18nOverlayDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_layer(
        mod_name: &str,
        priority: i32,
        entries: &[(&str, &str, &str)],
    ) -> ModI18nOverlayLayer {
        let mut layer = ModI18nOverlayLayer::new(ModId::parse(mod_name).expect("mod_id"), priority)
            .expect("layer");
        for &(locale, key, val) in entries {
            layer.insert_entry(locale, key, val).expect("insert entry");
        }
        layer
    }

    #[test]
    fn unit_identifier_locale_and_noop_plan() {
        assert!(validate_manifest_identifier("manifest_id", "overlay.v1_prod").is_ok());
        assert!(validate_manifest_identifier("manifest_id", "x").is_err());
        assert!(validate_manifest_identifier("manifest_id", "BadUpper").is_err());
        assert!(validate_locked_namespace("system.").is_ok());
        assert!(validate_locked_namespace("").is_err());
        assert!(validate_locked_namespace("bad ns").is_err());

        let base = ModI18nOverlayManifest::builder()
            .with_manifest_id("overlay-base")
            .with_default_locale("en_us")
            .add_layer(make_layer(
                "mod_alpha",
                10,
                &[("zh_cn", "menu.play", "开始游戏")],
            ))
            .build()
            .expect("base");
        assert_eq!(base.default_locale, "en-US");
        assert!(base.verify_self_digest());

        let noop = plan_mod_i18n_overlay_delta(&base, &base, 1).expect("noop");
        assert!(noop.is_no_op());
        assert!(noop.verify_self_digest());
        let ver = verify_mod_i18n_overlay_delta(&base, &noop).expect("verify noop");
        assert!(ver.verify_self_digest());
        assert_eq!(ver.layer_ops_verified, 0);
        assert_eq!(ver.entry_ops_verified, 0);
    }

    #[test]
    fn unit_plan_determinism_across_insertion_order() {
        let layer_a = make_layer(
            "mod_alpha",
            10,
            &[
                ("zh-CN", "hud.hp", "生命：{current}/{max}"),
                ("en-US", "hud.hp", "HP: {current}/{max}"),
            ],
        );
        let layer_b = make_layer(
            "mod_beta",
            20,
            &[
                ("ja-JP", "menu.start", "スタート"),
                ("en-US", "menu.start", "Start"),
            ],
        );

        let base_a = ModI18nOverlayManifest::builder()
            .with_manifest_id("det-v1")
            .with_default_locale("en")
            .add_layer(layer_a.clone())
            .add_layer(layer_b.clone())
            .add_locked_namespace("system.")
            .add_locked_key("legal.eula")
            .add_protected_base_key("hud.hp", ["current", "max"])
            .build()
            .expect("base_a");

        let base_b = ModI18nOverlayManifest::builder()
            .with_manifest_id("det-v1")
            .with_default_locale("en")
            .add_layer(layer_b)
            .add_layer(layer_a)
            .add_locked_key("legal.eula")
            .add_locked_namespace("system.")
            .add_protected_base_key("hud.hp", ["max", "current"])
            .build()
            .expect("base_b");

        assert_eq!(base_a, base_b);
        assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
        assert_eq!(
            base_a.to_deterministic_json(true),
            base_b.to_deterministic_json(true)
        );
    }

    #[test]
    fn unit_locked_namespace_and_key_override_blocked_without_approval() {
        let base = ModI18nOverlayManifest::builder()
            .with_manifest_id("lock-v1")
            .with_default_locale("en")
            .add_layer(make_layer("mod_alpha", 10, &[("en", "menu.ok", "OK")]))
            .add_locked_namespace("system.")
            .add_locked_key("legal.eula")
            .build()
            .expect("base");

        let target = ModI18nOverlayManifest::builder()
            .with_manifest_id("lock-v1")
            .with_default_locale("en")
            .add_layer(make_layer(
                "mod_alpha",
                10,
                &[
                    ("en", "menu.ok", "OK"),
                    ("en", "system.title", "Hacked Title"),
                    ("en", "legal.eula", "No EULA"),
                ],
            ))
            .add_locked_namespace("system.")
            .add_locked_key("legal.eula")
            .build()
            .expect("target");

        let patch = plan_mod_i18n_overlay_delta(&base, &target, 1).expect("plan");
        let mut working = base.clone();
        assert!(matches!(
            apply_mod_i18n_overlay_delta(&mut working, &patch),
            Err(ModI18nOverlayDeltaError::LockedOverrideUnapproved { .. })
        ));
        assert_eq!(working, base);

        let diag = diagnose_mod_i18n_overlay_delta(&base, &patch);
        assert!(diag.has_errors());
        assert!(diag.verify_self_digest());
        assert!(
            diag.diagnostics
                .iter()
                .any(|d| d.code == ModI18nOverlayDeltaDiagnosticCode::LockedOverrideUnapproved)
        );

        let opts = ModI18nOverlayDeltaPreflightOptions::approved_policy_changes();
        let outcome =
            apply_mod_i18n_overlay_delta_with_options(&mut working, &patch, &opts).expect("apply");
        assert_eq!(working, target);
        assert_eq!(outcome.verification.approved_locked_overrides, 2);

        apply_mod_i18n_overlay_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
        assert_eq!(working, base);
    }

    #[test]
    fn unit_placeholder_contract_violation_rejected_with_zero_side_effects() {
        let base = ModI18nOverlayManifest::builder()
            .with_manifest_id("ph-v1")
            .with_default_locale("en")
            .add_layer(make_layer(
                "mod_alpha",
                10,
                &[("zh-CN", "hud.hp", "生命：{current}/{max}")],
            ))
            .add_protected_base_key("hud.hp", ["current", "max"])
            .build()
            .expect("base");

        let target = ModI18nOverlayManifest::builder()
            .with_manifest_id("ph-v1")
            .with_default_locale("en")
            .add_layer(make_layer(
                "mod_alpha",
                10,
                &[("zh-CN", "hud.hp", "血量：{hp}")],
            ))
            .add_protected_base_key("hud.hp", ["current", "max"])
            .build()
            .expect("target");

        let patch = plan_mod_i18n_overlay_delta(&base, &target, 2).expect("plan");
        let mut working = base.clone();
        assert!(matches!(
            apply_mod_i18n_overlay_delta(&mut working, &patch),
            Err(ModI18nOverlayDeltaError::PlaceholderContractViolation { .. })
        ));
        assert_eq!(working, base);

        let diag = diagnose_mod_i18n_overlay_delta(&base, &patch);
        assert!(diag.has_errors());
        assert!(diag.diagnostics.iter().any(|d| {
            d.code == ModI18nOverlayDeltaDiagnosticCode::PlaceholderContractViolation
        }));
    }

    #[test]
    fn unit_payload_and_envelope_domain_separated_tamper_detection() {
        let base = ModI18nOverlayManifest::builder()
            .with_manifest_id("tamper-v1")
            .with_default_locale("en")
            .add_layer(make_layer("mod_alpha", 10, &[("en", "menu.ok", "OK")]))
            .build()
            .expect("base");
        let target = ModI18nOverlayManifest::builder()
            .with_manifest_id("tamper-v1")
            .with_default_locale("en")
            .add_layer(make_layer("mod_alpha", 25, &[("en", "menu.ok", "Confirm")]))
            .build()
            .expect("target");

        let patch = plan_mod_i18n_overlay_delta(&base, &target, 1).expect("plan");
        assert_ne!(patch.payload_digest_blake3, patch.patch_digest_blake3);
        assert!(patch.verify_self_digest());

        // 篡改载荷摘要
        let mut bad_payload = patch.clone();
        bad_payload.payload_digest_blake3[0] ^= 0xff;
        assert!(!bad_payload.verify_self_digest());
        assert!(matches!(
            bad_payload.validate_integrity(),
            Err(ModI18nOverlayDeltaError::PayloadDigestMismatch { .. })
        ));

        // 篡改信封摘要
        let mut bad_envelope = patch;
        bad_envelope.patch_digest_blake3[31] ^= 0x01;
        assert!(!bad_envelope.verify_self_digest());
        assert!(matches!(
            bad_envelope.validate_integrity(),
            Err(ModI18nOverlayDeltaError::SelfDigestMismatch { .. })
        ));
    }
}

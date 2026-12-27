//! 多语言资产变体清单快照与有界历史回滚原子存储引擎（Spec #297）。
//!
//! 本模块提供确定性、零墙钟、抗崩溃的多语言资产变体清单快照持久化、两版差异对比与损坏隔离恢复能力：
//! - 严格变体清单快照模式（[`I18nVariantManifestSnapshot`]、[`I18nVariantEntry`]、[`I18nVariantOrigin`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version` 与显式单调逻辑序号 `snapshot_seq`（零墙钟）、
//!   虚拟路径安全校验（拒绝路径穿越、绝对路径与保留命名空间）、BCP-47 语言标签校验、域隔离 BLAKE3
//!   目录指纹（`catalog_blake3_hex`）与整档完整性摘要（`content_blake3_hex`）双重防篡改校验；
//! - 原子保存与有界历史版本环（[`I18nVariantStore`]），采用临时文件写入 + `sync_all` + `.bak` 备份 +
//!   原子重命名替换 + 回读校验机制，超过 `max_history` 容量上限时按最旧逻辑序号确定性淘汰；
//! - 支持按逻辑快照序号回滚至历史版本（[`I18nVariantStore::rollback_to_sequence`]）、任意两版清单的
//!   资产变体增删改与纯整数语言覆盖率差异对比（[`diff_i18n_variant_snapshots`]，零浮点）；
//! - 损坏/篡改自动隔离与安全降级恢复（[`I18nVariantStore::recover`]、[`I18nVariantStore::load_active_safe`]），
//!   检测文件损坏、篡改或不支持的 schema 版本时按确定性哈希文件名隔离坏文件至 `quarantine/`，并自动从
//!   `.bak` 备份或最新有效历史版本安全降级恢复；
//! - 规范 LF 结尾 RON / JSON 往返编解码与 `*_into(&mut String)` 复用缓冲逐字节一致导出接口。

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
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 多语言资产变体清单快照当前支持的模式版本号。
pub const I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// 默认多语言资产变体清单存储子目录名。
pub const I18N_VARIANT_STORE_DIR_NAME: &str = "i18n_variant_snapshots";

/// 当前生效的多语言资产变体清单快照文件名。
pub const I18N_VARIANT_ACTIVE_FILE_NAME: &str = "active_variant_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_VARIANT_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_VARIANT_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_VARIANT_FILE_EXTENSION: &str = ".variant.ron";

/// 原子替换备份文件后缀。
pub const I18N_VARIANT_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_VARIANT_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_VARIANT_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 变体目录集合内容 BLAKE3 域隔离前缀（与序号/元数据无关）。
pub const I18N_VARIANT_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-catalog:v1\0";

/// 快照文档整体完整性 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-snapshot:v1\0";

/// 两版清单差异报告 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_DIFF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:i18n-variant-diff:v1\0";

/// 单个快照允许的最大变体条目数。
pub const I18N_VARIANT_MAX_ENTRIES: usize = 4096;

/// 默认有界历史版本保留上限。
pub const I18N_VARIANT_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_VARIANT_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_VARIANT_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_VARIANT_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_VARIANT_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 挂载源标识符允许的最大长度。
pub const I18N_VARIANT_MAX_MOUNT_ID_LEN: usize = 128;

/// 纯整数语言覆盖率基点满值（100.00% = 10_000 bps）。
pub const I18N_VARIANT_COVERAGE_BPS_SCALE: u32 = 10_000;

const MAX_VIRTUAL_PATH_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 保留虚拟路径命名空间前缀（禁止普通资产变体占用）。
const RESERVED_VIRTUAL_PATH_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/", "meta/"];

/// 多语言资产变体清单快照存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型标识。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 逻辑快照序号非法（必须 >= 1 或发生溢出）。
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
    /// 虚拟路径非法（空串、绝对路径、路径穿越、反斜杠或控制字符）。
    InvalidVirtualPath {
        /// 字段名称。
        field: &'static str,
        /// 原始非法路径。
        raw_path: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 虚拟路径命中保留命名空间。
    ReservedVirtualPath {
        /// 字段名称。
        field: &'static str,
        /// 规范化后的保留路径。
        path: String,
    },
    /// 语言标签不符合 BCP-47 规范。
    InvalidLocale {
        /// 字段名称。
        field: &'static str,
        /// 原始非法语言标签。
        locale: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 挂载源标识符非法。
    InvalidMountId {
        /// 原始非法挂载源标识符。
        mount_id: String,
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
    /// 同一 `(logical_path, locale_tag)` 变体条目重复。
    DuplicateVariantEntry {
        /// 逻辑资产路径。
        logical_path: String,
        /// 规范化语言标签。
        locale_tag: String,
    },
    /// 同一逻辑资产路径对应的资产类别前后不一致。
    AssetKindMismatch {
        /// 逻辑资产路径。
        logical_path: String,
        /// 既有资产类别。
        existing: I18nVariantAssetKind,
        /// 冲突资产类别。
        incoming: I18nVariantAssetKind,
    },
    /// 变体条目未按 `(logical_path, locale_tag)` 严格升序排列。
    EntriesNotCanonical {
        /// 前一项键描述。
        previous_key: String,
        /// 乱序项键描述。
        out_of_order_key: String,
    },
    /// 条目数或载荷大小超出上限。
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

impl I18nVariantStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "I18N_VARIANT_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "I18N_VARIANT_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "I18N_VARIANT_NON_MONOTONIC_SEQUENCE",
            Self::InvalidVirtualPath { .. } => "I18N_VARIANT_INVALID_VIRTUAL_PATH",
            Self::ReservedVirtualPath { .. } => "I18N_VARIANT_RESERVED_VIRTUAL_PATH",
            Self::InvalidLocale { .. } => "I18N_VARIANT_INVALID_LOCALE",
            Self::InvalidMountId { .. } => "I18N_VARIANT_INVALID_MOUNT_ID",
            Self::InvalidDigestHex { .. } => "I18N_VARIANT_INVALID_DIGEST_HEX",
            Self::DuplicateVariantEntry { .. } => "I18N_VARIANT_DUPLICATE_ENTRY",
            Self::AssetKindMismatch { .. } => "I18N_VARIANT_ASSET_KIND_MISMATCH",
            Self::EntriesNotCanonical { .. } => "I18N_VARIANT_ENTRIES_NOT_CANONICAL",
            Self::LimitExceeded { .. } => "I18N_VARIANT_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "I18N_VARIANT_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "I18N_VARIANT_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "I18N_VARIANT_SNAPSHOT_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "I18N_VARIANT_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "I18N_VARIANT_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "I18N_VARIANT_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "I18N_VARIANT_RON_CODEC",
            Self::JsonCodec { .. } => "I18N_VARIANT_JSON_CODEC",
            Self::RolledBack { .. } => "I18N_VARIANT_ROLLED_BACK",
            Self::CrashSimulated { .. } => "I18N_VARIANT_CRASH_SIMULATED",
            Self::Io { .. } => "I18N_VARIANT_IO",
        }
    }
}

impl fmt::Display for I18nVariantStoreError {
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
            Self::InvalidVirtualPath {
                field,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid virtual path `{raw_path}` in `{field}`: {reason}"
            ),
            Self::ReservedVirtualPath { field, path } => {
                write!(
                    f,
                    "virtual path `{path}` in `{field}` targets a reserved namespace"
                )
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount_id `{mount_id}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
            ),
            Self::DuplicateVariantEntry {
                logical_path,
                locale_tag,
            } => write!(
                f,
                "duplicate i18n asset variant entry for `{logical_path}` [{locale_tag}]"
            ),
            Self::AssetKindMismatch {
                logical_path,
                existing,
                incoming,
            } => write!(
                f,
                "asset kind mismatch for `{logical_path}`: existing {existing:?}, incoming {incoming:?}"
            ),
            Self::EntriesNotCanonical {
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "variant entries are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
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
            Self::SnapshotNotFound { sequence } => {
                write!(
                    f,
                    "i18n variant manifest snapshot sequence {sequence} not found"
                )
            }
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

impl std::error::Error for I18nVariantStoreError {}

/// 多语言资产变体类别（与 `unbound-engine-assets` 变体模型语义对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantAssetKind {
    /// 贴图或图标资产。
    Texture,
    /// 配音或音效资产。
    Audio,
    /// 界面布局或样式资产。
    Layout,
    /// 叙事脚本或对话图资产。
    Narrative,
    /// 字幕轨道资产。
    Subtitle,
}

impl I18nVariantAssetKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Texture => "Texture",
            Self::Audio => "Audio",
            Self::Layout => "Layout",
            Self::Narrative => "Narrative",
            Self::Subtitle => "Subtitle",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Texture => 1,
            Self::Audio => 2,
            Self::Layout => 3,
            Self::Narrative => 4,
            Self::Subtitle => 5,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nVariantStoreError> {
        match raw {
            "Texture" => Ok(Self::Texture),
            "Audio" => Ok(Self::Audio),
            "Layout" => Ok(Self::Layout),
            "Narrative" => Ok(Self::Narrative),
            "Subtitle" => Ok(Self::Subtitle),
            other => Err(json_err(
                context,
                format!("unknown I18nVariantAssetKind `{other}`"),
            )),
        }
    }
}

/// 变体来源挂载层级（与虚拟挂载层语义对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantLayerTier {
    /// 基础游戏内容层。
    Base,
    /// 官方扩展包层（带层级优先级）。
    Dlc(i32),
    /// 社区 Mod 层（带层级优先级）。
    Mod(i32),
    /// 热修复补丁层（带层级优先级）。
    Patch(i32),
}

/// 变体来源元数据。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantOrigin {
    /// 挂载源唯一标识（如 `base`、`dlc.voice_jp`、`mod.tw_pack`）。
    pub mount_id: String,
    /// 挂载层级。
    pub tier: I18nVariantLayerTier,
    /// 层内排序优先级。
    pub priority: i32,
}

impl I18nVariantOrigin {
    /// 构造并校验变体来源元数据。
    pub fn new(
        mount_id: impl Into<String>,
        tier: I18nVariantLayerTier,
        priority: i32,
    ) -> Result<Self, I18nVariantStoreError> {
        let origin = Self {
            mount_id: mount_id.into(),
            tier,
            priority,
        };
        origin.validate()?;
        Ok(origin)
    }

    /// 校验来源字段合法性。
    pub fn validate(&self) -> Result<(), I18nVariantStoreError> {
        if self.mount_id.is_empty() {
            return Err(I18nVariantStoreError::InvalidMountId {
                mount_id: self.mount_id.clone(),
                reason: String::from("mount_id must not be empty"),
            });
        }
        if self.mount_id.len() > I18N_VARIANT_MAX_MOUNT_ID_LEN {
            return Err(I18nVariantStoreError::InvalidMountId {
                mount_id: self.mount_id.clone(),
                reason: format!("mount_id exceeds max length {I18N_VARIANT_MAX_MOUNT_ID_LEN}"),
            });
        }
        if self
            .mount_id
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(I18nVariantStoreError::InvalidMountId {
                mount_id: self.mount_id.clone(),
                reason: String::from("mount_id must not contain whitespace or control chars"),
            });
        }
        Ok(())
    }
}

/// 单条已生效的多语言资产变体记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantEntry {
    /// 规范化逻辑资产路径（如 `ui/title.png`）。
    pub logical_path: String,
    /// 资产变体类别。
    pub kind: I18nVariantAssetKind,
    /// 规范化 BCP-47 语言标签（如 `en-US`、`zh-Hant-TW`）。
    pub locale_tag: String,
    /// 规范化实际变体虚拟路径（如 `ui/l10n/zh-Hant-TW/title.png`）。
    pub variant_path: String,
    /// 胜出挂载层来源。
    pub origin: I18nVariantOrigin,
    /// 变体文件内容 64 位小写十六进制 BLAKE3 摘要。
    pub blake3_hex: String,
    /// 变体文件字节大小。
    pub byte_size: u64,
}

impl I18nVariantEntry {
    /// 构造并规范化校验一条多语言资产变体记录。
    pub fn new(
        logical_path: impl AsRef<str>,
        kind: I18nVariantAssetKind,
        locale_tag: impl AsRef<str>,
        variant_path: impl AsRef<str>,
        origin: I18nVariantOrigin,
        blake3_hex: impl Into<String>,
        byte_size: u64,
    ) -> Result<Self, I18nVariantStoreError> {
        let logical_path =
            normalize_and_validate_virtual_path("logical_path", logical_path.as_ref())?;
        let locale_tag = validate_variant_locale("locale_tag", locale_tag.as_ref())?;
        let variant_path =
            normalize_and_validate_virtual_path("variant_path", variant_path.as_ref())?;
        origin.validate()?;
        let blake3_hex = blake3_hex.into();
        validate_digest_hex("blake3_hex", &blake3_hex)?;
        Ok(Self {
            logical_path,
            kind,
            locale_tag,
            variant_path,
            origin,
            blake3_hex,
            byte_size,
        })
    }

    /// 校验条目所有字段及规范化约束。
    pub fn validate(&self) -> Result<(), I18nVariantStoreError> {
        let norm_logical = normalize_and_validate_virtual_path("logical_path", &self.logical_path)?;
        if norm_logical != self.logical_path {
            return Err(I18nVariantStoreError::InvalidVirtualPath {
                field: "logical_path",
                raw_path: self.logical_path.clone(),
                reason: format!("expected canonical normalized path `{norm_logical}`"),
            });
        }
        let norm_locale = validate_variant_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(I18nVariantStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("expected canonical locale `{norm_locale}`"),
            });
        }
        let norm_variant = normalize_and_validate_virtual_path("variant_path", &self.variant_path)?;
        if norm_variant != self.variant_path {
            return Err(I18nVariantStoreError::InvalidVirtualPath {
                field: "variant_path",
                raw_path: self.variant_path.clone(),
                reason: format!("expected canonical normalized path `{norm_variant}`"),
            });
        }
        self.origin.validate()?;
        validate_digest_hex("blake3_hex", &self.blake3_hex)?;
        Ok(())
    }
}

/// 多语言资产变体清单持久化快照文档（零墙钟、域分离 BLAKE3 防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantManifestSnapshot {
    /// 模式版本号（当前固定为 [`I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 默认回退语言标签（规范化 BCP-47）。
    pub default_locale: String,
    /// 已注册逻辑资产路径及其期望类别（按路径有序）。
    pub registered_assets: BTreeMap<String, I18nVariantAssetKind>,
    /// 已生效的多语言资产变体条目（按 `(logical_path, locale_tag)` 严格升序排列）。
    pub entries: Vec<I18nVariantEntry>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 仅覆盖变体清单内容（`default_locale` + `registered_assets` + `entries`）的域分离 BLAKE3 摘要。
    pub catalog_blake3_hex: String,
    /// 覆盖整份快照文档的域分离 BLAKE3 完整性摘要。
    pub content_blake3_hex: String,
}

impl I18nVariantManifestSnapshot {
    /// 构造一份规范化排序并带完整双摘要的多语言资产变体清单快照。
    pub fn new(
        snapshot_seq: u64,
        default_locale: impl AsRef<str>,
        registered_assets: BTreeMap<String, I18nVariantAssetKind>,
        entries: Vec<I18nVariantEntry>,
    ) -> Result<Self, I18nVariantStoreError> {
        Self::with_metadata(
            snapshot_seq,
            default_locale,
            registered_assets,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化多语言资产变体清单快照（跨输入顺序确定性）。
    pub fn with_metadata(
        snapshot_seq: u64,
        default_locale: impl AsRef<str>,
        registered_assets: BTreeMap<String, I18nVariantAssetKind>,
        entries: Vec<I18nVariantEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, I18nVariantStoreError> {
        if snapshot_seq == 0 {
            return Err(I18nVariantStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let default_locale = validate_variant_locale("default_locale", default_locale.as_ref())?;

        if registered_assets.len() > I18N_VARIANT_MAX_ENTRIES {
            return Err(I18nVariantStoreError::LimitExceeded {
                field: "registered_assets",
                actual: registered_assets.len(),
                max_allowed: I18N_VARIANT_MAX_ENTRIES,
            });
        }
        let mut normalized_registered = BTreeMap::new();
        for (raw_path, kind) in registered_assets {
            let norm_path = normalize_and_validate_virtual_path("registered_assets", &raw_path)?;
            if let Some(&existing) = normalized_registered.get(&norm_path)
                && existing != kind
            {
                return Err(I18nVariantStoreError::AssetKindMismatch {
                    logical_path: norm_path,
                    existing,
                    incoming: kind,
                });
            }
            normalized_registered.insert(norm_path, kind);
        }

        if entries.len() > I18N_VARIANT_MAX_ENTRIES {
            return Err(I18nVariantStoreError::LimitExceeded {
                field: "entries",
                actual: entries.len(),
                max_allowed: I18N_VARIANT_MAX_ENTRIES,
            });
        }

        let mut normalized_entries = Vec::with_capacity(entries.len());
        for entry in entries {
            let normalized = I18nVariantEntry::new(
                &entry.logical_path,
                entry.kind,
                &entry.locale_tag,
                &entry.variant_path,
                entry.origin,
                entry.blake3_hex,
                entry.byte_size,
            )?;
            normalized_entries.push(normalized);
        }

        normalized_entries.sort_by(|a, b| {
            a.logical_path
                .cmp(&b.logical_path)
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
        });

        let mut snapshot = Self {
            schema_version: I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
            snapshot_seq,
            default_locale,
            registered_assets: normalized_registered,
            entries: normalized_entries,
            tags,
            metadata,
            catalog_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    /// 计算域分离变体目录内容 BLAKE3 32 字节摘要。
    pub fn compute_catalog_digest(&self) -> Result<[u8; 32], I18nVariantStoreError> {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_VARIANT_CATALOG_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.default_locale);

        encode_len(&mut scratch, self.registered_assets.len());
        for (path, kind) in &self.registered_assets {
            encode_str(&mut scratch, path);
            scratch.push(kind.digest_tag());
        }

        encode_len(&mut scratch, self.entries.len());
        for entry in &self.entries {
            encode_variant_entry(&mut scratch, entry);
        }

        Ok(*blake3::hash(&scratch).as_bytes())
    }

    /// 计算域分离变体目录内容 64 位小写十六进制 BLAKE3 摘要。
    pub fn compute_catalog_blake3_hex(&self) -> Result<String, I18nVariantStoreError> {
        let digest = self.compute_catalog_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 计算域分离整档快照完整性 BLAKE3 32 字节摘要。
    pub fn compute_content_digest(&self) -> Result<[u8; 32], I18nVariantStoreError> {
        let catalog_hex = self.compute_catalog_blake3_hex()?;
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_VARIANT_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &self.default_locale);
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

        Ok(*blake3::hash(&scratch).as_bytes())
    }

    /// 计算域分离整档快照完整性 64 位小写十六进制 BLAKE3 摘要。
    pub fn compute_content_blake3_hex(&self) -> Result<String, I18nVariantStoreError> {
        let digest = self.compute_content_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 完整校验快照的 schema 版本、字段合法性、规范排序与双 BLAKE3 防篡改摘要。
    pub fn validate(&self) -> Result<(), I18nVariantStoreError> {
        self.validate_fields()?;
        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_catalog = self.compute_catalog_blake3_hex()?;
        if self.catalog_blake3_hex != expected_catalog {
            return Err(I18nVariantStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} catalog_blake3_hex", self.snapshot_seq),
                expected: expected_catalog,
                actual: self.catalog_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex()?;
        if self.content_blake3_hex != expected_content {
            return Err(I18nVariantStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), I18nVariantStoreError> {
        if self.schema_version != I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION {
            return Err(I18nVariantStoreError::UnsupportedSchemaVersion {
                kind: "i18n_variant_manifest_snapshot",
                found: self.schema_version,
                expected: I18N_VARIANT_SNAPSHOT_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(I18nVariantStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        let norm_default = validate_variant_locale("default_locale", &self.default_locale)?;
        if norm_default != self.default_locale {
            return Err(I18nVariantStoreError::InvalidLocale {
                field: "default_locale",
                locale: self.default_locale.clone(),
                reason: format!("expected canonical locale `{norm_default}`"),
            });
        }
        if self.registered_assets.len() > I18N_VARIANT_MAX_ENTRIES {
            return Err(I18nVariantStoreError::LimitExceeded {
                field: "registered_assets",
                actual: self.registered_assets.len(),
                max_allowed: I18N_VARIANT_MAX_ENTRIES,
            });
        }
        for path in self.registered_assets.keys() {
            let norm = normalize_and_validate_virtual_path("registered_assets", path)?;
            if norm != *path {
                return Err(I18nVariantStoreError::InvalidVirtualPath {
                    field: "registered_assets",
                    raw_path: path.clone(),
                    reason: format!("expected canonical normalized path `{norm}`"),
                });
            }
        }
        if self.entries.len() > I18N_VARIANT_MAX_ENTRIES {
            return Err(I18nVariantStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: I18N_VARIANT_MAX_ENTRIES,
            });
        }

        let mut logical_kinds: BTreeMap<&str, I18nVariantAssetKind> = self
            .registered_assets
            .iter()
            .map(|(k, v)| (k.as_str(), *v))
            .collect();

        for (idx, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if let Some(&existing) = logical_kinds.get(entry.logical_path.as_str()) {
                if existing != entry.kind {
                    return Err(I18nVariantStoreError::AssetKindMismatch {
                        logical_path: entry.logical_path.clone(),
                        existing,
                        incoming: entry.kind,
                    });
                }
            } else {
                logical_kinds.insert(entry.logical_path.as_str(), entry.kind);
            }

            if idx > 0 {
                let prev = &self.entries[idx - 1];
                let prev_key = (prev.logical_path.as_str(), prev.locale_tag.as_str());
                let cur_key = (entry.logical_path.as_str(), entry.locale_tag.as_str());
                match prev_key.cmp(&cur_key) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(I18nVariantStoreError::DuplicateVariantEntry {
                            logical_path: entry.logical_path.clone(),
                            locale_tag: entry.locale_tag.clone(),
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(I18nVariantStoreError::EntriesNotCanonical {
                            previous_key: format!("{}[{}]", prev.logical_path, prev.locale_tag),
                            out_of_order_key: format!(
                                "{}[{}]",
                                entry.logical_path, entry.locale_tag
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

    /// 返回快照涵盖的所有去重逻辑资产路径（`registered_assets` ∪ `entries`）。
    #[must_use]
    pub fn all_logical_assets(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.registered_assets.keys().cloned().collect();
        for entry in &self.entries {
            out.insert(entry.logical_path.clone());
        }
        out
    }

    /// 返回快照涉及的所有去重语言标签（含 `default_locale` 及所有条目语言）。
    #[must_use]
    pub fn all_locales(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        out.insert(self.default_locale.clone());
        for entry in &self.entries {
            out.insert(entry.locale_tag.clone());
        }
        out
    }

    /// 计算各语言的纯整数变体覆盖率统计（零浮点）。
    #[must_use]
    pub fn locale_coverage_summary(&self) -> BTreeMap<String, I18nLocaleCoverageMetrics> {
        compute_locale_coverage_map(self, &self.all_locales())
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, I18nVariantStoreError> {
        to_canonical_i18n_variant_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), I18nVariantStoreError> {
        to_canonical_i18n_variant_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, I18nVariantStoreError> {
        to_canonical_i18n_variant_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), I18nVariantStoreError> {
        to_canonical_i18n_variant_snapshot_json_into(self, out)
    }
}

/// 资产变体差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantDiffKind {
    /// 新增变体条目。
    Added,
    /// 移除变体条目。
    Removed,
    /// 修改变体条目（路径、来源、摘要、类别或字节大小变更）。
    Modified,
}

impl I18nVariantDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 单条资产变体差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantEntryDiff {
    /// 逻辑资产路径。
    pub logical_path: String,
    /// 语言标签。
    pub locale_tag: String,
    /// 差异类型。
    pub kind: I18nVariantDiffKind,
    /// 变更前条目（`Added` 时为 `None`）。
    pub before: Option<I18nVariantEntry>,
    /// 变更后条目（`Removed` 时为 `None`）。
    pub after: Option<I18nVariantEntry>,
}

/// 单个语言的纯整数覆盖率统计（零浮点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCoverageMetrics {
    /// 语言标签。
    pub locale_tag: String,
    /// 快照逻辑资产总数。
    pub total_assets: usize,
    /// 该语言具备显式变体的逻辑资产数。
    pub covered_assets: usize,
    /// 该语言缺失显式变体的逻辑资产数。
    pub missing_assets: usize,
    /// 纯整数覆盖率基点（`0..=10_000`，其中 `10_000` 表示 100.00%）。
    pub coverage_bps: u32,
    /// 该语言下所有变体文件的总字节数。
    pub total_bytes: u64,
}

/// 单个语言在两版快照之间的纯整数覆盖率变化量（零浮点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCoverageDiff {
    /// 语言标签。
    pub locale_tag: String,
    /// 基准版覆盖率统计。
    pub before: I18nLocaleCoverageMetrics,
    /// 目标版覆盖率统计。
    pub after: I18nLocaleCoverageMetrics,
    /// 覆盖资产数净变化（`after - before`）。
    pub covered_assets_delta: i64,
    /// 缺失资产数净变化（`after - before`）。
    pub missing_assets_delta: i64,
    /// 覆盖率基点净变化（`after - before`，纯整数 bps）。
    pub coverage_bps_delta: i32,
    /// 变体总字节数净变化（`after - before`，饱和至 `i64` 范围）。
    pub total_bytes_delta: i64,
}

/// 两版多语言资产变体清单快照的结构化差异报告（纯整数、确定性摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantManifestDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准快照变体目录 BLAKE3 摘要。
    pub from_catalog_blake3_hex: String,
    /// 目标快照变体目录 BLAKE3 摘要。
    pub to_catalog_blake3_hex: String,
    /// 新增变体条目数。
    pub added_count: usize,
    /// 移除变体条目数。
    pub removed_count: usize,
    /// 修改变体条目数。
    pub modified_count: usize,
    /// 保持不变的变体条目数。
    pub unchanged_count: usize,
    /// 按 `(logical_path, locale_tag)` 规范排序的逐条差异列表。
    pub entry_diffs: Vec<I18nVariantEntryDiff>,
    /// 按语言标签有序的纯整数覆盖率差异映射。
    pub locale_coverage_diffs: BTreeMap<String, I18nLocaleCoverageDiff>,
    /// 覆盖整个差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nVariantManifestDiff {
    /// 判断两版变体条目是否完全无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entry_diffs.is_empty()
    }
}

/// 对比任意两版多语言资产变体清单快照的增删改与纯整数语言覆盖率差异（零浮点）。
pub fn diff_i18n_variant_snapshots(
    before: &I18nVariantManifestSnapshot,
    after: &I18nVariantManifestSnapshot,
) -> Result<I18nVariantManifestDiff, I18nVariantStoreError> {
    before.validate()?;
    after.validate()?;

    let mut before_map: BTreeMap<(&str, &str), &I18nVariantEntry> = BTreeMap::new();
    for entry in &before.entries {
        before_map.insert(
            (entry.logical_path.as_str(), entry.locale_tag.as_str()),
            entry,
        );
    }

    let mut after_map: BTreeMap<(&str, &str), &I18nVariantEntry> = BTreeMap::new();
    for entry in &after.entries {
        after_map.insert(
            (entry.logical_path.as_str(), entry.locale_tag.as_str()),
            entry,
        );
    }

    let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    all_keys.extend(before_map.keys().copied());
    all_keys.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;

    for key in all_keys {
        match (before_map.get(&key), after_map.get(&key)) {
            (None, Some(&after_entry)) => {
                added_count += 1;
                entry_diffs.push(I18nVariantEntryDiff {
                    logical_path: after_entry.logical_path.clone(),
                    locale_tag: after_entry.locale_tag.clone(),
                    kind: I18nVariantDiffKind::Added,
                    before: None,
                    after: Some(after_entry.clone()),
                });
            }
            (Some(&before_entry), None) => {
                removed_count += 1;
                entry_diffs.push(I18nVariantEntryDiff {
                    logical_path: before_entry.logical_path.clone(),
                    locale_tag: before_entry.locale_tag.clone(),
                    kind: I18nVariantDiffKind::Removed,
                    before: Some(before_entry.clone()),
                    after: None,
                });
            }
            (Some(&before_entry), Some(&after_entry)) => {
                if before_entry == after_entry {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(I18nVariantEntryDiff {
                        logical_path: before_entry.logical_path.clone(),
                        locale_tag: before_entry.locale_tag.clone(),
                        kind: I18nVariantDiffKind::Modified,
                        before: Some(before_entry.clone()),
                        after: Some(after_entry.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut union_locales = before.all_locales();
    union_locales.extend(after.all_locales());

    let before_cov = compute_locale_coverage_map(before, &union_locales);
    let after_cov = compute_locale_coverage_map(after, &union_locales);

    let mut locale_coverage_diffs = BTreeMap::new();
    for locale in union_locales {
        if let (Some(b), Some(a)) = (before_cov.get(&locale), after_cov.get(&locale)) {
            let covered_assets_delta = saturating_usize_diff(a.covered_assets, b.covered_assets);
            let missing_assets_delta = saturating_usize_diff(a.missing_assets, b.missing_assets);
            let coverage_bps_delta =
                i32::try_from(i64::from(a.coverage_bps) - i64::from(b.coverage_bps)).unwrap_or(0);
            let total_bytes_delta = saturating_u64_diff(a.total_bytes, b.total_bytes);

            locale_coverage_diffs.insert(
                locale.clone(),
                I18nLocaleCoverageDiff {
                    locale_tag: locale,
                    before: b.clone(),
                    after: a.clone(),
                    covered_assets_delta,
                    missing_assets_delta,
                    coverage_bps_delta,
                    total_bytes_delta,
                },
            );
        }
    }

    let mut diff = I18nVariantManifestDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_catalog_blake3_hex: before.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: after.catalog_blake3_hex.clone(),
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        locale_coverage_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantStoreConfig {
    /// 有界历史版本保留上限（`1..=I18N_VARIANT_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=I18N_VARIANT_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for I18nVariantStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_VARIANT_DEFAULT_MAX_HISTORY,
            max_quarantine_files: I18N_VARIANT_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl I18nVariantStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), I18nVariantStoreError> {
        if self.max_history == 0 || self.max_history > I18N_VARIANT_MAX_HISTORY_LIMIT {
            return Err(I18nVariantStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_VARIANT_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > I18N_VARIANT_MAX_QUARANTINE_LIMIT
        {
            return Err(I18nVariantStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: I18N_VARIANT_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nVariantFaultInjection {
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
pub struct I18nVariantSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 默认回退语言。
    pub default_locale: String,
    /// 已注册逻辑资产数。
    pub registered_asset_count: usize,
    /// 变体条目总数。
    pub variant_entry_count: usize,
    /// 涉及语言数。
    pub locale_count: usize,
    /// 变体目录摘要。
    pub catalog_blake3_hex: String,
    /// 整档快照摘要。
    pub content_blake3_hex: String,
}

impl I18nVariantSnapshotSummary {
    fn from_snapshot(snapshot: &I18nVariantManifestSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            default_locale: snapshot.default_locale.clone(),
            registered_asset_count: snapshot.registered_assets.len(),
            variant_entry_count: snapshot.entries.len(),
            locale_count: snapshot.all_locales().len(),
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 保存前处于激活状态的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 变体目录 BLAKE3 摘要。
    pub catalog_blake3_hex: String,
    /// 整档快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 本次因超出 `max_history` 被确定性淘汰的最旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 保存后磁盘保留的历史版本总数。
    pub retained_history_count: usize,
}

/// 回滚至历史版本后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效快照的目录摘要。
    pub catalog_blake3_hex: String,
    /// 回滚后生效快照的整档摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantQuarantineRecord {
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
pub enum I18nVariantActiveRecoverySource {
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
pub struct I18nVariantRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: I18nVariantActiveRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nVariantQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl I18nVariantRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nVariantActiveRecoverySource::BackupFile
                    | I18nVariantActiveRecoverySource::LatestValidHistory
                    | I18nVariantActiveRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<I18nVariantManifestSnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<I18nVariantRecoveryReport>,
}

/// 多语言资产变体清单快照与有界历史回滚原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nVariantStore {
    root: PathBuf,
    config: I18nVariantStoreConfig,
}

impl I18nVariantStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: I18nVariantStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: I18nVariantStoreConfig,
    ) -> Result<Self, I18nVariantStoreError> {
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
    pub const fn config(&self) -> I18nVariantStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(I18N_VARIANT_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(I18N_VARIANT_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(I18N_VARIANT_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir()
            .join(format!("seq_{sequence:020}{I18N_VARIANT_FILE_EXTENSION}"))
    }

    /// 原子保存并激活新的多语言资产变体清单快照，并维护有界历史版本环。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nVariantManifestSnapshot,
    ) -> Result<I18nVariantSaveReport, I18nVariantStoreError> {
        self.save_snapshot_with_fault(snapshot, I18nVariantFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nVariantManifestSnapshot,
        fault: I18nVariantFaultInjection,
    ) -> Result<I18nVariantSaveReport, I18nVariantStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(I18nVariantStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        // 1. 先原子落盘历史快照文件并回读校验
        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        // 2. 再原子替换当前激活快照（含 .bak 备份、故障注入与回读校验）
        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_digest = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_i18n_variant_snapshot",
            fault,
            |bytes, path| {
                let parsed =
                    parse_i18n_variant_snapshot_ron_bytes(bytes, &path.display().to_string())?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.content_blake3_hex != expected_digest
                {
                    return Err(I18nVariantStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={expected_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            // 若在替换生效前或替换期间干净回滚，清理本次新建的孤立历史文件
            if matches!(err, I18nVariantStoreError::RolledBack { .. }) && history_path.exists() {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        // 3. 按最旧逻辑序号确定性裁剪超限历史版本（绝不裁剪刚激活的版本）
        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(I18nVariantSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            catalog_blake3_hex: snapshot.catalog_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    /// 严格加载当前生效的激活快照（若文件损坏或被篡改直接返回错误，不修改磁盘）。
    pub fn load_active(
        &self,
    ) -> Result<Option<I18nVariantManifestSnapshot>, I18nVariantStoreError> {
        let active_path = self.active_snapshot_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot(&active_path, None)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前激活快照：若文件损坏、篡改或 schema 不兼容，自动隔离坏文件并安全降级恢复。
    pub fn load_active_safe(&self) -> Result<I18nVariantSafeLoadOutcome, I18nVariantStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(I18nVariantSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                // 若主文件缺失但存在 .bak 或历史，触发恢复检查
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(I18nVariantSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(I18nVariantSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(I18nVariantSafeLoadOutcome {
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
    ) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
        if sequence == 0 {
            return Err(I18nVariantStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(I18nVariantStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(&self) -> Result<Vec<I18nVariantSnapshotSummary>, I18nVariantStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(I18nVariantSnapshotSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效清单至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<I18nVariantRollbackReport, I18nVariantStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, I18nVariantFaultInjection::None)
    }

    /// 带确定性故障注入的原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: I18nVariantFaultInjection,
    ) -> Result<I18nVariantRollbackReport, I18nVariantStoreError> {
        if target_seq == 0 {
            return Err(I18nVariantStoreError::InvalidSequence {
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
        let expected_digest = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_i18n_variant_snapshot",
            fault,
            |bytes, path| {
                let parsed =
                    parse_i18n_variant_snapshot_ron_bytes(bytes, &path.display().to_string())?;
                if parsed.snapshot_seq != target_seq || parsed.content_blake3_hex != expected_digest
                {
                    return Err(I18nVariantStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!("seq={target_seq}, digest={expected_digest}"),
                        actual: format!(
                            "seq={}, digest={}",
                            parsed.snapshot_seq, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(I18nVariantRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            catalog_blake3_hex: target_snapshot.catalog_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的资产变体与纯整数语言覆盖率差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nVariantManifestDiff, I18nVariantStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_i18n_variant_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, I18nVariantStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir)
            .map_err(|err| I18nVariantStoreError::io("read_quarantine_dir", &q_dir, &err))?;
        for entry in entries {
            let entry = entry
                .map_err(|err| I18nVariantStoreError::io("read_quarantine_entry", &q_dir, &err))?;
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
    /// 3. 校验当前激活快照，若损坏/篡改则自动隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(&self) -> Result<I18nVariantRecoveryReport, I18nVariantStoreError> {
        let mut report = I18nVariantRecoveryReport {
            active_recovery_source: I18nVariantActiveRecoverySource::Empty,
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

        // 1. 清理根目录与历史目录残留的 .tmp 文件
        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        // 2. 扫描并修复/隔离历史快照文件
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
                                I18nVariantStoreError::io(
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
                                        I18nVariantStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nVariantStoreError::io(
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
                                        I18nVariantStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nVariantStoreError::io(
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

        // 3. 校验、隔离并安全降级恢复当前激活快照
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
                        I18nVariantStoreError::io("remove_stale_active_backup", &active_bak, &err)
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = I18nVariantActiveRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = I18nVariantActiveRecoverySource::Empty;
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
        report: &mut I18nVariantRecoveryReport,
    ) -> Result<(), I18nVariantStoreError> {
        // 优先尝试从 .bak 备份恢复
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        I18nVariantStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        I18nVariantStoreError::io("remove_restored_active_backup", active_bak, &err)
                    })?;
                    report.active_recovery_source = I18nVariantActiveRecoverySource::BackupFile;
                    report.active_seq = Some(valid_bak.snapshot_seq);
                    return Ok(());
                }
                Err(bak_err) => {
                    let rec = self.quarantine_corrupted_file(active_bak, &bak_err)?;
                    report.quarantined_files.push(rec);
                }
            }
        }

        // 次优降级：从最新有效历史版本恢复
        let history_dir = self.history_dir();
        if history_dir.exists() {
            let seqs = list_history_sequences_in_dir(&history_dir)?;
            for &seq in seqs.iter().rev() {
                let hist_path = self.history_snapshot_path(seq);
                if let Ok(valid_hist) = read_and_validate_snapshot(&hist_path, Some(seq)) {
                    let hist_bytes = fs::read(&hist_path).map_err(|err| {
                        I18nVariantStoreError::io("read_fallback_history", &hist_path, &err)
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        I18nVariantActiveRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        // 无可用备份或历史：安全降级为空状态
        report.active_recovery_source = I18nVariantActiveRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &I18nVariantStoreError,
    ) -> Result<I18nVariantQuarantineRecord, I18nVariantStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            I18nVariantStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            I18nVariantStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{I18N_VARIANT_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            I18nVariantStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(I18nVariantQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), I18nVariantStoreError> {
        fs::create_dir_all(&self.root)
            .map_err(|err| I18nVariantStoreError::io("create_store_root", &self.root, &err))?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir)
            .map_err(|err| I18nVariantStoreError::io("create_history_dir", &history_dir, &err))?;
        Ok(())
    }

    fn prune_history(&self, protected_seq: Option<u64>) -> Result<Vec<u64>, I18nVariantStoreError> {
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
                    I18nVariantStoreError::io("prune_old_history_snapshot", &path, &err)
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

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nVariantStoreError> {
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
                    I18nVariantStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 将多语言资产变体清单快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_i18n_variant_snapshot_ron(
    snapshot: &I18nVariantManifestSnapshot,
) -> Result<String, I18nVariantStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_variant_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言资产变体清单快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_variant_snapshot_ron_into(
    snapshot: &I18nVariantManifestSnapshot,
    out: &mut String,
) -> Result<(), I18nVariantStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        I18nVariantStoreError::RonCodec {
            context: format!("serialize snapshot seq {}", snapshot.snapshot_seq),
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

/// 从 RON 字符串严格解析并校验多语言资产变体清单快照。
pub fn parse_i18n_variant_snapshot_ron_str(
    input: &str,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    if input.len() > I18N_VARIANT_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_VARIANT_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "i18n_variant_manifest_snapshot")?;
    let snapshot: I18nVariantManifestSnapshot =
        ron::from_str(input).map_err(|err| I18nVariantStoreError::RonCodec {
            context: String::from("i18n_variant_manifest_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验多语言资产变体清单快照。
pub fn parse_i18n_variant_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    if bytes.len() > I18N_VARIANT_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_VARIANT_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| I18nVariantStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_i18n_variant_snapshot_ron_str(text)
}

/// 将多语言资产变体清单快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_i18n_variant_snapshot_json(
    snapshot: &I18nVariantManifestSnapshot,
) -> Result<String, I18nVariantStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_variant_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言资产变体清单快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_variant_snapshot_json_into(
    snapshot: &I18nVariantManifestSnapshot,
    out: &mut String,
) -> Result<(), I18nVariantStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    out.push_str("\"default_locale\": ");
    write_json_string(out, &snapshot.default_locale);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"registered_assets\": ");
    write_registered_assets_json(out, &snapshot.registered_assets, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"entries\": ");
    write_entries_json(out, &snapshot.entries, 2);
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

/// 从 JSON 字符串严格解析并校验多语言资产变体清单快照。
pub fn parse_i18n_variant_snapshot_json_str(
    input: &str,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    if input.len() > I18N_VARIANT_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_VARIANT_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "i18n_variant_manifest_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验多语言资产变体清单快照。
pub fn parse_i18n_variant_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    if bytes.len() > I18N_VARIANT_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_VARIANT_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| I18nVariantStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_i18n_variant_snapshot_json_str(text)
}

/// 校验并规范化虚拟资产路径（拒绝绝对路径、路径穿越、反斜杠、空段、控制字符与保留命名空间）。
pub fn validate_i18n_variant_virtual_path(raw_path: &str) -> Result<String, I18nVariantStoreError> {
    normalize_and_validate_virtual_path("virtual_path", raw_path)
}

fn normalize_and_validate_virtual_path(
    field: &'static str,
    raw_path: &str,
) -> Result<String, I18nVariantStoreError> {
    if raw_path.is_empty() {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("virtual path must not be empty"),
        });
    }
    if raw_path.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: format!("virtual path exceeds max length {MAX_VIRTUAL_PATH_LEN}"),
        });
    }
    if raw_path.contains('\\') {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("backslashes are forbidden in virtual paths"),
        });
    }
    if raw_path.starts_with('/') || raw_path.ends_with('/') {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("leading or trailing `/` is forbidden"),
        });
    }
    if raw_path.chars().any(|ch| ch.is_control() || ch == '\0') {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("control characters are forbidden"),
        });
    }
    if raw_path.contains(':') {
        return Err(I18nVariantStoreError::InvalidVirtualPath {
            field,
            raw_path: raw_path.to_owned(),
            reason: String::from("drive letters or `:` are forbidden"),
        });
    }

    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(I18nVariantStoreError::InvalidVirtualPath {
                field,
                raw_path: raw_path.to_owned(),
                reason: format!("forbidden path segment `{segment}`"),
            });
        }
        segments.push(segment);
    }

    let normalized = segments.join("/");
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if normalized.starts_with(prefix) {
            return Err(I18nVariantStoreError::ReservedVirtualPath {
                field,
                path: normalized,
            });
        }
    }
    Ok(normalized)
}

fn validate_variant_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nVariantStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| I18nVariantStoreError::InvalidLocale {
        field,
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), I18nVariantStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(I18nVariantStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), I18nVariantStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(I18nVariantStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(I18nVariantStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), I18nVariantStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(I18nVariantStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(I18nVariantStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(I18nVariantStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(I18nVariantStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn compute_locale_coverage_map(
    snapshot: &I18nVariantManifestSnapshot,
    locales: &BTreeSet<String>,
) -> BTreeMap<String, I18nLocaleCoverageMetrics> {
    let all_assets = snapshot.all_logical_assets();
    let total_assets = all_assets.len();

    let mut per_locale_assets: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut per_locale_bytes: BTreeMap<&str, u64> = BTreeMap::new();
    for entry in &snapshot.entries {
        per_locale_assets
            .entry(entry.locale_tag.as_str())
            .or_default()
            .insert(entry.logical_path.as_str());
        let bytes = per_locale_bytes
            .entry(entry.locale_tag.as_str())
            .or_insert(0);
        *bytes = bytes.saturating_add(entry.byte_size);
    }

    let mut out = BTreeMap::new();
    for locale in locales {
        let covered_assets = per_locale_assets
            .get(locale.as_str())
            .map_or(0, BTreeSet::len);
        let missing_assets = total_assets.saturating_sub(covered_assets);
        let coverage_bps = if total_assets == 0 {
            I18N_VARIANT_COVERAGE_BPS_SCALE
        } else {
            let scaled = (covered_assets as u128)
                .saturating_mul(u128::from(I18N_VARIANT_COVERAGE_BPS_SCALE))
                / (total_assets as u128);
            u32::try_from(scaled).unwrap_or(I18N_VARIANT_COVERAGE_BPS_SCALE)
        };
        let total_bytes = per_locale_bytes.get(locale.as_str()).copied().unwrap_or(0);
        out.insert(
            locale.clone(),
            I18nLocaleCoverageMetrics {
                locale_tag: locale.clone(),
                total_assets,
                covered_assets,
                missing_assets,
                coverage_bps,
                total_bytes,
            },
        );
    }
    out
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u64_diff(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn compute_diff_blake3_hex(diff: &I18nVariantManifestDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(I18N_VARIANT_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_catalog_blake3_hex);
    encode_str(&mut scratch, &diff.to_catalog_blake3_hex);
    encode_len(&mut scratch, diff.added_count);
    encode_len(&mut scratch, diff.removed_count);
    encode_len(&mut scratch, diff.modified_count);
    encode_len(&mut scratch, diff.unchanged_count);

    encode_len(&mut scratch, diff.entry_diffs.len());
    for item in &diff.entry_diffs {
        encode_str(&mut scratch, &item.logical_path);
        encode_str(&mut scratch, &item.locale_tag);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(entry) => {
                scratch.push(1);
                encode_variant_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(entry) => {
                scratch.push(1);
                encode_variant_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
    }

    encode_len(&mut scratch, diff.locale_coverage_diffs.len());
    for (locale, cov) in &diff.locale_coverage_diffs {
        encode_str(&mut scratch, locale);
        encode_coverage_metrics(&mut scratch, &cov.before);
        encode_coverage_metrics(&mut scratch, &cov.after);
        encode_i64(&mut scratch, cov.covered_assets_delta);
        encode_i64(&mut scratch, cov.missing_assets_delta);
        encode_i32(&mut scratch, cov.coverage_bps_delta);
        encode_i64(&mut scratch, cov.total_bytes_delta);
    }

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn encode_coverage_metrics(out: &mut Vec<u8>, metrics: &I18nLocaleCoverageMetrics) {
    encode_str(out, &metrics.locale_tag);
    encode_len(out, metrics.total_assets);
    encode_len(out, metrics.covered_assets);
    encode_len(out, metrics.missing_assets);
    encode_u32(out, metrics.coverage_bps);
    encode_u64(out, metrics.total_bytes);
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

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_origin(out: &mut Vec<u8>, origin: &I18nVariantOrigin) {
    encode_str(out, &origin.mount_id);
    match origin.tier {
        I18nVariantLayerTier::Base => out.push(0),
        I18nVariantLayerTier::Dlc(p) => {
            out.push(1);
            encode_i32(out, p);
        }
        I18nVariantLayerTier::Mod(p) => {
            out.push(2);
            encode_i32(out, p);
        }
        I18nVariantLayerTier::Patch(p) => {
            out.push(3);
            encode_i32(out, p);
        }
    }
    encode_i32(out, origin.priority);
}

fn encode_variant_entry(out: &mut Vec<u8>, entry: &I18nVariantEntry) {
    encode_str(out, &entry.logical_path);
    out.push(entry.kind.digest_tag());
    encode_str(out, &entry.locale_tag);
    encode_str(out, &entry.variant_path);
    encode_origin(out, &entry.origin);
    encode_str(out, &entry.blake3_hex);
    encode_u64(out, entry.byte_size);
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    let bytes =
        fs::read(path).map_err(|err| I18nVariantStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_i18n_variant_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(I18nVariantStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_VARIANT_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), I18nVariantStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nVariantStoreError::io("read_dir_for_tmp_cleanup", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nVariantStoreError::io("read_tmp_cleanup_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(I18N_VARIANT_TEMP_SUFFIX)
        {
            fs::remove_file(&path)
                .map_err(|err| I18nVariantStoreError::io("remove_stale_tmp", &path, &err))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, I18nVariantStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nVariantStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nVariantStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(I18N_VARIANT_FILE_EXTENSION))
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

fn collect_candidate_history_sequences(dir: &Path) -> Result<BTreeSet<u64>, I18nVariantStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!("{I18N_VARIANT_FILE_EXTENSION}{I18N_VARIANT_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nVariantStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nVariantStoreError::io("scan_history_entry", dir, &err))?;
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
            .and_then(|s| s.strip_suffix(I18N_VARIANT_FILE_EXTENSION))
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
) -> Result<NamedTempFile, I18nVariantStoreError> {
    let mut temp = Builder::new()
        .prefix(".i18n-variant-")
        .suffix(I18N_VARIANT_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| I18nVariantStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| I18nVariantStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| I18nVariantStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nVariantStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|err| I18nVariantStoreError::io("sync_target_file", target, &err))?;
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
                return Err(I18nVariantStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(I18nVariantStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), I18nVariantStoreError> {
    let parent = target.parent().ok_or_else(|| I18nVariantStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nVariantStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: I18nVariantFaultInjection,
    verify_readback: F,
) -> Result<(), I18nVariantStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nVariantStoreError>,
{
    let parent = target.parent().ok_or_else(|| I18nVariantStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nVariantStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == I18nVariantFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(I18nVariantStoreError::RolledBack {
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
            return Err(I18nVariantStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == I18nVariantFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp
            .keep()
            .map_err(|err| I18nVariantStoreError::io("keep_simulated_tmp", parent, &err.error))?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len])
            .map_err(|err| I18nVariantStoreError::io("write_simulated_half_write", target, &err))?;
        return Err(I18nVariantStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == I18nVariantFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nVariantStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nVariantStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| I18nVariantStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nVariantStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path)
            .map_err(|err| I18nVariantStoreError::io("remove_committed_backup", &bak_path, &err))?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), I18nVariantStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target)
            .map_err(|err| I18nVariantStoreError::io("remove_partial_new_target", target, &err))?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            I18nVariantStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), I18nVariantStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nVariantStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => I18nVariantStoreError::RonCodec {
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

fn write_registered_assets_json(
    out: &mut String,
    assets: &BTreeMap<String, I18nVariantAssetKind>,
    indent: usize,
) {
    if assets.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = assets.len();
    for (idx, (path, kind)) in assets.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, path);
        out.push_str(": ");
        write_json_string(out, kind.as_str());
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_origin_json(out: &mut String, origin: &I18nVariantOrigin, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"mount_id\": ");
    write_json_string(out, &origin.mount_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"tier\": {\n");
    write_indent(out, indent + 4);
    match origin.tier {
        I18nVariantLayerTier::Base => {
            out.push_str("\"kind\": \"Base\",\n");
            write_indent(out, indent + 4);
            out.push_str("\"priority\": null\n");
        }
        I18nVariantLayerTier::Dlc(p) => {
            out.push_str("\"kind\": \"Dlc\",\n");
            write_indent(out, indent + 4);
            let _ = writeln!(out, "\"priority\": {p}");
        }
        I18nVariantLayerTier::Mod(p) => {
            out.push_str("\"kind\": \"Mod\",\n");
            write_indent(out, indent + 4);
            let _ = writeln!(out, "\"priority\": {p}");
        }
        I18nVariantLayerTier::Patch(p) => {
            out.push_str("\"kind\": \"Patch\",\n");
            write_indent(out, indent + 4);
            let _ = writeln!(out, "\"priority\": {p}");
        }
    }
    write_indent(out, indent + 2);
    out.push_str("},\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"priority\": {}", origin.priority);
    write_indent(out, indent);
    out.push('}');
}

fn write_entries_json(out: &mut String, entries: &[I18nVariantEntry], indent: usize) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"logical_path\": ");
        write_json_string(out, &entry.logical_path);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, entry.kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"locale_tag\": ");
        write_json_string(out, &entry.locale_tag);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"variant_path\": ");
        write_json_string(out, &entry.variant_path);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"origin\": ");
        write_origin_json(out, &entry.origin, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"blake3_hex\": ");
        write_json_string(out, &entry.blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"byte_size\": {}", entry.byte_size);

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

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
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

    fn err(&self, message: impl Into<String>) -> I18nVariantStoreError {
        I18nVariantStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, I18nVariantStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, I18nVariantStoreError> {
        if depth > self.max_depth {
            return Err(I18nVariantStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), I18nVariantStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, I18nVariantStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, I18nVariantStoreError> {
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

    fn parse_string(&mut self) -> Result<String, I18nVariantStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, I18nVariantStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, I18nVariantStoreError> {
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

fn json_err(context: &str, message: impl Into<String>) -> I18nVariantStoreError {
    I18nVariantStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nVariantStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), I18nVariantStoreError> {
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
) -> Result<&'a JsonValue, I18nVariantStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, I18nVariantStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, I18nVariantStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_i32(value: &JsonValue, field: &str) -> Result<i32, I18nVariantStoreError> {
    match value {
        JsonValue::Int(n) => i32::try_from(*n).map_err(|_| json_err(field, "invalid i32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, I18nVariantStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], I18nVariantStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_origin_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nVariantOrigin, I18nVariantStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(obj, &["mount_id", "tier", "priority"], context)?;
    let mount_id = expect_str(req_field(obj, "mount_id", context)?, "origin.mount_id")?.to_owned();
    let tier_obj = expect_object(req_field(obj, "tier", context)?, "origin.tier")?;
    reject_unknown_keys(tier_obj, &["kind", "priority"], "origin.tier")?;
    let tier_kind = expect_str(
        req_field(tier_obj, "kind", "origin.tier")?,
        "origin.tier.kind",
    )?;
    let tier_prio = req_field(tier_obj, "priority", "origin.tier")?;
    let tier = match tier_kind {
        "Base" => {
            if !matches!(tier_prio, JsonValue::Null) {
                return Err(json_err(
                    "origin.tier.priority",
                    "Base tier priority must be null",
                ));
            }
            I18nVariantLayerTier::Base
        }
        "Dlc" => I18nVariantLayerTier::Dlc(expect_i32(tier_prio, "origin.tier.priority")?),
        "Mod" => I18nVariantLayerTier::Mod(expect_i32(tier_prio, "origin.tier.priority")?),
        "Patch" => I18nVariantLayerTier::Patch(expect_i32(tier_prio, "origin.tier.priority")?),
        other => {
            return Err(json_err(
                "origin.tier.kind",
                format!("unknown tier `{other}`"),
            ));
        }
    };
    let priority = expect_i32(req_field(obj, "priority", context)?, "origin.priority")?;
    Ok(I18nVariantOrigin {
        mount_id,
        tier,
        priority,
    })
}

fn decode_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nVariantEntry, I18nVariantStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "logical_path",
            "kind",
            "locale_tag",
            "variant_path",
            "origin",
            "blake3_hex",
            "byte_size",
        ],
        context,
    )?;
    Ok(I18nVariantEntry {
        logical_path: expect_str(req_field(obj, "logical_path", context)?, "logical_path")?
            .to_owned(),
        kind: I18nVariantAssetKind::from_json_str(
            expect_str(req_field(obj, "kind", context)?, "kind")?,
            context,
        )?,
        locale_tag: expect_str(req_field(obj, "locale_tag", context)?, "locale_tag")?.to_owned(),
        variant_path: expect_str(req_field(obj, "variant_path", context)?, "variant_path")?
            .to_owned(),
        origin: decode_origin_json(req_field(obj, "origin", context)?, "entry.origin")?,
        blake3_hex: expect_str(req_field(obj, "blake3_hex", context)?, "blake3_hex")?.to_owned(),
        byte_size: expect_u64(req_field(obj, "byte_size", context)?, "byte_size")?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nVariantManifestSnapshot, I18nVariantStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "default_locale",
            "registered_assets",
            "entries",
            "tags",
            "metadata",
            "catalog_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let default_locale =
        expect_str(req_field(obj, "default_locale", context)?, "default_locale")?.to_owned();

    let reg_obj = expect_object(
        req_field(obj, "registered_assets", context)?,
        "registered_assets",
    )?;
    let mut registered_assets = BTreeMap::new();
    for (path, kind_val) in reg_obj {
        let kind = I18nVariantAssetKind::from_json_str(
            expect_str(kind_val, "registered_assets.kind")?,
            "registered_assets",
        )?;
        registered_assets.insert(path.clone(), kind);
    }

    let entries_arr = expect_array(req_field(obj, "entries", context)?, "entries")?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        entries.push(decode_entry_json(item, "entries[]")?);
    }

    let tags_arr = expect_array(req_field(obj, "tags", context)?, "tags")?;
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        tags.insert(expect_str(item, "tags[]")?.to_owned());
    }

    let meta_obj = expect_object(req_field(obj, "metadata", context)?, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), expect_str(v, "metadata.value")?.to_owned());
    }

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

    Ok(I18nVariantManifestSnapshot {
        schema_version,
        snapshot_seq,
        default_locale,
        registered_assets,
        entries,
        tags,
        metadata,
        catalog_blake3_hex,
        content_blake3_hex,
    })
}

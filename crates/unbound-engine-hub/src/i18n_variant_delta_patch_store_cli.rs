//! 多语言资产变体增量补丁存储离线校验与审计 CLI 模块（Spec #297 · Hub 轨道）。
//!
//! 本模块基于 `unbound-engine-persist::i18n_variant_delta_patch_store`（PR #544）的落盘契约与
//! 双层域隔离 BLAKE3 防篡改规范，提供 `unbound-engine-hub i18n-variant-delta-patch-store` 子命令，
//! 支持以下 5 个确定性离线操作：
//! - `inspect`：检视存储目录状态、激活快照、历史版本链、隔离区与残留临时文件；
//! - `verify`：逐文件执行结构合法性、规范升序、回退链无环、统计一致性与双层 BLAKE3 完整性校验（支持 `--strict` 与 `--seq <u64>`）；
//! - `diff`：对比历史/激活中任意两版补丁快照的结构化差异并可选执行门禁策略；
//! - `audit`：对整个存储演进链执行离线策略审计与门禁检查（Blocked/Warning/发现数/载荷体积/回退链变更等）；
//! - `prune`：安全修剪超限历史快照、隔离区坏文件与残留 `.tmp` 临时文件（始终保护当前激活快照序号，支持 `--dry-run`）。
//!
//! ## 专属退出码约定（与既有退出码严格不冲突）
//! - `0`（`EXIT_OK`）：操作成功且全部校验/审计门禁通过；
//! - `111`（`EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED`）：离线完整性校验失败（文件损坏、双层 BLAKE3 摘要不匹配、结构/规范顺序/回退环非法或 `--strict` 发现残留文件）；
//! - `112`（`EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION`）：策略审计或差异门禁违规（如 Blocked 状态、Warning 门禁、超过发现数/载荷预算或触发 `--fail-on-*` 门禁）；
//! - `113`（`EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR`）：目录/文件读写失败、目标序号不存在、非法参数或输出格式错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

/// CLI 结构化 JSON/RON 报告模式版本号。
pub const I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;

/// 持久化多语言资产变体增量补丁快照模式版本号（与 `unbound-engine-persist` 逐字节对齐）。
pub const I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认多语言资产变体增量补丁存储子目录名。
pub const I18N_VARIANT_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_variant_delta_patches";

/// 当前生效的多语言资产变体增量补丁快照文件名。
pub const I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_variant_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION: &str = ".i18n_variant_patch.ron";

/// 原子替换备份文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-diff:v1\0";

/// Hub CLI 报告确定性 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-variant-delta-patch-store-cli:v1\0";

/// 单类增量列表允许的最大条目数。
pub const I18N_VARIANT_DELTA_PATCH_MAX_DELTAS: usize = 4096;

/// 单条语言回退链允许的最大长度。
pub const I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN: usize = 16;

/// 默认有界历史版本保留上限。
pub const I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

/// 最大 RON/JSON 嵌套深度。
pub const MAX_I18N_VARIANT_DELTA_PATCH_RON_DEPTH: usize = 64;

const MAX_MOUNT_ID_LEN: usize = 128;
const MAX_VIRTUAL_PATH_LEN: usize = 256;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const DIGEST_HEX_LEN: usize = 64;
const RESERVED_PATH_PREFIXES: &[&str] = &[
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// CLI 公共枚举与领域模型（与 `unbound-engine-persist` 逐字段对齐）
// ============================================================================

/// CLI 确定性输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nVariantDeltaPatchStoreOutputFormat {
    /// 人类可读确定性文本报告。
    Text,
    /// 确定性格式化 JSON 报告。
    Json,
    /// 确定性格式化 RON 报告。
    Ron,
}

impl I18nVariantDeltaPatchStoreOutputFormat {
    /// 返回稳定小写格式名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    /// 解析命令行 `--format` 参数。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

/// 存储目录整体完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nVariantDeltaPatchStoreIntegrityStatus {
    /// 存储完好无损坏。
    Healthy,
    /// 存储为空（无激活与历史快照）。
    Empty,
    /// 存在损坏、篡改或校验失败文件。
    Corrupted,
}

impl I18nVariantDeltaPatchStoreIntegrityStatus {
    /// 返回稳定小写状态名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

/// 增量补丁操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改既有条目。
    Modify,
    /// 移除既有条目。
    Remove,
}

impl I18nVariantDeltaOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }

    /// 解析操作类型字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown I18nVariantDeltaOpKind `{other}`")),
        }
    }
}

/// 多语言资产变体类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaAssetKind {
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

impl I18nVariantDeltaAssetKind {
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

    /// 解析资产类别字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Texture" => Ok(Self::Texture),
            "Audio" => Ok(Self::Audio),
            "Layout" => Ok(Self::Layout),
            "Narrative" => Ok(Self::Narrative),
            "Subtitle" => Ok(Self::Subtitle),
            other => Err(format!("unknown I18nVariantAssetKind `{other}`")),
        }
    }
}

/// 变体来源挂载层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaLayerTier {
    /// 基础游戏内容层。
    Base,
    /// 官方扩展包层。
    Dlc(i32),
    /// 社区 Mod 层。
    Mod(i32),
    /// 热修复补丁层。
    Patch(i32),
}

impl I18nVariantDeltaLayerTier {
    fn write_ron_into(self, out: &mut String) {
        match self {
            Self::Base => out.push_str("Base"),
            Self::Dlc(v) => {
                let _ = write!(out, "Dlc({v})");
            }
            Self::Mod(v) => {
                let _ = write!(out, "Mod({v})");
            }
            Self::Patch(v) => {
                let _ = write!(out, "Patch({v})");
            }
        }
    }
}

/// 变体来源元数据。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nVariantDeltaOrigin {
    /// 挂载源唯一标识。
    pub mount_id: String,
    /// 挂载层级。
    pub tier: I18nVariantDeltaLayerTier,
    /// 层内排序优先级。
    pub priority: i32,
}

impl I18nVariantDeltaOrigin {
    /// 构造并校验变体来源元数据。
    pub fn new(
        mount_id: impl Into<String>,
        tier: I18nVariantDeltaLayerTier,
        priority: i32,
    ) -> Result<Self, String> {
        let origin = Self {
            mount_id: mount_id.into(),
            tier,
            priority,
        };
        origin.validate()?;
        Ok(origin)
    }

    /// 校验来源字段合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_mount_id(&self.mount_id)
    }
}

/// 单条多语言资产变体记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nVariantDeltaEntry {
    /// 规范化逻辑资产路径。
    pub logical_path: String,
    /// 资产变体类别。
    pub kind: I18nVariantDeltaAssetKind,
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 规范化实际变体虚拟路径。
    pub variant_path: String,
    /// 胜出挂载层来源。
    pub origin: I18nVariantDeltaOrigin,
    /// 变体文件内容 64 位小写十六进制 BLAKE3 摘要。
    pub blake3_hex: String,
    /// 变体文件字节大小。
    pub byte_size: u64,
}

impl I18nVariantDeltaEntry {
    /// 构造并规范化校验一条多语言资产变体记录。
    pub fn new(
        logical_path: impl AsRef<str>,
        kind: I18nVariantDeltaAssetKind,
        locale_tag: impl AsRef<str>,
        variant_path: impl AsRef<str>,
        origin: I18nVariantDeltaOrigin,
        blake3_hex: impl Into<String>,
        byte_size: u64,
    ) -> Result<Self, String> {
        let logical_path = normalize_virtual_path("logical_path", logical_path.as_ref())?;
        let locale_tag = normalize_locale("locale_tag", locale_tag.as_ref())?;
        let variant_path = normalize_virtual_path("variant_path", variant_path.as_ref())?;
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
    pub fn validate(&self) -> Result<(), String> {
        let norm_logical = normalize_virtual_path("logical_path", &self.logical_path)?;
        if norm_logical != self.logical_path {
            return Err(format!(
                "invalid virtual path `{}` in `logical_path`: expected canonical `{norm_logical}`",
                self.logical_path
            ));
        }
        let norm_locale = normalize_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(format!(
                "invalid locale `{}` in `locale_tag`: expected canonical `{norm_locale}`",
                self.locale_tag
            ));
        }
        let norm_variant = normalize_virtual_path("variant_path", &self.variant_path)?;
        if norm_variant != self.variant_path {
            return Err(format!(
                "invalid virtual path `{}` in `variant_path`: expected canonical `{norm_variant}`",
                self.variant_path
            ));
        }
        self.origin.validate()?;
        validate_digest_hex("blake3_hex", &self.blake3_hex)?;
        Ok(())
    }
}

/// 变体目标运行平台。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaPlatformTarget {
    /// Windows 桌面平台。
    Windows,
    /// Linux 桌面平台。
    Linux,
    /// macOS 桌面平台。
    MacOs,
    /// Steam Deck 掌机平台。
    SteamDeck,
    /// 主机平台。
    Console,
    /// 移动端平台。
    Mobile,
    /// Web / WASM 平台。
    Web,
}

impl I18nVariantDeltaPlatformTarget {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::MacOs => "MacOs",
            Self::SteamDeck => "SteamDeck",
            Self::Console => "Console",
            Self::Mobile => "Mobile",
            Self::Web => "Web",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Windows => 1,
            Self::Linux => 2,
            Self::MacOs => 3,
            Self::SteamDeck => 4,
            Self::Console => 5,
            Self::Mobile => 6,
            Self::Web => 7,
        }
    }

    /// 解析目标平台字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Windows" => Ok(Self::Windows),
            "Linux" => Ok(Self::Linux),
            "MacOs" => Ok(Self::MacOs),
            "SteamDeck" => Ok(Self::SteamDeck),
            "Console" => Ok(Self::Console),
            "Mobile" => Ok(Self::Mobile),
            "Web" => Ok(Self::Web),
            other => Err(format!("unknown I18nVariantDeltaPlatformTarget `{other}`")),
        }
    }
}

/// 变体画质档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaQualityTier {
    /// 低画质档位。
    Low,
    /// 中画质档位。
    Medium,
    /// 高画质档位。
    High,
    /// 超高画质档位。
    Ultra,
}

impl I18nVariantDeltaQualityTier {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Ultra => "Ultra",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Ultra => 4,
        }
    }

    /// 解析画质档位字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Low" => Ok(Self::Low),
            "Medium" => Ok(Self::Medium),
            "High" => Ok(Self::High),
            "Ultra" => Ok(Self::Ultra),
            other => Err(format!("unknown I18nVariantDeltaQualityTier `{other}`")),
        }
    }
}

/// 多语言资产变体唯一复合键（按 `(logical_path, locale_tag, mount_id)` 规范升序）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nVariantDeltaKey {
    /// 规范化逻辑资产路径。
    pub logical_path: String,
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 挂载源唯一标识。
    pub mount_id: String,
}

impl I18nVariantDeltaKey {
    /// 构造并规范化校验一条变体复合键。
    pub fn new(
        logical_path: impl AsRef<str>,
        locale_tag: impl AsRef<str>,
        mount_id: impl Into<String>,
    ) -> Result<Self, String> {
        let logical_path = normalize_virtual_path("logical_path", logical_path.as_ref())?;
        let locale_tag = normalize_locale("locale_tag", locale_tag.as_ref())?;
        let mount_id = mount_id.into();
        validate_mount_id(&mount_id)?;
        Ok(Self {
            logical_path,
            locale_tag,
            mount_id,
        })
    }

    /// 校验键字段是否满足规范化约束。
    pub fn validate(&self) -> Result<(), String> {
        let norm_path = normalize_virtual_path("logical_path", &self.logical_path)?;
        if norm_path != self.logical_path {
            return Err(format!(
                "invalid virtual path `{}` in `logical_path`: expected canonical `{norm_path}`",
                self.logical_path
            ));
        }
        let norm_locale = normalize_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(format!(
                "invalid locale `{}` in `locale_tag`: expected canonical `{norm_locale}`",
                self.locale_tag
            ));
        }
        validate_mount_id(&self.mount_id)
    }

    /// 返回用于日志与差异键的确定性展示文本。
    #[must_use]
    pub fn display_key(&self) -> String {
        format!(
            "{}@{}#{}",
            self.logical_path, self.locale_tag, self.mount_id
        )
    }
}

/// 变体适用平台、画质档位与体积上限约束。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaConstraint {
    /// 适用目标平台集合（必须非空）。
    pub platforms: BTreeSet<I18nVariantDeltaPlatformTarget>,
    /// 最低适用画质档位。
    pub min_quality: I18nVariantDeltaQualityTier,
    /// 最高适用画质档位（必须 `>= min_quality`）。
    pub max_quality: I18nVariantDeltaQualityTier,
    /// 可选单变体最大字节数限制（若指定则必须 `> 0`）。
    pub max_byte_size: Option<u64>,
}

impl I18nVariantDeltaConstraint {
    /// 构造并校验一条变体约束。
    pub fn new(
        platforms: BTreeSet<I18nVariantDeltaPlatformTarget>,
        min_quality: I18nVariantDeltaQualityTier,
        max_quality: I18nVariantDeltaQualityTier,
        max_byte_size: Option<u64>,
    ) -> Result<Self, String> {
        let c = Self {
            platforms,
            min_quality,
            max_quality,
            max_byte_size,
        };
        c.validate("constraint")?;
        Ok(c)
    }

    /// 校验约束合法性。
    pub fn validate(&self, key: &str) -> Result<(), String> {
        if self.platforms.is_empty() {
            return Err(format!(
                "invalid variant constraint for `{key}`: platforms must not be empty"
            ));
        }
        if self.min_quality > self.max_quality {
            return Err(format!(
                "invalid variant constraint for `{key}`: min_quality ({:?}) must be <= max_quality ({:?})",
                self.min_quality, self.max_quality
            ));
        }
        if self.max_byte_size == Some(0) {
            return Err(format!(
                "invalid variant constraint for `{key}`: max_byte_size must be > 0 when specified"
            ));
        }
        Ok(())
    }
}

/// 已注册逻辑资产类别增量条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nRegisteredAssetDelta {
    /// 规范化逻辑资产路径。
    pub logical_path: String,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线资产类别。
    pub base_kind: Option<I18nVariantDeltaAssetKind>,
    /// 目标资产类别。
    pub target_kind: Option<I18nVariantDeltaAssetKind>,
}

impl I18nRegisteredAssetDelta {
    /// 构造并校验一条已注册逻辑资产增量。
    pub fn new(
        logical_path: impl AsRef<str>,
        op: I18nVariantDeltaOpKind,
        base_kind: Option<I18nVariantDeltaAssetKind>,
        target_kind: Option<I18nVariantDeltaAssetKind>,
    ) -> Result<Self, String> {
        let logical_path = normalize_virtual_path("logical_path", logical_path.as_ref())?;
        let d = Self {
            logical_path,
            op,
            base_kind,
            target_kind,
        };
        d.validate()?;
        Ok(d)
    }

    /// 校验增量语义与字段规范性。
    pub fn validate(&self) -> Result<(), String> {
        let norm = normalize_virtual_path("logical_path", &self.logical_path)?;
        if norm != self.logical_path {
            return Err(format!(
                "invalid virtual path `{}` in `logical_path`: expected canonical `{norm}`",
                self.logical_path
            ));
        }
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_kind.is_some() || self.target_kind.is_none() {
                    return Err(format!(
                        "invalid registered_asset_deltas for `{}`: Add requires base_kind=None and target_kind=Some",
                        self.logical_path
                    ));
                }
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (self.base_kind, self.target_kind) else {
                    return Err(format!(
                        "invalid registered_asset_deltas for `{}`: Modify requires both base_kind and target_kind",
                        self.logical_path
                    ));
                };
                if base == target {
                    return Err(format!(
                        "invalid registered_asset_deltas for `{}`: Modify base_kind and target_kind must differ",
                        self.logical_path
                    ));
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.base_kind.is_none() || self.target_kind.is_some() {
                    return Err(format!(
                        "invalid registered_asset_deltas for `{}`: Remove requires base_kind=Some and target_kind=None",
                        self.logical_path
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 资产变体条目增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantEntryDelta {
    /// 规范化变体复合键。
    pub key: I18nVariantDeltaKey,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线变体条目。
    pub base_entry: Option<I18nVariantDeltaEntry>,
    /// 目标变体条目。
    pub target_entry: Option<I18nVariantDeltaEntry>,
}

impl I18nVariantEntryDelta {
    /// 构造并校验一条变体条目增量。
    pub fn new(
        key: I18nVariantDeltaKey,
        op: I18nVariantDeltaOpKind,
        base_entry: Option<I18nVariantDeltaEntry>,
        target_entry: Option<I18nVariantDeltaEntry>,
    ) -> Result<Self, String> {
        let d = Self {
            key,
            op,
            base_entry,
            target_entry,
        };
        d.validate()?;
        Ok(d)
    }

    /// 校验变体增量键与条目一致性。
    pub fn validate(&self) -> Result<(), String> {
        self.key.validate()?;
        let key_disp = self.key.display_key();
        let check_entry = |entry: &I18nVariantDeltaEntry, role: &str| -> Result<(), String> {
            entry.validate()?;
            if entry.logical_path != self.key.logical_path
                || entry.locale_tag != self.key.locale_tag
                || entry.origin.mount_id != self.key.mount_id
            {
                return Err(format!(
                    "invalid variant_deltas for `{key_disp}`: {role} key fields do not match delta key"
                ));
            }
            Ok(())
        };
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Add requires base_entry=None"
                    ));
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Add requires target_entry=Some"
                    ));
                };
                check_entry(target, "target_entry")?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Modify requires both base_entry and target_entry"
                    ));
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Modify base_entry and target_entry must differ"
                    ));
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Remove requires target_entry=None"
                    ));
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(format!(
                        "invalid variant_deltas for `{key_disp}`: Remove requires base_entry=Some"
                    ));
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// 语言回退链增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFallbackChainDelta {
    /// 源语言规范化 BCP-47 标签。
    pub locale_tag: String,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线回退语言链。
    pub base_chain: Option<Vec<String>>,
    /// 目标回退语言链。
    pub target_chain: Option<Vec<String>>,
}

impl I18nFallbackChainDelta {
    /// 构造并规范化校验一条语言回退链增量。
    pub fn new(
        locale_tag: impl AsRef<str>,
        op: I18nVariantDeltaOpKind,
        base_chain: Option<Vec<String>>,
        target_chain: Option<Vec<String>>,
    ) -> Result<Self, String> {
        let locale_tag = normalize_locale("locale_tag", locale_tag.as_ref())?;
        let base_chain = match base_chain {
            Some(chain) => Some(normalize_fallback_chain(&locale_tag, &chain)?),
            None => None,
        };
        let target_chain = match target_chain {
            Some(chain) => Some(normalize_fallback_chain(&locale_tag, &chain)?),
            None => None,
        };
        let d = Self {
            locale_tag,
            op,
            base_chain,
            target_chain,
        };
        d.validate()?;
        Ok(d)
    }

    /// 校验回退链增量合法性。
    pub fn validate(&self) -> Result<(), String> {
        let norm_locale = normalize_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(format!(
                "invalid locale `{}` in `locale_tag`: expected canonical `{norm_locale}`",
                self.locale_tag
            ));
        }
        let check_chain = |chain: &[String]| -> Result<(), String> {
            let normalized = normalize_fallback_chain(&self.locale_tag, chain)?;
            if normalized != chain {
                return Err(format!(
                    "invalid fallback chain for `{}`: contains non-canonical locale tags",
                    self.locale_tag
                ));
            }
            Ok(())
        };
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_chain.is_some() {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Add requires base_chain=None",
                        self.locale_tag
                    ));
                }
                let Some(target) = self.target_chain.as_deref() else {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Add requires target_chain=Some",
                        self.locale_tag
                    ));
                };
                check_chain(target)?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_chain.as_deref(), self.target_chain.as_deref())
                else {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Modify requires both base_chain and target_chain",
                        self.locale_tag
                    ));
                };
                check_chain(base)?;
                check_chain(target)?;
                if base == target {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Modify base_chain and target_chain must differ",
                        self.locale_tag
                    ));
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_chain.is_some() {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Remove requires target_chain=None",
                        self.locale_tag
                    ));
                }
                let Some(base) = self.base_chain.as_deref() else {
                    return Err(format!(
                        "invalid fallback_chain_deltas for `{}`: Remove requires base_chain=Some",
                        self.locale_tag
                    ));
                };
                check_chain(base)?;
            }
        }
        Ok(())
    }
}

/// 变体约束增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantConstraintDelta {
    /// 规范化变体复合键。
    pub key: I18nVariantDeltaKey,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线约束。
    pub base_constraint: Option<I18nVariantDeltaConstraint>,
    /// 目标约束。
    pub target_constraint: Option<I18nVariantDeltaConstraint>,
}

impl I18nVariantConstraintDelta {
    /// 构造并校验一条变体约束增量。
    pub fn new(
        key: I18nVariantDeltaKey,
        op: I18nVariantDeltaOpKind,
        base_constraint: Option<I18nVariantDeltaConstraint>,
        target_constraint: Option<I18nVariantDeltaConstraint>,
    ) -> Result<Self, String> {
        let d = Self {
            key,
            op,
            base_constraint,
            target_constraint,
        };
        d.validate()?;
        Ok(d)
    }

    /// 校验约束增量合法性。
    pub fn validate(&self) -> Result<(), String> {
        self.key.validate()?;
        let key_disp = self.key.display_key();
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_constraint.is_some() {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Add requires base_constraint=None"
                    ));
                }
                let Some(target) = self.target_constraint.as_ref() else {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Add requires target_constraint=Some"
                    ));
                };
                target.validate(&key_disp)?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (
                    self.base_constraint.as_ref(),
                    self.target_constraint.as_ref(),
                ) else {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Modify requires both base_constraint and target_constraint"
                    ));
                };
                base.validate(&key_disp)?;
                target.validate(&key_disp)?;
                if base == target {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Modify base_constraint and target_constraint must differ"
                    ));
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_constraint.is_some() {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Remove requires target_constraint=None"
                    ));
                }
                let Some(base) = self.base_constraint.as_ref() else {
                    return Err(format!(
                        "invalid constraint_deltas for `{key_disp}`: Remove requires base_constraint=Some"
                    ));
                };
                base.validate(&key_disp)?;
            }
        }
        Ok(())
    }
}

/// 多语言资产变体增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStats {
    /// 新增已注册逻辑资产数。
    pub registered_assets_added: u64,
    /// 修改已注册逻辑资产数。
    pub registered_assets_modified: u64,
    /// 移除已注册逻辑资产数。
    pub registered_assets_removed: u64,
    /// 新增变体条目数。
    pub variants_added: u64,
    /// 修改变体条目数。
    pub variants_modified: u64,
    /// 移除变体条目数。
    pub variants_removed: u64,
    /// 新增语言回退链数。
    pub fallback_chains_added: u64,
    /// 修改语言回退链数。
    pub fallback_chains_modified: u64,
    /// 移除语言回退链数。
    pub fallback_chains_removed: u64,
    /// 新增变体约束数。
    pub constraints_added: u64,
    /// 修改变体约束数。
    pub constraints_modified: u64,
    /// 移除变体约束数。
    pub constraints_removed: u64,
    /// 涉及变更的基线变体总字节数。
    pub base_variant_total_bytes: u64,
    /// 涉及变更的目标变体总字节数。
    pub target_variant_total_bytes: u64,
    /// 本次补丁需要分发的新增/更新变体载荷总字节数。
    pub patch_variant_payload_bytes: u64,
    /// 变体净体积变化（目标总字节数 - 基线总字节数，饱和算术）。
    pub net_variant_byte_delta: i64,
}

impl I18nVariantDeltaPatchStats {
    /// 返回四类增量总条目数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.registered_assets_added
            .saturating_add(self.registered_assets_modified)
            .saturating_add(self.registered_assets_removed)
            .saturating_add(self.variants_added)
            .saturating_add(self.variants_modified)
            .saturating_add(self.variants_removed)
            .saturating_add(self.fallback_chains_added)
            .saturating_add(self.fallback_chains_modified)
            .saturating_add(self.fallback_chains_removed)
            .saturating_add(self.constraints_added)
            .saturating_add(self.constraints_modified)
            .saturating_add(self.constraints_removed)
    }

    /// 根据四类增量列表确定性计算统计摘要。
    #[must_use]
    pub fn compute(
        registered_asset_deltas: &[I18nRegisteredAssetDelta],
        variant_deltas: &[I18nVariantEntryDelta],
        fallback_chain_deltas: &[I18nFallbackChainDelta],
        constraint_deltas: &[I18nVariantConstraintDelta],
    ) -> Self {
        let mut stats = Self::default();
        for d in registered_asset_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.registered_assets_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.registered_assets_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.registered_assets_removed += 1,
            }
        }
        for d in variant_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.variants_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.variants_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.variants_removed += 1,
            }
            if let Some(base) = d.base_entry.as_ref() {
                stats.base_variant_total_bytes = stats
                    .base_variant_total_bytes
                    .saturating_add(base.byte_size);
            }
            if let Some(target) = d.target_entry.as_ref() {
                stats.target_variant_total_bytes = stats
                    .target_variant_total_bytes
                    .saturating_add(target.byte_size);
                stats.patch_variant_payload_bytes = stats
                    .patch_variant_payload_bytes
                    .saturating_add(target.byte_size);
            }
        }
        for d in fallback_chain_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.fallback_chains_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.fallback_chains_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.fallback_chains_removed += 1,
            }
        }
        for d in constraint_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.constraints_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.constraints_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.constraints_removed += 1,
            }
        }
        let delta_i128 = i128::from(stats.target_variant_total_bytes)
            - i128::from(stats.base_variant_total_bytes);
        stats.net_variant_byte_delta =
            delta_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nVariantDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在非阻断告警。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl I18nVariantDeltaAuditStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Clean => 1,
            Self::Warning => 2,
            Self::Blocked => 3,
        }
    }

    /// 解析预检审计状态字符串。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown I18nVariantDeltaAuditStatus `{other}`")),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nVariantDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: I18nVariantDeltaAuditStatus,
    /// 关联的资产路径、语言标签或变体键。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: I18nVariantDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<I18nVariantDeltaAuditFinding>,
}

impl Default for I18nVariantDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: I18nVariantDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl I18nVariantDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性及状态一致性。
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings limit exceeded: {} > {I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.findings.len()
            ));
        }
        let mut derived = I18nVariantDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(format!(
                    "preflight_audit.findings.code length must be in 1..={MAX_AUDIT_CODE_LEN}"
                ));
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings.detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings.target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(format!(
                    "preflight_audit.findings not in canonical ascending order: `{}` precedes `{}`",
                    self.findings[idx - 1].code,
                    finding.code
                ));
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(format!(
                "preflight_audit.status {:?} is lower than highest finding severity {:?}",
                self.status, derived
            ));
        }
        Ok(())
    }
}

/// 构造多语言资产变体增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线默认回退语言（BCP-47）。
    pub base_default_locale: String,
    /// 目标默认回退语言（BCP-47）。
    pub target_default_locale: String,
    /// 基线清单目录 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 已注册逻辑资产类别增量列表。
    pub registered_asset_deltas: Vec<I18nRegisteredAssetDelta>,
    /// 资产变体条目增量列表。
    pub variant_deltas: Vec<I18nVariantEntryDelta>,
    /// 语言回退链增量列表。
    pub fallback_chain_deltas: Vec<I18nFallbackChainDelta>,
    /// 变体约束增量列表。
    pub constraint_deltas: Vec<I18nVariantConstraintDelta>,
    /// 可选附加预检审计发现。
    pub extra_audit_findings: Vec<I18nVariantDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的多语言资产变体增量补丁完整快照（带双层域隔离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchSnapshot {
    /// 模式版本号。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线默认语言标签。
    pub base_default_locale: String,
    /// 目标默认语言标签。
    pub target_default_locale: String,
    /// 基线清单目录 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 已注册逻辑资产类别增量列表。
    pub registered_asset_deltas: Vec<I18nRegisteredAssetDelta>,
    /// 资产变体条目增量列表。
    pub variant_deltas: Vec<I18nVariantEntryDelta>,
    /// 语言回退链增量列表。
    pub fallback_chain_deltas: Vec<I18nFallbackChainDelta>,
    /// 变体约束增量列表。
    pub constraint_deltas: Vec<I18nVariantConstraintDelta>,
    /// 补丁确定性统计摘要。
    pub stats: I18nVariantDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: I18nVariantDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl I18nVariantDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照。
    pub fn build(params: I18nVariantDeltaPatchBuildParams) -> Result<Self, String> {
        if params.snapshot_seq == 0 {
            return Err(String::from("invalid snapshot sequence 0 (must be >= 1)"));
        }
        if params.logical_patch_version == 0 {
            return Err(String::from(
                "invalid logical patch version 0 (must be >= 1)",
            ));
        }
        let patch_id = validate_i18n_variant_delta_patch_id(&params.patch_id)?;
        let base_default_locale =
            normalize_locale("base_default_locale", &params.base_default_locale)?;
        let target_default_locale =
            normalize_locale("target_default_locale", &params.target_default_locale)?;
        validate_digest_hex("base_manifest_blake3_hex", &params.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &params.target_manifest_blake3_hex,
        )?;
        validate_tags_and_metadata(&params.tags, &params.metadata)?;

        check_delta_limit(
            "registered_asset_deltas",
            params.registered_asset_deltas.len(),
        )?;
        check_delta_limit("variant_deltas", params.variant_deltas.len())?;
        check_delta_limit("fallback_chain_deltas", params.fallback_chain_deltas.len())?;
        check_delta_limit("constraint_deltas", params.constraint_deltas.len())?;

        let mut registered_asset_deltas = Vec::with_capacity(params.registered_asset_deltas.len());
        for d in params.registered_asset_deltas {
            registered_asset_deltas.push(I18nRegisteredAssetDelta::new(
                &d.logical_path,
                d.op,
                d.base_kind,
                d.target_kind,
            )?);
        }
        registered_asset_deltas.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
        ensure_unique_sorted_registered(&registered_asset_deltas)?;

        let mut variant_deltas = Vec::with_capacity(params.variant_deltas.len());
        for d in params.variant_deltas {
            let key =
                I18nVariantDeltaKey::new(&d.key.logical_path, &d.key.locale_tag, d.key.mount_id)?;
            let base_entry = match d.base_entry {
                Some(e) => Some(I18nVariantDeltaEntry::new(
                    &e.logical_path,
                    e.kind,
                    &e.locale_tag,
                    &e.variant_path,
                    e.origin,
                    e.blake3_hex,
                    e.byte_size,
                )?),
                None => None,
            };
            let target_entry = match d.target_entry {
                Some(e) => Some(I18nVariantDeltaEntry::new(
                    &e.logical_path,
                    e.kind,
                    &e.locale_tag,
                    &e.variant_path,
                    e.origin,
                    e.blake3_hex,
                    e.byte_size,
                )?),
                None => None,
            };
            variant_deltas.push(I18nVariantEntryDelta::new(
                key,
                d.op,
                base_entry,
                target_entry,
            )?);
        }
        variant_deltas.sort_by(|a, b| a.key.cmp(&b.key));
        ensure_unique_sorted_variants(&variant_deltas)?;

        let mut fallback_chain_deltas = Vec::with_capacity(params.fallback_chain_deltas.len());
        for d in params.fallback_chain_deltas {
            fallback_chain_deltas.push(I18nFallbackChainDelta::new(
                &d.locale_tag,
                d.op,
                d.base_chain,
                d.target_chain,
            )?);
        }
        fallback_chain_deltas.sort_by(|a, b| a.locale_tag.cmp(&b.locale_tag));
        ensure_unique_sorted_fallbacks(&fallback_chain_deltas)?;
        detect_fallback_cycles(&fallback_chain_deltas)?;

        let mut constraint_deltas = Vec::with_capacity(params.constraint_deltas.len());
        for d in params.constraint_deltas {
            let key =
                I18nVariantDeltaKey::new(&d.key.logical_path, &d.key.locale_tag, d.key.mount_id)?;
            constraint_deltas.push(I18nVariantConstraintDelta::new(
                key,
                d.op,
                d.base_constraint,
                d.target_constraint,
            )?);
        }
        constraint_deltas.sort_by(|a, b| a.key.cmp(&b.key));
        ensure_unique_sorted_constraints(&constraint_deltas)?;

        let stats = I18nVariantDeltaPatchStats::compute(
            &registered_asset_deltas,
            &variant_deltas,
            &fallback_chain_deltas,
            &constraint_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_audit_findings(
            &registered_asset_deltas,
            &variant_deltas,
            &constraint_deltas,
            &mut findings,
        );
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(I18nVariantDeltaAuditStatus::Clean);
        let preflight_audit = I18nVariantDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_default_locale,
            target_default_locale,
            base_manifest_blake3_hex: params.base_manifest_blake3_hex,
            target_manifest_blake3_hex: params.target_manifest_blake3_hex,
            registered_asset_deltas,
            variant_deltas,
            fallback_chain_deltas,
            constraint_deltas,
            stats,
            preflight_audit,
            tags: params.tags,
            metadata: params.metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_default_locale);
        hash_str(&mut hasher, &self.target_default_locale);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);

        hash_usize(&mut hasher, self.registered_asset_deltas.len());
        for d in &self.registered_asset_deltas {
            hash_str(&mut hasher, &d.logical_path);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_asset_kind(&mut hasher, d.base_kind);
            hash_opt_asset_kind(&mut hasher, d.target_kind);
        }

        hash_usize(&mut hasher, self.variant_deltas.len());
        for d in &self.variant_deltas {
            hash_delta_key(&mut hasher, &d.key);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_variant_entry(&mut hasher, d.base_entry.as_ref());
            hash_opt_variant_entry(&mut hasher, d.target_entry.as_ref());
        }

        hash_usize(&mut hasher, self.fallback_chain_deltas.len());
        for d in &self.fallback_chain_deltas {
            hash_str(&mut hasher, &d.locale_tag);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_str_slice(&mut hasher, d.base_chain.as_deref());
            hash_opt_str_slice(&mut hasher, d.target_chain.as_deref());
        }

        hash_usize(&mut hasher, self.constraint_deltas.len());
        for d in &self.constraint_deltas {
            hash_delta_key(&mut hasher, &d.key);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_constraint(&mut hasher, d.base_constraint.as_ref());
            hash_opt_constraint(&mut hasher, d.target_constraint.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_usize(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, self.metadata.len());
        for (k, v) in &self.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        hash_to_hex(&hasher.finalize())
    }

    /// 校验快照全部结构约束、规范顺序、统计一致性、回退链无环及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {}: expected {I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION}",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("invalid snapshot_seq 0 (must be >= 1)"));
        }
        if self.logical_patch_version == 0 {
            return Err(String::from(
                "invalid logical_patch_version 0 (must be >= 1)",
            ));
        }
        let norm_patch_id = validate_i18n_variant_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(format!(
                "invalid patch_id `{}`: expected canonical `{norm_patch_id}`",
                self.patch_id
            ));
        }
        let norm_base_locale = normalize_locale("base_default_locale", &self.base_default_locale)?;
        if norm_base_locale != self.base_default_locale {
            return Err(format!(
                "invalid base_default_locale `{}`: expected canonical `{norm_base_locale}`",
                self.base_default_locale
            ));
        }
        let norm_target_locale =
            normalize_locale("target_default_locale", &self.target_default_locale)?;
        if norm_target_locale != self.target_default_locale {
            return Err(format!(
                "invalid target_default_locale `{}`: expected canonical `{norm_target_locale}`",
                self.target_default_locale
            ));
        }
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        check_delta_limit(
            "registered_asset_deltas",
            self.registered_asset_deltas.len(),
        )?;
        check_delta_limit("variant_deltas", self.variant_deltas.len())?;
        check_delta_limit("fallback_chain_deltas", self.fallback_chain_deltas.len())?;
        check_delta_limit("constraint_deltas", self.constraint_deltas.len())?;

        for d in &self.registered_asset_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_registered(&self.registered_asset_deltas)?;

        for d in &self.variant_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_variants(&self.variant_deltas)?;

        for d in &self.fallback_chain_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_fallbacks(&self.fallback_chain_deltas)?;
        detect_fallback_cycles(&self.fallback_chain_deltas)?;

        for d in &self.constraint_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_constraints(&self.constraint_deltas)?;

        let expected_stats = I18nVariantDeltaPatchStats::compute(
            &self.registered_asset_deltas,
            &self.variant_deltas,
            &self.fallback_chain_deltas,
            &self.constraint_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: expected {expected_stats:?}, actual {:?}",
                self.stats
            ));
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "integrity mismatch in patch `{}` payload_blake3_hex: expected {expected_payload}, actual {}",
                self.patch_id, self.payload_blake3_hex
            ));
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "integrity mismatch in patch `{}` content_blake3_hex: expected {expected_content}, actual {}",
                self.patch_id, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> I18nVariantDeltaPatchSummary {
        I18nVariantDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_default_locale: self.base_default_locale.clone(),
            target_default_locale: self.target_default_locale.clone(),
            base_manifest_blake3_hex: self.base_manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: self.target_manifest_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            patch_variant_payload_bytes: self.stats.patch_variant_payload_bytes,
            net_variant_byte_delta: self.stats.net_variant_byte_delta,
            audit_status: self.preflight_audit.status,
            finding_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线默认语言标签。
    pub base_default_locale: String,
    /// 目标默认语言标签。
    pub target_default_locale: String,
    /// 基线清单目录 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 四类增量总条目数。
    pub total_deltas: u64,
    /// 补丁分发载荷字节数。
    pub patch_variant_payload_bytes: u64,
    /// 净体积变化字节数。
    pub net_variant_byte_delta: i64,
    /// 预检审计状态。
    pub audit_status: I18nVariantDeltaAuditStatus,
    /// 审计发现条目数。
    pub finding_count: usize,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nVariantDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

impl I18nVariantDeltaPatchDiffChangeKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Removed => "Removed",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Modified => 2,
            Self::Removed => 3,
        }
    }
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchDiffEntry {
    /// 增量键标识。
    pub key: String,
    /// 变更方向。
    pub change: I18nVariantDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型。
    pub from_op: Option<I18nVariantDeltaOpKind>,
    /// 目标补丁中的操作类型。
    pub to_op: Option<I18nVariantDeltaOpKind>,
}

/// 两版多语言资产变体增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchDiff {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源补丁标识符。
    pub from_patch_id: String,
    /// 目标补丁标识符。
    pub to_patch_id: String,
    /// 源逻辑补丁版本号。
    pub from_logical_patch_version: u64,
    /// 目标逻辑补丁版本号。
    pub to_logical_patch_version: u64,
    /// 基线清单摘要是否发生变化。
    pub base_manifest_changed: bool,
    /// 目标清单摘要是否发生变化。
    pub target_manifest_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// 已注册资产增量差异列表。
    pub registered_asset_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 变体条目增量差异列表。
    pub variant_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 语言回退链增量差异列表。
    pub fallback_chain_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 变体约束增量差异列表。
    pub constraint_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nVariantDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.audit_status_changed
            && self.registered_asset_delta_changes.is_empty()
            && self.variant_delta_changes.is_empty()
            && self.fallback_chain_delta_changes.is_empty()
            && self.constraint_delta_changes.is_empty()
    }

    /// 返回全部差异条目总数。
    #[must_use]
    pub fn total_change_count(&self) -> usize {
        self.registered_asset_delta_changes.len()
            + self.variant_delta_changes.len()
            + self.fallback_chain_delta_changes.len()
            + self.constraint_delta_changes.len()
    }
}

// ============================================================================
// CLI 选项与报告结构体
// ============================================================================

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreInspectOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: I18nVariantDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 历史快照目录检视条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreHistoryItem {
    /// 文件名。
    pub file_name: String,
    /// 从文件名解析的逻辑序号（若可解析）。
    pub filename_seq: Option<u64>,
    /// 文件是否通过完整校验。
    pub valid: bool,
    /// 若有效则为快照摘要。
    pub summary: Option<I18nVariantDeltaPatchSummary>,
    /// 若损坏则为失败原因。
    pub error: Option<String>,
}

/// `inspect` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreInspectReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 存储整体完整性状态。
    pub integrity_status: I18nVariantDeltaPatchStoreIntegrityStatus,
    /// 激活快照文件是否存在。
    pub active_present: bool,
    /// 激活快照是否通过完整校验。
    pub active_valid: bool,
    /// 激活快照摘要（若有效）。
    pub active_summary: Option<I18nVariantDeltaPatchSummary>,
    /// 激活快照错误详情（若损坏）。
    pub active_error: Option<String>,
    /// `.bak` 备份文件是否存在。
    pub backup_present: bool,
    /// 有效历史快照数量。
    pub valid_history_count: usize,
    /// 损坏历史快照数量。
    pub corrupted_history_count: usize,
    /// 历史快照明细列表（按文件名升序）。
    pub history_items: Vec<I18nVariantDeltaPatchStoreHistoryItem>,
    /// 隔离区坏文件列表（按文件名升序）。
    pub quarantine_files: Vec<String>,
    /// 残留 `.tmp` 临时文件列表（按相对路径升序）。
    pub leftover_tmp_files: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreVerifyOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 严格模式（残留 `.tmp` 或隔离区文件也将触发校验失败）。
    pub strict: bool,
    /// 仅校验指定历史逻辑序号。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: I18nVariantDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 单文件离线校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreFileCheck {
    /// 文件角色（`active` / `backup` / `history`）。
    pub role: String,
    /// 规范化相对路径。
    pub relative_path: String,
    /// 是否通过双层 BLAKE3 与结构校验。
    pub valid: bool,
    /// 快照序号（若有效）。
    pub snapshot_seq: Option<u64>,
    /// 补丁标识符（若有效）。
    pub patch_id: Option<String>,
    /// 业务载荷摘要（若有效）。
    pub payload_blake3_hex: Option<String>,
    /// 存储信封摘要（若有效）。
    pub content_blake3_hex: Option<String>,
    /// 错误原因（若失败）。
    pub error: Option<String>,
}

/// `verify` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreVerifyReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 可选目标序号。
    pub target_seq: Option<u64>,
    /// 是否全部校验通过。
    pub verified: bool,
    /// 校验通过文件数。
    pub valid_file_count: usize,
    /// 校验失败文件数。
    pub failed_file_count: usize,
    /// 残留 `.tmp` 文件列表。
    pub leftover_tmp_files: Vec<String>,
    /// 隔离区坏文件列表。
    pub quarantine_files: Vec<String>,
    /// 逐文件校验明细。
    pub checks: Vec<I18nVariantDeltaPatchStoreFileCheck>,
    /// 严格模式告警/违规说明。
    pub strict_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreDiffOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 若存在任何差异则以审计违规退出码 `112` 失败。
    pub fail_on_change: bool,
    /// 若预检审计状态恶化（如 Clean -> Warning/Blocked 或 Warning -> Blocked）则失败（退出码 `112`）。
    pub fail_on_audit_regression: bool,
    /// 若目标补丁状态为 Blocked 则失败（退出码 `112`）。
    pub fail_on_blocked: bool,
    /// 若分发载荷字节数增加则失败（退出码 `112`）。
    pub fail_on_payload_increase: bool,
    /// 输出格式。
    pub format: I18nVariantDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreDiffReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 核心差异报告。
    pub diff: I18nVariantDeltaPatchDiff,
    /// 是否检测到任何差异。
    pub changed: bool,
    /// 源审计状态。
    pub from_audit_status: I18nVariantDeltaAuditStatus,
    /// 目标审计状态。
    pub to_audit_status: I18nVariantDeltaAuditStatus,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 源补丁分发载荷字节数。
    pub from_payload_bytes: u64,
    /// 目标补丁分发载荷字节数。
    pub to_payload_bytes: u64,
    /// 分发载荷是否增加。
    pub payload_increased: bool,
    /// 是否通过全部差异门禁。
    pub gate_passed: bool,
    /// 触发的门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreAuditOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 要求当前激活补丁预检状态必须为 `Clean`。
    pub require_clean: bool,
    /// 若激活或历史快照中存在 `Blocked` 状态则失败（退出码 `112`）。
    pub fail_on_blocked: bool,
    /// 若存在 `Warning`（或更高级别）告警则失败（退出码 `112`）。
    pub fail_on_warnings: bool,
    /// 允许的最大审计发现数（超过则失败，退出码 `112`）。
    pub max_findings: Option<usize>,
    /// 允许的最大分发载荷字节数（超过则失败，退出码 `112`）。
    pub max_payload_bytes: Option<u64>,
    /// 禁止包含语言回退链变更。
    pub disallow_fallback_changes: bool,
    /// 禁止修改默认语言标签（`base_default_locale != target_default_locale`）。
    pub disallow_default_locale_change: bool,
    /// 输出格式。
    pub format: I18nVariantDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 相邻两版历史补丁之间的演进审计跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreAuditTransition {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源补丁标识符。
    pub from_patch_id: String,
    /// 目标补丁标识符。
    pub to_patch_id: String,
    /// 差异条目总数。
    pub total_changes: usize,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 差异报告 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// `audit` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreAuditReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 当前激活补丁摘要。
    pub active_summary: I18nVariantDeltaPatchSummary,
    /// 有效历史快照数量。
    pub history_count: usize,
    /// 相邻版本演进记录。
    pub transitions: Vec<I18nVariantDeltaPatchStoreAuditTransition>,
    /// 是否通过全部策略审计门禁。
    pub policy_gate_passed: bool,
    /// 策略审计违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStorePruneOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 保留的最大历史快照数量（`1..=256`）。
    pub max_history: usize,
    /// 保留的最大隔离区坏文件数量（`1..=256`）。
    pub max_quarantine: usize,
    /// 是否清理残留 `.tmp` 临时文件。
    pub clean_tmp: bool,
    /// 演练模式（仅计算修剪计划，不实际删除任何文件）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: I18nVariantDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStorePruneReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 配置的最大历史保留数。
    pub max_history: usize,
    /// 配置的最大隔离区保留数。
    pub max_quarantine: usize,
    /// 受保护的当前激活快照序号（永不裁剪）。
    pub protected_active_seq: Option<u64>,
    /// 裁剪（或计划裁剪）的历史文件列表。
    pub pruned_history_files: Vec<String>,
    /// 裁剪（或计划裁剪）的隔离区文件列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 清理（或计划清理）的残留 `.tmp` 文件列表。
    pub cleaned_tmp_files: Vec<String>,
    /// 修剪后保留的历史文件数。
    pub retained_history_count: usize,
    /// 修剪后保留的隔离区文件数。
    pub retained_quarantine_count: usize,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

// ============================================================================
// 文件名与快照持久化辅助
// ============================================================================

/// 返回指定逻辑序号对应的标准历史快照文件名。
#[must_use]
pub fn i18n_variant_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史快照文件名中解析逻辑序号。
#[must_use]
pub fn parse_i18n_variant_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION)?;
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq >= 1)
}

/// 校验并规范化补丁唯一标识符。
pub fn validate_i18n_variant_delta_patch_id(raw: &str) -> Result<String, String> {
    if raw.len() < I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(format!(
            "invalid patch_id `{raw}`: length must be in {I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN}..={I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN}"
        ));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid patch_id `{raw}`: must start with lowercase ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid patch_id `{raw}`: only lowercase ASCII letters, digits, '.', '_', '-' allowed"
        ));
    }
    if raw.contains("..") {
        return Err(format!(
            "invalid patch_id `{raw}`: must not contain consecutive dots `..`"
        ));
    }
    Ok(raw.to_owned())
}

/// 将补丁快照编码为规范 LF 结尾 RON 文本。
pub fn to_canonical_i18n_variant_delta_patch_ron(
    snapshot: &I18nVariantDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::with_capacity(1024);
    write_snapshot_ron(snapshot, &mut out);
    if out.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "ron payload exceeds max allowed bytes ({} > {I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES})",
            out.len()
        ));
    }
    Ok(out)
}

/// 解析并校验 RON 或 JSON 格式的多语言资产变体增量补丁快照文本。
pub fn parse_i18n_variant_delta_patch_snapshot_str(
    raw: &str,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, String> {
    if raw.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "{context}: payload size {} exceeds max allowed {I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            raw.len()
        ));
    }
    let trimmed = raw.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        let parsed =
            ParsedJson::parse(raw).map_err(|e| format!("{context}: invalid JSON snapshot: {e}"))?;
        decode_snapshot_from_json(&parsed, context)?
    } else {
        decode_snapshot_from_ron(raw, context)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

/// 将有效补丁快照以原子写入方式持久化到存储目录（写入 `history/`、备份旧激活文件到 `.bak` 并原子更新激活文件）。
pub fn save_i18n_variant_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &I18nVariantDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|e| format!("create history dir `{}`: {e}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine dir `{}`: {e}", quarantine_dir.display()))?;

    let ron = to_canonical_i18n_variant_delta_patch_ron(snapshot)?;
    let bytes = ron.as_bytes();

    let history_path = history_dir.join(i18n_variant_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    atomic_write_bytes(&history_path, bytes)?;

    let active_path = store_dir.join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let bak_path = backup_path_for(&active_path);
        fs::copy(&active_path, &bak_path)
            .map_err(|e| format!("copy backup `{}`: {e}", bak_path.display()))?;
    }
    atomic_write_bytes(&active_path, bytes)?;
    Ok(())
}

/// 计算两版多语言资产变体增量补丁快照的确定性结构化差异（与 `unbound-engine-persist` 逐字节一致）。
pub fn compute_i18n_variant_delta_patch_diff(
    from: &I18nVariantDeltaPatchSnapshot,
    to: &I18nVariantDeltaPatchSnapshot,
) -> Result<I18nVariantDeltaPatchDiff, String> {
    from.validate()?;
    to.validate()?;

    let registered_asset_delta_changes = diff_keyed_deltas(
        &from.registered_asset_deltas,
        &to.registered_asset_deltas,
        |d| d.logical_path.clone(),
        |d| d.op,
    );
    let variant_delta_changes = diff_keyed_deltas(
        &from.variant_deltas,
        &to.variant_deltas,
        |d| d.key.display_key(),
        |d| d.op,
    );
    let fallback_chain_delta_changes = diff_keyed_deltas(
        &from.fallback_chain_deltas,
        &to.fallback_chain_deltas,
        |d| d.locale_tag.clone(),
        |d| d.op,
    );
    let constraint_delta_changes = diff_keyed_deltas(
        &from.constraint_deltas,
        &to.constraint_deltas,
        |d| d.key.display_key(),
        |d| d.op,
    );

    let base_manifest_changed = from.base_manifest_blake3_hex != to.base_manifest_blake3_hex;
    let target_manifest_changed = from.target_manifest_blake3_hex != to.target_manifest_blake3_hex;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.write_bytes(&[
        u8::from(base_manifest_changed),
        u8::from(target_manifest_changed),
        u8::from(audit_status_changed),
    ]);
    hash_diff_entries(&mut hasher, &registered_asset_delta_changes);
    hash_diff_entries(&mut hasher, &variant_delta_changes);
    hash_diff_entries(&mut hasher, &fallback_chain_delta_changes);
    hash_diff_entries(&mut hasher, &constraint_delta_changes);
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(I18nVariantDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_manifest_changed,
        target_manifest_changed,
        audit_status_changed,
        registered_asset_delta_changes,
        variant_delta_changes,
        fallback_chain_delta_changes,
        constraint_delta_changes,
        diff_blake3_hex,
    })
}

// ============================================================================
// 核心 CLI 执行函数（inspect / verify / diff / audit / prune）
// ============================================================================

/// 执行 `inspect` 离线检视操作。
pub fn inspect_i18n_variant_delta_patch_store_cli(
    options: &I18nVariantDeltaPatchStoreInspectOptions,
) -> Result<(I18nVariantDeltaPatchStoreInspectReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = backup_path_for(&active_path);
    let backup_present = backup_path.is_file();

    let (active_present, active_valid, active_summary, active_error) = if active_path.is_file() {
        match read_and_validate_snapshot(&active_path) {
            Ok(snap) => (true, true, Some(snap.summary()), None),
            Err(err) => (true, false, None, Some(err)),
        }
    } else {
        (false, false, None, None)
    };

    let history_dir = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;

    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let filename_seq = parse_i18n_variant_delta_patch_history_sequence(name);
        match read_and_validate_snapshot(&path) {
            Ok(snap) => {
                if let Some(expected_seq) = filename_seq
                    && snap.snapshot_seq != expected_seq
                {
                    corrupted_history_count += 1;
                    history_items.push(I18nVariantDeltaPatchStoreHistoryItem {
                        file_name: name.to_owned(),
                        filename_seq,
                        valid: false,
                        summary: None,
                        error: Some(format!(
                            "filename sequence {expected_seq} does not match snapshot_seq {}",
                            snap.snapshot_seq
                        )),
                    });
                } else {
                    valid_history_count += 1;
                    history_items.push(I18nVariantDeltaPatchStoreHistoryItem {
                        file_name: name.to_owned(),
                        filename_seq,
                        valid: true,
                        summary: Some(snap.summary()),
                        error: None,
                    });
                }
            }
            Err(err) => {
                corrupted_history_count += 1;
                history_items.push(I18nVariantDeltaPatchStoreHistoryItem {
                    file_name: name.to_owned(),
                    filename_seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;

    let integrity_status = if (active_present && !active_valid) || corrupted_history_count > 0 {
        I18nVariantDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && valid_history_count == 0 {
        I18nVariantDeltaPatchStoreIntegrityStatus::Empty
    } else {
        I18nVariantDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = I18nVariantDeltaPatchStoreInspectReport {
        store_dir: store_dir_display,
        integrity_status,
        active_present,
        active_valid,
        active_summary,
        active_error,
        backup_present,
        valid_history_count,
        corrupted_history_count,
        history_items,
        quarantine_files,
        leftover_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);

    let rendered = render_inspect_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if report.integrity_status == I18nVariantDeltaPatchStoreIntegrityStatus::Corrupted {
        return Err(HubError::I18nVariantDeltaPatchStoreVerifyFailed {
            code: "I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `verify` 离线双层 BLAKE3 完整性校验操作。
pub fn verify_i18n_variant_delta_patch_store_cli(
    options: &I18nVariantDeltaPatchStoreVerifyOptions,
) -> Result<(I18nVariantDeltaPatchStoreVerifyReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let mut checks = Vec::new();
    if let Some(target_seq) = options.target_seq {
        if target_seq == 0 {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_SEQ",
                "target `--seq` must be >= 1",
                options.format,
            ));
        }
        let history_name = i18n_variant_delta_patch_history_file_name(target_seq);
        let history_path = options
            .store_dir
            .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(&history_name);
        if !history_path.is_file() {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
                &format!(
                    "history snapshot sequence {target_seq} not found in `{store_dir_display}`"
                ),
                options.format,
            ));
        }
        let rel = format!("{I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME}/{history_name}");
        checks.push(check_snapshot_file(
            "history",
            &rel,
            &history_path,
            Some(target_seq),
        ));
    } else {
        let active_path = options
            .store_dir
            .join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
        if active_path.is_file() {
            checks.push(check_snapshot_file(
                "active",
                I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME,
                &active_path,
                None,
            ));
        }
        let backup_path = backup_path_for(&active_path);
        if backup_path.is_file() {
            let bak_rel = format!(
                "{I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX}"
            );
            checks.push(check_snapshot_file("backup", &bak_rel, &backup_path, None));
        }
        let history_dir = options
            .store_dir
            .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME);
        for path in list_sorted_files(&history_dir).map_err(|e| {
            make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
        })? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION) {
                continue;
            }
            let expected_seq = parse_i18n_variant_delta_patch_history_sequence(name);
            let rel = format!("{I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
            checks.push(check_snapshot_file("history", &rel, &path, expected_seq));
        }
    }

    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;

    let mut strict_violations = Vec::new();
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

    let mut report = I18nVariantDeltaPatchStoreVerifyReport {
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
        return Err(HubError::I18nVariantDeltaPatchStoreVerifyFailed {
            code: "I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `diff` 两版补丁差异对比与可选策略门禁。
pub fn diff_i18n_variant_delta_patch_store_cli(
    options: &I18nVariantDeltaPatchStoreDiffOptions,
) -> Result<(I18nVariantDeltaPatchStoreDiffReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let from_snap = load_sequence_snapshot(&options.store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_snapshot(&options.store_dir, options.to_seq, options.format)?;

    let diff = compute_i18n_variant_delta_patch_diff(&from_snap, &to_snap).map_err(|e| {
        make_verify_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED",
            &e,
            options.format,
        )
    })?;

    let changed = !diff.is_empty();
    let from_audit_status = from_snap.preflight_audit.status;
    let to_audit_status = to_snap.preflight_audit.status;
    let audit_regressed = to_audit_status > from_audit_status;
    let from_payload_bytes = from_snap.stats.patch_variant_payload_bytes;
    let to_payload_bytes = to_snap.stats.patch_variant_payload_bytes;
    let payload_increased = to_payload_bytes > from_payload_bytes;

    let mut gate_violations = Vec::new();
    if options.fail_on_change && changed {
        gate_violations.push(format!(
            "diff detected {} delta change(s) between seq {} and seq {}",
            diff.total_change_count(),
            options.from_seq,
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
    if options.fail_on_blocked && to_audit_status == I18nVariantDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "target snapshot seq {} has Blocked preflight audit status",
            options.to_seq
        ));
    }
    if options.fail_on_payload_increase && payload_increased {
        gate_violations.push(format!(
            "patch_variant_payload_bytes increased from {from_payload_bytes} to {to_payload_bytes}"
        ));
    }

    let gate_passed = gate_violations.is_empty();
    let mut report = I18nVariantDeltaPatchStoreDiffReport {
        store_dir: store_dir_display,
        diff,
        changed,
        from_audit_status,
        to_audit_status,
        audit_regressed,
        from_payload_bytes,
        to_payload_bytes,
        payload_increased,
        gate_passed,
        gate_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);

    let rendered = render_diff_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.gate_passed {
        return Err(HubError::I18nVariantDeltaPatchStoreAuditViolation {
            code: "I18N_VARIANT_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `audit` 离线策略审计与门禁检查。
pub fn audit_i18n_variant_delta_patch_store_cli(
    options: &I18nVariantDeltaPatchStoreAuditOptions,
) -> Result<(I18nVariantDeltaPatchStoreAuditReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    if !active_path.is_file() {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_EMPTY",
            &format!("no active snapshot found in `{store_dir_display}`"),
            options.format,
        ));
    }
    let active_snap = read_and_validate_snapshot(&active_path).map_err(|e| {
        make_verify_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED",
            &e,
            options.format,
        )
    })?;

    let history_dir = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_snaps: Vec<I18nVariantDeltaPatchSnapshot> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let snap = read_and_validate_snapshot(&path).map_err(|e| {
            make_verify_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                options.format,
            )
        })?;
        history_snaps.push(snap);
    }
    history_snaps.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in history_snaps.windows(2) {
        let diff = compute_i18n_variant_delta_patch_diff(&pair[0], &pair[1]).map_err(|e| {
            make_verify_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED",
                &e,
                options.format,
            )
        })?;
        transitions.push(I18nVariantDeltaPatchStoreAuditTransition {
            from_seq: pair[0].snapshot_seq,
            to_seq: pair[1].snapshot_seq,
            from_patch_id: pair[0].patch_id.clone(),
            to_patch_id: pair[1].patch_id.clone(),
            total_changes: diff.total_change_count(),
            audit_regressed: pair[1].preflight_audit.status > pair[0].preflight_audit.status,
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let mut gate_violations = Vec::new();
    let active_status = active_snap.preflight_audit.status;
    if options.require_clean && active_status != I18nVariantDeltaAuditStatus::Clean {
        gate_violations.push(format!(
            "active snapshot seq {} audit status is {} (required Clean)",
            active_snap.snapshot_seq,
            active_status.as_str()
        ));
    }
    if options.fail_on_blocked && active_status == I18nVariantDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) is Blocked with {} finding(s)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_snap.preflight_audit.findings.len()
        ));
    }
    if options.fail_on_warnings && active_status >= I18nVariantDeltaAuditStatus::Warning {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) has audit status {} (>= Warning)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_status.as_str()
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
    if let Some(max_bytes) = options.max_payload_bytes
        && active_snap.stats.patch_variant_payload_bytes > max_bytes
    {
        gate_violations.push(format!(
            "active snapshot patch_variant_payload_bytes {} exceeds --max-payload-bytes {max_bytes}",
            active_snap.stats.patch_variant_payload_bytes
        ));
    }
    if options.disallow_fallback_changes && !active_snap.fallback_chain_deltas.is_empty() {
        gate_violations.push(format!(
            "active snapshot contains {} fallback chain delta(s) while --disallow-fallback-changes is set",
            active_snap.fallback_chain_deltas.len()
        ));
    }
    if options.disallow_default_locale_change
        && active_snap.base_default_locale != active_snap.target_default_locale
    {
        gate_violations.push(format!(
            "active snapshot changes default locale from `{}` to `{}` while --disallow-default-locale-change is set",
            active_snap.base_default_locale, active_snap.target_default_locale
        ));
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = I18nVariantDeltaPatchStoreAuditReport {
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
        return Err(HubError::I18nVariantDeltaPatchStoreAuditViolation {
            code: "I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `prune` 安全修剪操作（始终保护当前激活快照序号，支持 `--dry-run`）。
pub fn prune_i18n_variant_delta_patch_store_cli(
    options: &I18nVariantDeltaPatchStorePruneOptions,
) -> Result<(I18nVariantDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0 || options.max_history > I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "invalid --max-history {} (must be in 1..={I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT})",
                options.max_history
            ),
            options.format,
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "invalid --max-quarantine {} (must be in 1..={I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT})",
                options.max_quarantine
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.is_file() {
        let snap = read_and_validate_snapshot(&active_path).map_err(|e| {
            make_verify_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                options.format,
            )
        })?;
        Some(snap.snapshot_seq)
    } else {
        None
    };

    // 1. 收集并按序号升序裁剪历史快照（始终保护 `protected_active_seq`）。
    let history_dir = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_files: Vec<(Option<u64>, String, PathBuf)> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let seq = parse_i18n_variant_delta_patch_history_sequence(name);
        history_files.push((seq, name.to_owned(), path));
    }
    history_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut pruned_history_files = Vec::new();
    let total_history = history_files.len();
    let mut remaining = total_history;
    for (seq, name, path) in &history_files {
        if remaining <= options.max_history {
            break;
        }
        if protected_active_seq.is_some() && *seq == protected_active_seq {
            continue;
        }
        if !options.dry_run {
            fs::remove_file(path).map_err(|e| {
                make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_IO",
                    &format!("remove history file `{}`: {e}", path.display()),
                    options.format,
                )
            })?;
        }
        pruned_history_files.push(format!(
            "{I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
        ));
        remaining = remaining.saturating_sub(1);
    }
    let retained_history_count = remaining;

    // 2. 裁剪超限隔离区坏文件（按字典序最旧优先）。
    let quarantine_dir = options
        .store_dir
        .join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut quarantine_paths = list_sorted_files(&quarantine_dir).map_err(|e| {
        make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let mut pruned_quarantine_files = Vec::new();
    while quarantine_paths.len() > options.max_quarantine {
        let oldest = quarantine_paths.remove(0);
        let name = oldest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_owned();
        if !options.dry_run {
            fs::remove_file(&oldest).map_err(|e| {
                make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_IO",
                    &format!("remove quarantine file `{}`: {e}", oldest.display()),
                    options.format,
                )
            })?;
        }
        pruned_quarantine_files.push(format!(
            "{I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
        ));
    }
    let retained_quarantine_count = quarantine_paths.len();

    // 3. 可选清理残留 `.tmp` 临时文件。
    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_entries = list_leftover_tmp_entries(&options.store_dir).map_err(|e| {
            make_io_or_format_error("I18N_VARIANT_DELTA_PATCH_STORE_IO", &e, options.format)
        })?;
        for (rel, path) in tmp_entries {
            if !options.dry_run {
                fs::remove_file(&path).map_err(|e| {
                    make_io_or_format_error(
                        "I18N_VARIANT_DELTA_PATCH_STORE_IO",
                        &format!("remove temp file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = I18nVariantDeltaPatchStorePruneReport {
        store_dir: store_dir_display,
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        retained_history_count,
        retained_quarantine_count,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);

    let rendered = render_prune_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

// ============================================================================
// CLI 命令行参数解析与分发入口
// ============================================================================

/// 返回 `i18n-variant-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn i18n_variant_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub i18n-variant-delta-patch-store - offline verification, diff, audit, and prune CLI for i18n variant delta patch stores (Spec #297)",
        "",
        "Usage:",
        "  unbound-engine-hub i18n-variant-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-delta-patch-store diff (<store_dir> | --store <store_dir>) --from <seq> --to <seq> [--fail-on-change] [--fail-on-audit-regression] [--fail-on-blocked] [--fail-on-payload-increase] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-clean] [--fail-on-blocked] [--fail-on-warnings] [--max-findings <usize>] [--max-payload-bytes <u64>] [--disallow-fallback-changes] [--disallow-default-locale-change] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-variant-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "Exit codes:",
        "  0   - Success (all checks and policy gates passed)",
        "  111 - Verification failure (corrupted/tampered snapshot, dual-layer BLAKE3 mismatch, or strict residual files)",
        "  112 - Audit violation (policy gate or diff gate failure)",
        "  113 - I/O, missing store/sequence, invalid config, or format error",
    ]
    .join("\n")
}

/// 分发 `unbound-engine-hub i18n-variant-delta-patch-store` 子命令参数。
pub fn run_i18n_variant_delta_patch_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    };
    match action.as_str() {
        "help" | "--help" | "-h" => Ok(i18n_variant_delta_patch_store_usage_text()),
        "inspect" => run_inspect_args(rest),
        "verify" => run_verify_args(rest),
        "diff" => run_diff_args(rest),
        "audit" => run_audit_args(rest),
        "prune" => run_prune_args(rest),
        other => Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` for `i18n-variant-delta-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
            detect_requested_format(rest),
        )),
    }
}

fn detect_requested_format(args: &[String]) -> I18nVariantDeltaPatchStoreOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return I18nVariantDeltaPatchStoreOutputFormat::Json;
        }
        if arg == "--ron" {
            return I18nVariantDeltaPatchStoreOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1)
            && let Ok(fmt) = I18nVariantDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = I18nVariantDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    I18nVariantDeltaPatchStoreOutputFormat::Text
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut I18nVariantDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    let err_fmt = *format;
    if arg == "--store" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                "missing value for `--store`",
                err_fmt,
            ));
        };
        *store_dir = Some(PathBuf::from(val));
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--store=") {
        *store_dir = Some(PathBuf::from(val));
        *idx += 1;
        return Ok(true);
    }
    if arg == "--format" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_FORMAT",
                "missing value for `--format` (expected `text`, `json`, or `ron`)",
                err_fmt,
            ));
        };
        *format = I18nVariantDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--format=") {
        *format = I18nVariantDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--json" {
        *format = I18nVariantDeltaPatchStoreOutputFormat::Json;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--ron" {
        *format = I18nVariantDeltaPatchStoreOutputFormat::Ron;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--out" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                "missing value for `--out`",
                err_fmt,
            ));
        };
        *out_path = Some(PathBuf::from(val));
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--out=") {
        *out_path = Some(PathBuf::from(val));
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    action: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_MISSING_STORE",
            &format!("missing `<store_dir>` or `--store <store_dir>` for `{action}`"),
            format,
        )
    })
}

fn run_inspect_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nVariantDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `inspect`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "inspect", format)?;
    let (_, rendered) =
        inspect_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreInspectOptions {
            store_dir,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_verify_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = I18nVariantDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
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
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--seq`",
                    detect_requested_format(args),
                ));
            };
            target_seq = Some(parse_u64_flag("--seq", val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seq=") {
            target_seq = Some(parse_u64_flag("--seq", val, detect_requested_format(args))?);
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `verify`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "verify", format)?;
    let (_, rendered) =
        verify_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_diff_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut fail_on_payload_increase = false;
    let mut format = I18nVariantDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--from" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--from`",
                    detect_requested_format(args),
                ));
            };
            from_seq = Some(parse_u64_flag(
                "--from",
                val,
                detect_requested_format(args),
            )?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_seq = Some(parse_u64_flag(
                "--from",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if arg == "--to" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--to`",
                    detect_requested_format(args),
                ));
            };
            to_seq = Some(parse_u64_flag("--to", val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_seq = Some(parse_u64_flag("--to", val, detect_requested_format(args))?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-audit-regression" {
            fail_on_audit_regression = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if arg == "--fail-on-payload-increase" {
            fail_on_payload_increase = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `diff`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "diff", format)?;
    let Some(from_seq) = from_seq else {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--from <seq>` for `diff`",
            format,
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--to <seq>` for `diff`",
            format,
        ));
    };
    let (_, rendered) =
        diff_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_audit_regression,
            fail_on_blocked,
            fail_on_payload_increase,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_audit_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut require_clean = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut max_findings: Option<usize> = None;
    let mut max_payload_bytes: Option<u64> = None;
    let mut disallow_fallback_changes = false;
    let mut disallow_default_locale_change = false;
    let mut format = I18nVariantDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--require-clean" {
            require_clean = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            fail_on_warnings = true;
            idx += 1;
        } else if arg == "--max-findings" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--max-findings`",
                    detect_requested_format(args),
                ));
            };
            max_findings = Some(parse_usize_flag(
                "--max-findings",
                val,
                detect_requested_format(args),
            )?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-findings=") {
            max_findings = Some(parse_usize_flag(
                "--max-findings",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if arg == "--max-payload-bytes" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--max-payload-bytes`",
                    detect_requested_format(args),
                ));
            };
            max_payload_bytes = Some(parse_u64_flag(
                "--max-payload-bytes",
                val,
                detect_requested_format(args),
            )?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-payload-bytes=") {
            max_payload_bytes = Some(parse_u64_flag(
                "--max-payload-bytes",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if arg == "--disallow-fallback-changes" {
            disallow_fallback_changes = true;
            idx += 1;
        } else if arg == "--disallow-default-locale-change" {
            disallow_default_locale_change = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `audit`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "audit", format)?;
    let (_, rendered) =
        audit_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreAuditOptions {
            store_dir,
            require_clean,
            fail_on_blocked,
            fail_on_warnings,
            max_findings,
            max_payload_bytes,
            disallow_fallback_changes,
            disallow_default_locale_change,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_prune_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_variant_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = I18nVariantDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--max-history" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--max-history`",
                    detect_requested_format(args),
                ));
            };
            max_history = parse_usize_flag("--max-history", val, detect_requested_format(args))?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-history=") {
            max_history = parse_usize_flag("--max-history", val, detect_requested_format(args))?;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--max-quarantine`",
                    detect_requested_format(args),
                ));
            };
            max_quarantine =
                parse_usize_flag("--max-quarantine", val, detect_requested_format(args))?;
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine =
                parse_usize_flag("--max-quarantine", val, detect_requested_format(args))?;
            idx += 1;
        } else if arg == "--clean-tmp" {
            clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `prune`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "prune", format)?;
    let (_, rendered) =
        prune_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStorePruneOptions {
            store_dir,
            max_history,
            max_quarantine,
            clean_tmp,
            dry_run,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid integer `{raw}` for `{flag}`"),
            format,
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid integer `{raw}` for `{flag}`"),
            format,
        )
    })
}

// ============================================================================
// 内部校验、哈希、差异与文件操作辅助
// ============================================================================

fn normalize_virtual_path(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() {
        return Err(format!("virtual path in `{field}` must not be empty"));
    }
    if trimmed.len() > MAX_VIRTUAL_PATH_LEN {
        return Err(format!(
            "virtual path in `{field}` exceeds max length {MAX_VIRTUAL_PATH_LEN}"
        ));
    }
    if trimmed.starts_with('/') || trimmed.ends_with('/') {
        return Err(format!(
            "virtual path `{raw}` in `{field}` must be relative without leading/trailing `/`"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!(
            "virtual path `{raw}` in `{field}` must not contain control characters"
        ));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains(':') {
            return Err(format!(
                "virtual path `{raw}` in `{field}` contains invalid segment `{seg}`"
            ));
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in RESERVED_PATH_PREFIXES {
        if lower.starts_with(prefix) {
            return Err(format!(
                "virtual path `{raw}` in `{field}` targets reserved namespace `{prefix}`"
            ));
        }
    }
    Ok(trimmed)
}

fn normalize_locale(field: &str, raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).map_err(|_| format!("invalid BCP-47 locale `{raw}` in `{field}`"))
}

fn validate_mount_id(mount_id: &str) -> Result<(), String> {
    if mount_id.is_empty() {
        return Err(String::from("mount_id must not be empty"));
    }
    if mount_id.len() > MAX_MOUNT_ID_LEN {
        return Err(format!("mount_id exceeds max length {MAX_MOUNT_ID_LEN}"));
    }
    if mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(String::from(
            "mount_id must not contain whitespace or control chars",
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(format!(
            "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
        ));
    }
    Ok(())
}

fn normalize_fallback_chain(locale_tag: &str, chain: &[String]) -> Result<Vec<String>, String> {
    if chain.is_empty() {
        return Err(format!(
            "invalid fallback chain for `{locale_tag}`: must not be empty"
        ));
    }
    if chain.len() > I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN {
        return Err(format!(
            "fallback_chain length {} exceeds max allowed {I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN}",
            chain.len()
        ));
    }
    let mut normalized = Vec::with_capacity(chain.len());
    let mut seen = BTreeSet::new();
    for raw in chain {
        let norm = normalize_locale("fallback_chain", raw)?;
        if norm == locale_tag {
            return Err(format!(
                "invalid fallback chain for `{locale_tag}`: must not reference itself"
            ));
        }
        if !seen.insert(norm.clone()) {
            return Err(format!(
                "invalid fallback chain for `{locale_tag}`: duplicate locale `{norm}`"
            ));
        }
        normalized.push(norm);
    }
    Ok(normalized)
}

fn detect_fallback_cycles(deltas: &[I18nFallbackChainDelta]) -> Result<(), String> {
    let mut graph: BTreeMap<&str, &[String]> = BTreeMap::new();
    for d in deltas {
        if let Some(chain) = d.target_chain.as_deref() {
            graph.insert(d.locale_tag.as_str(), chain);
        }
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for &start in graph.keys() {
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs_cycle(start, &graph, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node: &'a str,
    graph: &BTreeMap<&'a str, &'a [String]>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Result<(), String> {
    state.insert(node, 1);
    stack.push(node.to_owned());
    if let Some(&neighbors) = graph.get(node) {
        for next in neighbors {
            let next_str = next.as_str();
            match state.get(next_str).copied().unwrap_or(0) {
                1 => {
                    let pos = stack.iter().position(|s| s == next_str).unwrap_or(0);
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(next.clone());
                    return Err(format!(
                        "fallback chain cycle detected: {}",
                        cycle.join(" -> ")
                    ));
                }
                0 if graph.contains_key(next_str) => {
                    dfs_cycle(next_str, graph, state, stack)?;
                }
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
    Ok(())
}

fn check_delta_limit(field: &str, actual: usize) -> Result<(), String> {
    if actual > I18N_VARIANT_DELTA_PATCH_MAX_DELTAS {
        return Err(format!(
            "limit exceeded for `{field}`: {actual} > {I18N_VARIANT_DELTA_PATCH_MAX_DELTAS}"
        ));
    }
    Ok(())
}

fn ensure_unique_sorted_registered(deltas: &[I18nRegisteredAssetDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].logical_path.cmp(&pair[1].logical_path) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!(
                    "duplicate registered_asset_deltas key `{}`",
                    pair[1].logical_path
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "registered_asset_deltas not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].logical_path, pair[1].logical_path
                ));
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_variants(deltas: &[I18nVariantEntryDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].key.cmp(&pair[1].key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!(
                    "duplicate variant_deltas key `{}`",
                    pair[1].key.display_key()
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "variant_deltas not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].key.display_key(),
                    pair[1].key.display_key()
                ));
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_fallbacks(deltas: &[I18nFallbackChainDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].locale_tag.cmp(&pair[1].locale_tag) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!(
                    "duplicate fallback_chain_deltas key `{}`",
                    pair[1].locale_tag
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "fallback_chain_deltas not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].locale_tag, pair[1].locale_tag
                ));
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_constraints(deltas: &[I18nVariantConstraintDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].key.cmp(&pair[1].key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!(
                    "duplicate constraint_deltas key `{}`",
                    pair[1].key.display_key()
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "constraint_deltas not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].key.display_key(),
                    pair[1].key.display_key()
                ));
            }
        }
    }
    Ok(())
}

fn collect_deterministic_audit_findings(
    registered_asset_deltas: &[I18nRegisteredAssetDelta],
    variant_deltas: &[I18nVariantEntryDelta],
    constraint_deltas: &[I18nVariantConstraintDelta],
    findings: &mut Vec<I18nVariantDeltaAuditFinding>,
) {
    let mut target_kinds: BTreeMap<&str, I18nVariantDeltaAssetKind> = BTreeMap::new();
    for d in registered_asset_deltas {
        if let Some(kind) = d.target_kind {
            target_kinds.insert(d.logical_path.as_str(), kind);
        }
    }
    let mut target_constraints: BTreeMap<&I18nVariantDeltaKey, &I18nVariantDeltaConstraint> =
        BTreeMap::new();
    for cd in constraint_deltas {
        if let Some(c) = cd.target_constraint.as_ref() {
            target_constraints.insert(&cd.key, c);
        }
    }
    for vd in variant_deltas {
        if let Some(target) = vd.target_entry.as_ref() {
            if let Some(&expected_kind) = target_kinds.get(vd.key.logical_path.as_str())
                && expected_kind != target.kind
            {
                findings.push(I18nVariantDeltaAuditFinding {
                    code: String::from("ASSET_KIND_CONFLICT"),
                    severity: I18nVariantDeltaAuditStatus::Blocked,
                    target_key: vd.key.display_key(),
                    detail: format!(
                        "variant kind {:?} conflicts with registered asset kind {:?}",
                        target.kind, expected_kind
                    ),
                });
            }
            if let Some(constraint) = target_constraints.get(&vd.key)
                && let Some(max_bytes) = constraint.max_byte_size
                && target.byte_size > max_bytes
            {
                findings.push(I18nVariantDeltaAuditFinding {
                    code: String::from("CONSTRAINT_SIZE_LIMIT_EXCEEDED"),
                    severity: I18nVariantDeltaAuditStatus::Blocked,
                    target_key: vd.key.display_key(),
                    detail: format!(
                        "variant byte_size {} exceeds constraint max_byte_size {}",
                        target.byte_size, max_bytes
                    ),
                });
            }
        }
    }
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds max allowed {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(format!("invalid tag `{tag}`"));
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds max allowed {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(format!("invalid metadata key `{k}`"));
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!("invalid metadata value for key `{k}`"));
        }
    }
    Ok(())
}

fn diff_keyed_deltas<T, K, O>(
    from: &[T],
    to: &[T],
    key_fn: K,
    op_fn: O,
) -> Vec<I18nVariantDeltaPatchDiffEntry>
where
    T: PartialEq,
    K: Fn(&T) -> String,
    O: Fn(&T) -> I18nVariantDeltaOpKind,
{
    let mut from_map: BTreeMap<String, &T> = BTreeMap::new();
    for item in from {
        from_map.insert(key_fn(item), item);
    }
    let mut to_map: BTreeMap<String, &T> = BTreeMap::new();
    for item in to {
        to_map.insert(key_fn(item), item);
    }
    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    all_keys.extend(from_map.keys().cloned());
    all_keys.extend(to_map.keys().cloned());

    let mut changes = Vec::new();
    for key in all_keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(&to_item)) => changes.push(I18nVariantDeltaPatchDiffEntry {
                key,
                change: I18nVariantDeltaPatchDiffChangeKind::Added,
                from_op: None,
                to_op: Some(op_fn(to_item)),
            }),
            (Some(&from_item), None) => changes.push(I18nVariantDeltaPatchDiffEntry {
                key,
                change: I18nVariantDeltaPatchDiffChangeKind::Removed,
                from_op: Some(op_fn(from_item)),
                to_op: None,
            }),
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                changes.push(I18nVariantDeltaPatchDiffEntry {
                    key,
                    change: I18nVariantDeltaPatchDiffChangeKind::Modified,
                    from_op: Some(op_fn(from_item)),
                    to_op: Some(op_fn(to_item)),
                });
            }
            _ => {}
        }
    }
    changes
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, v: i32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i64(hasher: &mut Blake3Hasher, v: i64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_asset_kind(hasher: &mut Blake3Hasher, kind: Option<I18nVariantDeltaAssetKind>) {
    match kind {
        None => hasher.write_bytes(&[0]),
        Some(k) => hasher.write_bytes(&[1, k.digest_tag()]),
    }
}

fn hash_delta_key(hasher: &mut Blake3Hasher, key: &I18nVariantDeltaKey) {
    hash_str(hasher, &key.logical_path);
    hash_str(hasher, &key.locale_tag);
    hash_str(hasher, &key.mount_id);
}

fn hash_opt_variant_entry(hasher: &mut Blake3Hasher, entry: Option<&I18nVariantDeltaEntry>) {
    match entry {
        None => hasher.write_bytes(&[0]),
        Some(e) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, &e.logical_path);
            hasher.write_bytes(&[e.kind.digest_tag()]);
            hash_str(hasher, &e.locale_tag);
            hash_str(hasher, &e.variant_path);
            hash_str(hasher, &e.origin.mount_id);
            match e.origin.tier {
                I18nVariantDeltaLayerTier::Base => hasher.write_bytes(&[1]),
                I18nVariantDeltaLayerTier::Dlc(p) => {
                    hasher.write_bytes(&[2]);
                    hash_i32(hasher, p);
                }
                I18nVariantDeltaLayerTier::Mod(p) => {
                    hasher.write_bytes(&[3]);
                    hash_i32(hasher, p);
                }
                I18nVariantDeltaLayerTier::Patch(p) => {
                    hasher.write_bytes(&[4]);
                    hash_i32(hasher, p);
                }
            }
            hash_i32(hasher, e.origin.priority);
            hash_str(hasher, &e.blake3_hex);
            hash_u64(hasher, e.byte_size);
        }
    }
}

fn hash_opt_str_slice(hasher: &mut Blake3Hasher, slice: Option<&[String]>) {
    match slice {
        None => hasher.write_bytes(&[0]),
        Some(items) => {
            hasher.write_bytes(&[1]);
            hash_usize(hasher, items.len());
            for item in items {
                hash_str(hasher, item);
            }
        }
    }
}

fn hash_opt_constraint(hasher: &mut Blake3Hasher, c: Option<&I18nVariantDeltaConstraint>) {
    match c {
        None => hasher.write_bytes(&[0]),
        Some(constraint) => {
            hasher.write_bytes(&[1]);
            hash_usize(hasher, constraint.platforms.len());
            for p in &constraint.platforms {
                hasher.write_bytes(&[p.digest_tag()]);
            }
            hasher.write_bytes(&[
                constraint.min_quality.digest_tag(),
                constraint.max_quality.digest_tag(),
            ]);
            match constraint.max_byte_size {
                None => hasher.write_bytes(&[0]),
                Some(sz) => {
                    hasher.write_bytes(&[1]);
                    hash_u64(hasher, sz);
                }
            }
        }
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, s: &I18nVariantDeltaPatchStats) {
    hash_u64(hasher, s.registered_assets_added);
    hash_u64(hasher, s.registered_assets_modified);
    hash_u64(hasher, s.registered_assets_removed);
    hash_u64(hasher, s.variants_added);
    hash_u64(hasher, s.variants_modified);
    hash_u64(hasher, s.variants_removed);
    hash_u64(hasher, s.fallback_chains_added);
    hash_u64(hasher, s.fallback_chains_modified);
    hash_u64(hasher, s.fallback_chains_removed);
    hash_u64(hasher, s.constraints_added);
    hash_u64(hasher, s.constraints_modified);
    hash_u64(hasher, s.constraints_removed);
    hash_u64(hasher, s.base_variant_total_bytes);
    hash_u64(hasher, s.target_variant_total_bytes);
    hash_u64(hasher, s.patch_variant_payload_bytes);
    hash_i64(hasher, s.net_variant_byte_delta);
}

fn hash_audit(hasher: &mut Blake3Hasher, audit: &I18nVariantDeltaPreflightAudit) {
    hasher.write_bytes(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.write_bytes(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn hash_diff_entries(hasher: &mut Blake3Hasher, entries: &[I18nVariantDeltaPatchDiffEntry]) {
    hash_usize(hasher, entries.len());
    for e in entries {
        hash_str(hasher, &e.key);
        hasher.write_bytes(&[e.change.digest_tag()]);
        hasher.write_bytes(&[e.from_op.map_or(0, I18nVariantDeltaOpKind::digest_tag)]);
        hasher.write_bytes(&[e.to_op.map_or(0, I18nVariantDeltaOpKind::digest_tag)]);
    }
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.is_dir() {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist or is not a directory",
                normalize_display_path(store_dir)
            ),
            format,
        ));
    }
    Ok(())
}

fn list_sorted_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir `{}`: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("read_dir_entry `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn list_quarantine_file_names(store_dir: &Path) -> Result<Vec<String>, String> {
    let qdir = store_dir.join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut names = Vec::new();
    for path in list_sorted_files(&qdir)? {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            names.push(format!(
                "{I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
            ));
        }
    }
    names.sort();
    Ok(names)
}

fn list_leftover_tmp_entries(store_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut entries = Vec::new();
    for (prefix, dir) in [
        ("", store_dir.to_path_buf()),
        (
            I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME,
            store_dir.join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME),
        ),
        (
            I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME,
            store_dir.join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME),
        ),
    ] {
        for path in list_sorted_files(&dir)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX) {
                let rel = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                entries.push((rel, path));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn list_leftover_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_leftover_tmp_entries(store_dir)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect())
}

fn read_and_validate_snapshot(path: &Path) -> Result<I18nVariantDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
    if bytes.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "`{}` size {} exceeds max allowed {I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            bytes.len()
        ));
    }
    let raw = std::str::from_utf8(&bytes)
        .map_err(|e| format!("invalid UTF-8 in `{}`: {e}", path.display()))?;
    parse_i18n_variant_delta_patch_snapshot_str(raw, &normalize_display_path(path))
}

fn load_sequence_snapshot(
    store_dir: &Path,
    seq: u64,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<I18nVariantDeltaPatchSnapshot, HubError> {
    if seq == 0 {
        return Err(make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_INVALID_SEQ",
            "snapshot sequence must be >= 1",
            format,
        ));
    }
    let history_path = store_dir
        .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_variant_delta_patch_history_file_name(seq));
    if history_path.is_file() {
        let snap = read_and_validate_snapshot(&history_path).map_err(|e| {
            make_verify_error("I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED", &e, format)
        })?;
        if snap.snapshot_seq != seq {
            return Err(make_verify_error(
                "I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED",
                &format!(
                    "history file for seq {seq} contains mismatched snapshot_seq {}",
                    snap.snapshot_seq
                ),
                format,
            ));
        }
        return Ok(snap);
    }
    let active_path = store_dir.join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let snap = read_and_validate_snapshot(&active_path).map_err(|e| {
            make_verify_error("I18N_VARIANT_DELTA_PATCH_STORE_CORRUPTED", &e, format)
        })?;
        if snap.snapshot_seq == seq {
            return Ok(snap);
        }
    }
    Err(make_io_or_format_error(
        "I18N_VARIANT_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
        &format!(
            "snapshot sequence {seq} not found in `{}`",
            normalize_display_path(store_dir)
        ),
        format,
    ))
}

fn check_snapshot_file(
    role: &str,
    relative_path: &str,
    path: &Path,
    expected_seq: Option<u64>,
) -> I18nVariantDeltaPatchStoreFileCheck {
    match read_and_validate_snapshot(path) {
        Ok(snap) => {
            if let Some(exp) = expected_seq
                && snap.snapshot_seq != exp
            {
                return I18nVariantDeltaPatchStoreFileCheck {
                    role: role.to_owned(),
                    relative_path: relative_path.to_owned(),
                    valid: false,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id),
                    payload_blake3_hex: Some(snap.payload_blake3_hex),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    error: Some(format!(
                        "filename sequence {exp} does not match snapshot_seq {}",
                        snap.snapshot_seq
                    )),
                };
            }
            I18nVariantDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                relative_path: relative_path.to_owned(),
                valid: true,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id),
                payload_blake3_hex: Some(snap.payload_blake3_hex),
                content_blake3_hex: Some(snap.content_blake3_hex),
                error: None,
            }
        }
        Err(err) => I18nVariantDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            relative_path: relative_path.to_owned(),
            valid: false,
            snapshot_seq: None,
            patch_id: None,
            payload_blake3_hex: None,
            content_blake3_hex: None,
            error: Some(err),
        },
    }
}

/// 原子写入文件（先写同目录临时文件 -> `sync_all` -> 原子重命名替换，失败时清理临时文件）。
fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create parent directory `{}`: {e}", parent.display()))?;

    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_path = parent.join(format!(
        ".{file_name}.{pid}.{seq}{I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX}"
    ));

    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path)
            .map_err(|e| format!("create temp file `{}`: {e}", temp_path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp file `{}`: {e}", temp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file `{}`: {e}", temp_path.display()))?;
        drop(file);
        fs::rename(&temp_path, target_path).map_err(|e| {
            format!(
                "atomic rename `{}` -> `{}`: {e}",
                temp_path.display(),
                target_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    let mut payload = rendered.to_owned();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    atomic_write_bytes(path, payload.as_bytes()).map_err(|e| {
        make_io_or_format_error(
            "I18N_VARIANT_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            format,
        )
    })
}

fn make_verify_error(
    code: &'static str,
    message: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::I18nVariantDeltaPatchStoreVerifyFailed {
        code,
        report: render_error_payload(
            code,
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED,
            message,
            format,
        ),
    }
}

fn make_io_or_format_error(
    code: &'static str,
    message: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::I18nVariantDeltaPatchStoreIoOrFormatError {
        code,
        report: render_error_payload(
            code,
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            message,
            format,
        ),
    }
}

fn render_error_payload(
    code: &str,
    exit_code: u8,
    message: &str,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
        I18nVariantDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "command",
                JsonValue::string("i18n-variant-delta-patch-store"),
            ),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-variant-delta-patch-store\",\n");
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_str(&mut out, code);
            let _ = writeln!(out, ",\n    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 报告确定性摘要计算
// ============================================================================

fn compute_inspect_report_digest(r: &I18nVariantDeltaPatchStoreInspectReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, &r.store_dir);
    hash_str(&mut h, r.integrity_status.as_str());
    h.write_bytes(&[
        u8::from(r.active_present),
        u8::from(r.active_valid),
        u8::from(r.backup_present),
    ]);
    if let Some(s) = r.active_summary.as_ref() {
        hash_summary(&mut h, s);
    }
    hash_usize(&mut h, r.valid_history_count);
    hash_usize(&mut h, r.corrupted_history_count);
    for item in &r.history_items {
        hash_str(&mut h, &item.file_name);
        h.write_bytes(&[u8::from(item.valid)]);
        if let Some(s) = item.summary.as_ref() {
            hash_summary(&mut h, s);
        }
    }
    hash_usize(&mut h, r.quarantine_files.len());
    for q in &r.quarantine_files {
        hash_str(&mut h, q);
    }
    hash_usize(&mut h, r.leftover_tmp_files.len());
    for t in &r.leftover_tmp_files {
        hash_str(&mut h, t);
    }
    hash_to_hex(&h.finalize())
}

fn compute_verify_report_digest(r: &I18nVariantDeltaPatchStoreVerifyReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "verify");
    hash_str(&mut h, &r.store_dir);
    h.write_bytes(&[u8::from(r.strict), u8::from(r.verified)]);
    hash_u64(&mut h, r.target_seq.unwrap_or(0));
    hash_usize(&mut h, r.valid_file_count);
    hash_usize(&mut h, r.failed_file_count);
    for c in &r.checks {
        hash_str(&mut h, &c.role);
        hash_str(&mut h, &c.relative_path);
        h.write_bytes(&[u8::from(c.valid)]);
        if let Some(hex) = c.content_blake3_hex.as_deref() {
            hash_str(&mut h, hex);
        }
    }
    for v in &r.strict_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(r: &I18nVariantDeltaPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &r.store_dir);
    hash_str(&mut h, &r.diff.diff_blake3_hex);
    h.write_bytes(&[
        u8::from(r.changed),
        u8::from(r.audit_regressed),
        u8::from(r.payload_increased),
        u8::from(r.gate_passed),
    ]);
    for v in &r.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(r: &I18nVariantDeltaPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_str(&mut h, &r.store_dir);
    hash_summary(&mut h, &r.active_summary);
    hash_usize(&mut h, r.history_count);
    for t in &r.transitions {
        hash_u64(&mut h, t.from_seq);
        hash_u64(&mut h, t.to_seq);
        hash_str(&mut h, &t.diff_blake3_hex);
    }
    h.write_bytes(&[u8::from(r.policy_gate_passed)]);
    for v in &r.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(r: &I18nVariantDeltaPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_VARIANT_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "prune");
    hash_str(&mut h, &r.store_dir);
    h.write_bytes(&[u8::from(r.dry_run)]);
    hash_usize(&mut h, r.max_history);
    hash_usize(&mut h, r.max_quarantine);
    hash_u64(&mut h, r.protected_active_seq.unwrap_or(0));
    for f in &r.pruned_history_files {
        hash_str(&mut h, f);
    }
    for f in &r.pruned_quarantine_files {
        hash_str(&mut h, f);
    }
    for f in &r.cleaned_tmp_files {
        hash_str(&mut h, f);
    }
    hash_usize(&mut h, r.retained_history_count);
    hash_usize(&mut h, r.retained_quarantine_count);
    hash_to_hex(&h.finalize())
}

fn hash_summary(h: &mut Blake3Hasher, s: &I18nVariantDeltaPatchSummary) {
    hash_u64(h, s.snapshot_seq);
    hash_u64(h, s.logical_patch_version);
    hash_str(h, &s.patch_id);
    hash_str(h, &s.payload_blake3_hex);
    hash_str(h, &s.content_blake3_hex);
    h.write_bytes(&[s.audit_status.digest_tag()]);
}

// ============================================================================
// 报告渲染（Text / JSON / RON）
// ============================================================================

fn summary_to_json(s: &I18nVariantDeltaPatchSummary) -> JsonValue {
    JsonValue::object([
        ("audit_status", JsonValue::string(s.audit_status.as_str())),
        (
            "base_default_locale",
            JsonValue::string(&s.base_default_locale),
        ),
        (
            "base_manifest_blake3_hex",
            JsonValue::string(&s.base_manifest_blake3_hex),
        ),
        (
            "content_blake3_hex",
            JsonValue::string(&s.content_blake3_hex),
        ),
        ("finding_count", JsonValue::usize(s.finding_count)),
        (
            "logical_patch_version",
            JsonValue::U64(s.logical_patch_version),
        ),
        (
            "net_variant_byte_delta",
            JsonValue::I64(s.net_variant_byte_delta),
        ),
        ("patch_id", JsonValue::string(&s.patch_id)),
        (
            "patch_variant_payload_bytes",
            JsonValue::U64(s.patch_variant_payload_bytes),
        ),
        (
            "payload_blake3_hex",
            JsonValue::string(&s.payload_blake3_hex),
        ),
        ("snapshot_seq", JsonValue::U64(s.snapshot_seq)),
        (
            "target_default_locale",
            JsonValue::string(&s.target_default_locale),
        ),
        (
            "target_manifest_blake3_hex",
            JsonValue::string(&s.target_manifest_blake3_hex),
        ),
        ("total_deltas", JsonValue::U64(s.total_deltas)),
    ])
}

fn render_inspect_report(
    r: &I18nVariantDeltaPatchStoreInspectReport,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-variant-delta-patch-store inspect: {}",
                r.store_dir
            );
            let _ = writeln!(out, "  integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "  active: present={} valid={} backup_present={}",
                r.active_present, r.active_valid, r.backup_present
            );
            if let Some(s) = r.active_summary.as_ref() {
                let _ = writeln!(
                    out,
                    "  active_snapshot: seq={} patch_id={} v={} deltas={} audit={} content_blake3={}",
                    s.snapshot_seq,
                    s.patch_id,
                    s.logical_patch_version,
                    s.total_deltas,
                    s.audit_status.as_str(),
                    s.content_blake3_hex
                );
            }
            if let Some(err) = r.active_error.as_deref() {
                let _ = writeln!(out, "  active_error: {err}");
            }
            let _ = writeln!(
                out,
                "  history: valid={} corrupted={} quarantine={} leftover_tmp={}",
                r.valid_history_count,
                r.corrupted_history_count,
                r.quarantine_files.len(),
                r.leftover_tmp_files.len()
            );
            let _ = write!(out, "  report_blake3: {}", r.report_blake3_hex);
            out
        }
        I18nVariantDeltaPatchStoreOutputFormat::Json => {
            let history_json = JsonValue::Array(
                r.history_items
                    .iter()
                    .map(|item| {
                        JsonValue::object([
                            ("file_name", JsonValue::string(&item.file_name)),
                            (
                                "filename_seq",
                                item.filename_seq.map_or(JsonValue::Null, JsonValue::U64),
                            ),
                            ("valid", JsonValue::Bool(item.valid)),
                            (
                                "summary",
                                item.summary
                                    .as_ref()
                                    .map_or(JsonValue::Null, summary_to_json),
                            ),
                            (
                                "error",
                                item.error
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("inspect")),
                (
                    "active_error",
                    r.active_error
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("active_present", JsonValue::Bool(r.active_present)),
                (
                    "active_summary",
                    r.active_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                ("active_valid", JsonValue::Bool(r.active_valid)),
                ("backup_present", JsonValue::Bool(r.backup_present)),
                (
                    "command",
                    JsonValue::string("i18n-variant-delta-patch-store"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::usize(r.corrupted_history_count),
                ),
                ("history_items", history_json),
                (
                    "integrity_status",
                    JsonValue::string(r.integrity_status.as_str()),
                ),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                (
                    "valid_history_count",
                    JsonValue::usize(r.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    action: \"inspect\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            out.push_str(",\n    integrity_status: ");
            write_ron_str(&mut out, r.integrity_status.as_str());
            let _ = writeln!(
                out,
                ",\n    active_present: {},\n    active_valid: {},\n    backup_present: {},",
                r.active_present, r.active_valid, r.backup_present
            );
            let _ = writeln!(
                out,
                "    valid_history_count: {},\n    corrupted_history_count: {},",
                r.valid_history_count, r.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "    quarantine_count: {},\n    leftover_tmp_count: {},",
                r.quarantine_files.len(),
                r.leftover_tmp_files.len()
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    r: &I18nVariantDeltaPatchStoreVerifyReport,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-variant-delta-patch-store verify: {}",
                r.store_dir
            );
            let _ = writeln!(
                out,
                "  verified={} strict={} valid_files={} failed_files={}",
                r.verified, r.strict, r.valid_file_count, r.failed_file_count
            );
            for check in &r.checks {
                if let Some(err) = check.error.as_deref() {
                    let _ = writeln!(
                        out,
                        "  [FAIL] {} ({}): {}",
                        check.relative_path, check.role, err
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  [OK]   {} ({}) seq={} patch_id={}",
                        check.relative_path,
                        check.role,
                        check.snapshot_seq.unwrap_or(0),
                        check.patch_id.as_deref().unwrap_or("")
                    );
                }
            }
            for v in &r.strict_violations {
                let _ = writeln!(out, "  [STRICT] {v}");
            }
            let _ = write!(out, "  report_blake3: {}", r.report_blake3_hex);
            out
        }
        I18nVariantDeltaPatchStoreOutputFormat::Json => {
            let checks_json = JsonValue::Array(
                r.checks
                    .iter()
                    .map(|c| {
                        JsonValue::object([
                            (
                                "content_blake3_hex",
                                c.content_blake3_hex
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "error",
                                c.error
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "patch_id",
                                c.patch_id
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "payload_blake3_hex",
                                c.payload_blake3_hex
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            ("relative_path", JsonValue::string(&c.relative_path)),
                            ("role", JsonValue::string(&c.role)),
                            (
                                "snapshot_seq",
                                c.snapshot_seq.map_or(JsonValue::Null, JsonValue::U64),
                            ),
                            ("valid", JsonValue::Bool(c.valid)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("verify")),
                ("checks", checks_json),
                (
                    "command",
                    JsonValue::string("i18n-variant-delta-patch-store"),
                ),
                (
                    "exit_code",
                    JsonValue::U64(u64::from(if r.verified {
                        EXIT_OK
                    } else {
                        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
                    })),
                ),
                ("failed_file_count", JsonValue::usize(r.failed_file_count)),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("strict", JsonValue::Bool(r.strict)),
                (
                    "strict_violations",
                    JsonValue::Array(r.strict_violations.iter().map(JsonValue::string).collect()),
                ),
                (
                    "target_seq",
                    r.target_seq.map_or(JsonValue::Null, JsonValue::U64),
                ),
                ("valid_file_count", JsonValue::usize(r.valid_file_count)),
                ("verified", JsonValue::Bool(r.verified)),
            ])
            .to_pretty_string()
        }
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    action: \"verify\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(
                out,
                ",\n    strict: {},\n    verified: {},\n    valid_file_count: {},\n    failed_file_count: {},",
                r.strict, r.verified, r.valid_file_count, r.failed_file_count
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn diff_entries_to_json(entries: &[I18nVariantDeltaPatchDiffEntry]) -> JsonValue {
    JsonValue::Array(
        entries
            .iter()
            .map(|e| {
                JsonValue::object([
                    ("change", JsonValue::string(e.change.as_str())),
                    (
                        "from_op",
                        e.from_op
                            .map(|o| JsonValue::string(o.as_str()))
                            .unwrap_or(JsonValue::Null),
                    ),
                    ("key", JsonValue::string(&e.key)),
                    (
                        "to_op",
                        e.to_op
                            .map(|o| JsonValue::string(o.as_str()))
                            .unwrap_or(JsonValue::Null),
                    ),
                ])
            })
            .collect(),
    )
}

fn render_diff_report(
    r: &I18nVariantDeltaPatchStoreDiffReport,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-variant-delta-patch-store diff: {} (seq {} -> seq {})",
                r.store_dir, r.diff.from_seq, r.diff.to_seq
            );
            let _ = writeln!(
                out,
                "  changed={} total_changes={} audit={}->{} (regressed={}) payload={}->{} (increased={})",
                r.changed,
                r.diff.total_change_count(),
                r.from_audit_status.as_str(),
                r.to_audit_status.as_str(),
                r.audit_regressed,
                r.from_payload_bytes,
                r.to_payload_bytes,
                r.payload_increased
            );
            let _ = writeln!(out, "  gate_passed={}", r.gate_passed);
            for v in &r.gate_violations {
                let _ = writeln!(out, "  [VIOLATION] {v}");
            }
            let _ = writeln!(out, "  diff_blake3: {}", r.diff.diff_blake3_hex);
            let _ = write!(out, "  report_blake3: {}", r.report_blake3_hex);
            out
        }
        I18nVariantDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("diff")),
            ("audit_regressed", JsonValue::Bool(r.audit_regressed)),
            ("changed", JsonValue::Bool(r.changed)),
            (
                "command",
                JsonValue::string("i18n-variant-delta-patch-store"),
            ),
            (
                "diff",
                JsonValue::object([
                    (
                        "audit_status_changed",
                        JsonValue::Bool(r.diff.audit_status_changed),
                    ),
                    (
                        "base_manifest_changed",
                        JsonValue::Bool(r.diff.base_manifest_changed),
                    ),
                    (
                        "constraint_delta_changes",
                        diff_entries_to_json(&r.diff.constraint_delta_changes),
                    ),
                    (
                        "diff_blake3_hex",
                        JsonValue::string(&r.diff.diff_blake3_hex),
                    ),
                    (
                        "fallback_chain_delta_changes",
                        diff_entries_to_json(&r.diff.fallback_chain_delta_changes),
                    ),
                    (
                        "from_logical_patch_version",
                        JsonValue::U64(r.diff.from_logical_patch_version),
                    ),
                    ("from_patch_id", JsonValue::string(&r.diff.from_patch_id)),
                    ("from_seq", JsonValue::U64(r.diff.from_seq)),
                    (
                        "registered_asset_delta_changes",
                        diff_entries_to_json(&r.diff.registered_asset_delta_changes),
                    ),
                    (
                        "target_manifest_changed",
                        JsonValue::Bool(r.diff.target_manifest_changed),
                    ),
                    (
                        "to_logical_patch_version",
                        JsonValue::U64(r.diff.to_logical_patch_version),
                    ),
                    ("to_patch_id", JsonValue::string(&r.diff.to_patch_id)),
                    ("to_seq", JsonValue::U64(r.diff.to_seq)),
                    (
                        "variant_delta_changes",
                        diff_entries_to_json(&r.diff.variant_delta_changes),
                    ),
                ]),
            ),
            (
                "exit_code",
                JsonValue::U64(u64::from(if r.gate_passed {
                    EXIT_OK
                } else {
                    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
                })),
            ),
            (
                "from_audit_status",
                JsonValue::string(r.from_audit_status.as_str()),
            ),
            ("from_payload_bytes", JsonValue::U64(r.from_payload_bytes)),
            ("gate_passed", JsonValue::Bool(r.gate_passed)),
            (
                "gate_violations",
                JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
            ),
            ("payload_increased", JsonValue::Bool(r.payload_increased)),
            ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
            (
                "schema_version",
                JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("store_dir", JsonValue::string(&r.store_dir)),
            (
                "to_audit_status",
                JsonValue::string(r.to_audit_status.as_str()),
            ),
            ("to_payload_bytes", JsonValue::U64(r.to_payload_bytes)),
        ])
        .to_pretty_string(),
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    action: \"diff\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(
                out,
                ",\n    from_seq: {},\n    to_seq: {},\n    changed: {},\n    audit_regressed: {},\n    payload_increased: {},\n    gate_passed: {},",
                r.diff.from_seq,
                r.diff.to_seq,
                r.changed,
                r.audit_regressed,
                r.payload_increased,
                r.gate_passed
            );
            out.push_str("    diff_blake3_hex: ");
            write_ron_str(&mut out, &r.diff.diff_blake3_hex);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    r: &I18nVariantDeltaPatchStoreAuditReport,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-variant-delta-patch-store audit: {}", r.store_dir);
            let _ = writeln!(
                out,
                "  active: seq={} patch_id={} audit_status={} findings={} payload_bytes={}",
                r.active_summary.snapshot_seq,
                r.active_summary.patch_id,
                r.active_summary.audit_status.as_str(),
                r.active_summary.finding_count,
                r.active_summary.patch_variant_payload_bytes
            );
            let _ = writeln!(
                out,
                "  history_count={} transitions={} policy_gate_passed={}",
                r.history_count,
                r.transitions.len(),
                r.policy_gate_passed
            );
            for v in &r.gate_violations {
                let _ = writeln!(out, "  [VIOLATION] {v}");
            }
            let _ = write!(out, "  report_blake3: {}", r.report_blake3_hex);
            out
        }
        I18nVariantDeltaPatchStoreOutputFormat::Json => {
            let transitions_json = JsonValue::Array(
                r.transitions
                    .iter()
                    .map(|t| {
                        JsonValue::object([
                            ("audit_regressed", JsonValue::Bool(t.audit_regressed)),
                            ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                            ("from_patch_id", JsonValue::string(&t.from_patch_id)),
                            ("from_seq", JsonValue::U64(t.from_seq)),
                            ("to_patch_id", JsonValue::string(&t.to_patch_id)),
                            ("to_seq", JsonValue::U64(t.to_seq)),
                            ("total_changes", JsonValue::usize(t.total_changes)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("audit")),
                ("active_summary", summary_to_json(&r.active_summary)),
                (
                    "command",
                    JsonValue::string("i18n-variant-delta-patch-store"),
                ),
                (
                    "exit_code",
                    JsonValue::U64(u64::from(if r.policy_gate_passed {
                        EXIT_OK
                    } else {
                        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
                    })),
                ),
                (
                    "gate_violations",
                    JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
                ),
                ("history_count", JsonValue::usize(r.history_count)),
                ("policy_gate_passed", JsonValue::Bool(r.policy_gate_passed)),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("transitions", transitions_json),
            ])
            .to_pretty_string()
        }
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    action: \"audit\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(
                out,
                ",\n    active_seq: {},\n    history_count: {},\n    policy_gate_passed: {},\n    violation_count: {},",
                r.active_summary.snapshot_seq,
                r.history_count,
                r.policy_gate_passed,
                r.gate_violations.len()
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    r: &I18nVariantDeltaPatchStorePruneReport,
    format: I18nVariantDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nVariantDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-variant-delta-patch-store prune: {}", r.store_dir);
            let _ = writeln!(
                out,
                "  dry_run={} max_history={} max_quarantine={} protected_active_seq={:?}",
                r.dry_run, r.max_history, r.max_quarantine, r.protected_active_seq
            );
            let _ = writeln!(
                out,
                "  pruned_history={} pruned_quarantine={} cleaned_tmp={} retained_history={} retained_quarantine={}",
                r.pruned_history_files.len(),
                r.pruned_quarantine_files.len(),
                r.cleaned_tmp_files.len(),
                r.retained_history_count,
                r.retained_quarantine_count
            );
            let _ = write!(out, "  report_blake3: {}", r.report_blake3_hex);
            out
        }
        I18nVariantDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("prune")),
            (
                "cleaned_tmp_files",
                JsonValue::Array(r.cleaned_tmp_files.iter().map(JsonValue::string).collect()),
            ),
            (
                "command",
                JsonValue::string("i18n-variant-delta-patch-store"),
            ),
            ("dry_run", JsonValue::Bool(r.dry_run)),
            ("max_history", JsonValue::usize(r.max_history)),
            ("max_quarantine", JsonValue::usize(r.max_quarantine)),
            (
                "protected_active_seq",
                r.protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    r.pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    r.pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
            (
                "retained_history_count",
                JsonValue::usize(r.retained_history_count),
            ),
            (
                "retained_quarantine_count",
                JsonValue::usize(r.retained_quarantine_count),
            ),
            (
                "schema_version",
                JsonValue::U64(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("store_dir", JsonValue::string(&r.store_dir)),
        ])
        .to_pretty_string(),
        I18nVariantDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    action: \"prune\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(
                out,
                ",\n    dry_run: {},\n    max_history: {},\n    max_quarantine: {},\n    pruned_history_count: {},\n    pruned_quarantine_count: {},\n    cleaned_tmp_count: {},\n    retained_history_count: {},\n    retained_quarantine_count: {},",
                r.dry_run,
                r.max_history,
                r.max_quarantine,
                r.pruned_history_files.len(),
                r.pruned_quarantine_files.len(),
                r.cleaned_tmp_files.len(),
                r.retained_history_count,
                r.retained_quarantine_count
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 规范 RON 序列化与 RON/JSON 解析器（零外部依赖，与 persist 逐字节兼容）
// ============================================================================

fn write_ron_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_ron<T, F>(out: &mut String, opt: Option<&T>, write_inner: F)
where
    F: FnOnce(&mut String, &T),
{
    match opt {
        None => out.push_str("None"),
        Some(v) => {
            out.push_str("Some(");
            write_inner(out, v);
            out.push(')');
        }
    }
}

fn write_delta_key_ron(out: &mut String, key: &I18nVariantDeltaKey) {
    out.push_str("(logical_path: ");
    write_ron_str(out, &key.logical_path);
    out.push_str(", locale_tag: ");
    write_ron_str(out, &key.locale_tag);
    out.push_str(", mount_id: ");
    write_ron_str(out, &key.mount_id);
    out.push(')');
}

fn write_variant_entry_ron(out: &mut String, e: &I18nVariantDeltaEntry) {
    out.push_str("(logical_path: ");
    write_ron_str(out, &e.logical_path);
    let _ = write!(out, ", kind: {}, locale_tag: ", e.kind.as_str());
    write_ron_str(out, &e.locale_tag);
    out.push_str(", variant_path: ");
    write_ron_str(out, &e.variant_path);
    out.push_str(", origin: (mount_id: ");
    write_ron_str(out, &e.origin.mount_id);
    out.push_str(", tier: ");
    e.origin.tier.write_ron_into(out);
    let _ = write!(out, ", priority: {}), blake3_hex: ", e.origin.priority);
    write_ron_str(out, &e.blake3_hex);
    let _ = write!(out, ", byte_size: {})", e.byte_size);
}

fn write_constraint_ron(out: &mut String, c: &I18nVariantDeltaConstraint) {
    out.push_str("(platforms: [");
    for (idx, p) in c.platforms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(p.as_str());
    }
    let _ = write!(
        out,
        "], min_quality: {}, max_quality: {}, max_byte_size: ",
        c.min_quality.as_str(),
        c.max_quality.as_str()
    );
    match c.max_byte_size {
        None => out.push_str("None"),
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
    }
    out.push(')');
}

fn write_snapshot_ron(s: &I18nVariantDeltaPatchSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", s.schema_version);
    let _ = writeln!(out, "    snapshot_seq: {},", s.snapshot_seq);
    let _ = writeln!(
        out,
        "    logical_patch_version: {},",
        s.logical_patch_version
    );
    out.push_str("    patch_id: ");
    write_ron_str(out, &s.patch_id);
    out.push_str(",\n    base_default_locale: ");
    write_ron_str(out, &s.base_default_locale);
    out.push_str(",\n    target_default_locale: ");
    write_ron_str(out, &s.target_default_locale);
    out.push_str(",\n    base_manifest_blake3_hex: ");
    write_ron_str(out, &s.base_manifest_blake3_hex);
    out.push_str(",\n    target_manifest_blake3_hex: ");
    write_ron_str(out, &s.target_manifest_blake3_hex);

    out.push_str(",\n    registered_asset_deltas: [");
    if !s.registered_asset_deltas.is_empty() {
        out.push('\n');
        for d in &s.registered_asset_deltas {
            out.push_str("        (logical_path: ");
            write_ron_str(out, &d.logical_path);
            let _ = write!(out, ", op: {}, base_kind: ", d.op.as_str());
            write_opt_ron(out, d.base_kind.as_ref(), |o, k| o.push_str(k.as_str()));
            out.push_str(", target_kind: ");
            write_opt_ron(out, d.target_kind.as_ref(), |o, k| o.push_str(k.as_str()));
            out.push_str("),\n");
        }
        out.push_str("    ");
    }
    out.push(']');

    out.push_str(",\n    variant_deltas: [");
    if !s.variant_deltas.is_empty() {
        out.push('\n');
        for d in &s.variant_deltas {
            out.push_str("        (key: ");
            write_delta_key_ron(out, &d.key);
            let _ = write!(out, ", op: {}, base_entry: ", d.op.as_str());
            write_opt_ron(out, d.base_entry.as_ref(), write_variant_entry_ron);
            out.push_str(", target_entry: ");
            write_opt_ron(out, d.target_entry.as_ref(), write_variant_entry_ron);
            out.push_str("),\n");
        }
        out.push_str("    ");
    }
    out.push(']');

    out.push_str(",\n    fallback_chain_deltas: [");
    if !s.fallback_chain_deltas.is_empty() {
        out.push('\n');
        for d in &s.fallback_chain_deltas {
            out.push_str("        (locale_tag: ");
            write_ron_str(out, &d.locale_tag);
            let _ = write!(out, ", op: {}, base_chain: ", d.op.as_str());
            write_opt_ron(out, d.base_chain.as_ref(), |o, list| {
                o.push('[');
                for (i, item) in list.iter().enumerate() {
                    if i > 0 {
                        o.push_str(", ");
                    }
                    write_ron_str(o, item);
                }
                o.push(']');
            });
            out.push_str(", target_chain: ");
            write_opt_ron(out, d.target_chain.as_ref(), |o, list| {
                o.push('[');
                for (i, item) in list.iter().enumerate() {
                    if i > 0 {
                        o.push_str(", ");
                    }
                    write_ron_str(o, item);
                }
                o.push(']');
            });
            out.push_str("),\n");
        }
        out.push_str("    ");
    }
    out.push(']');

    out.push_str(",\n    constraint_deltas: [");
    if !s.constraint_deltas.is_empty() {
        out.push('\n');
        for d in &s.constraint_deltas {
            out.push_str("        (key: ");
            write_delta_key_ron(out, &d.key);
            let _ = write!(out, ", op: {}, base_constraint: ", d.op.as_str());
            write_opt_ron(out, d.base_constraint.as_ref(), write_constraint_ron);
            out.push_str(", target_constraint: ");
            write_opt_ron(out, d.target_constraint.as_ref(), write_constraint_ron);
            out.push_str("),\n");
        }
        out.push_str("    ");
    }
    out.push(']');

    let st = &s.stats;
    out.push_str(",\n    stats: (\n");
    let _ = writeln!(
        out,
        "        registered_assets_added: {},",
        st.registered_assets_added
    );
    let _ = writeln!(
        out,
        "        registered_assets_modified: {},",
        st.registered_assets_modified
    );
    let _ = writeln!(
        out,
        "        registered_assets_removed: {},",
        st.registered_assets_removed
    );
    let _ = writeln!(out, "        variants_added: {},", st.variants_added);
    let _ = writeln!(out, "        variants_modified: {},", st.variants_modified);
    let _ = writeln!(out, "        variants_removed: {},", st.variants_removed);
    let _ = writeln!(
        out,
        "        fallback_chains_added: {},",
        st.fallback_chains_added
    );
    let _ = writeln!(
        out,
        "        fallback_chains_modified: {},",
        st.fallback_chains_modified
    );
    let _ = writeln!(
        out,
        "        fallback_chains_removed: {},",
        st.fallback_chains_removed
    );
    let _ = writeln!(out, "        constraints_added: {},", st.constraints_added);
    let _ = writeln!(
        out,
        "        constraints_modified: {},",
        st.constraints_modified
    );
    let _ = writeln!(
        out,
        "        constraints_removed: {},",
        st.constraints_removed
    );
    let _ = writeln!(
        out,
        "        base_variant_total_bytes: {},",
        st.base_variant_total_bytes
    );
    let _ = writeln!(
        out,
        "        target_variant_total_bytes: {},",
        st.target_variant_total_bytes
    );
    let _ = writeln!(
        out,
        "        patch_variant_payload_bytes: {},",
        st.patch_variant_payload_bytes
    );
    let _ = writeln!(
        out,
        "        net_variant_byte_delta: {},",
        st.net_variant_byte_delta
    );
    out.push_str("    ),\n");

    let _ = writeln!(
        out,
        "    preflight_audit: (\n        status: {},\n        findings: [",
        s.preflight_audit.status.as_str()
    );
    for f in &s.preflight_audit.findings {
        out.push_str("            (code: ");
        write_ron_str(out, &f.code);
        let _ = write!(out, ", severity: {}, target_key: ", f.severity.as_str());
        write_ron_str(out, &f.target_key);
        out.push_str(", detail: ");
        write_ron_str(out, &f.detail);
        out.push_str("),\n");
    }
    out.push_str("        ],\n    ),\n");

    out.push_str("    tags: [");
    for (idx, tag) in s.tags.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, tag);
    }
    out.push_str("],\n    metadata: {");
    for (idx, (k, v)) in s.metadata.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, k);
        out.push_str(": ");
        write_ron_str(out, v);
    }
    out.push_str("},\n    payload_blake3_hex: ");
    write_ron_str(out, &s.payload_blake3_hex);
    out.push_str(",\n    content_blake3_hex: ");
    write_ron_str(out, &s.content_blake3_hex);
    out.push_str(",\n)\n");
}

// ---- 通用严格 RON AST 解析器 ----

#[derive(Debug, Clone)]
enum RonValue {
    Ident(String),
    EnumTuple(String, Vec<RonValue>),
    Int(i128),
    Str(String),
    List(Vec<RonValue>),
    Struct(BTreeMap<String, RonValue>),
    Map(Vec<(RonValue, RonValue)>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    context: &'a str,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str, context: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            context,
        }
    }

    fn err(&self, msg: impl Into<String>) -> String {
        format!("{} (byte {}): {}", self.context, self.pos, msg.into())
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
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
                    return Err(self.err("unterminated block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if self.pos < self.src.len() {
            return Err(self.err("unexpected trailing content after RON root value"));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > MAX_I18N_VARIANT_DELTA_PATCH_RON_DEPTH {
            return Err(self.err(format!(
                "RON nesting depth exceeds maximum {MAX_I18N_VARIANT_DELTA_PATCH_RON_DEPTH}"
            )));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of RON input"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'(' => self.parse_struct(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_int(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    // Could be StructName(...) or EnumVariant(args...)
                    let saved = self.pos;
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    let is_named_struct = self.looks_like_struct_fields();
                    self.pos = saved;
                    if is_named_struct {
                        self.parse_struct(depth + 1)
                    } else {
                        self.pos += 1; // consume '('
                        let mut args = Vec::new();
                        loop {
                            self.skip_ws_and_comments()?;
                            if self.peek() == Some(b')') {
                                self.pos += 1;
                                break;
                            }
                            args.push(self.parse_value(depth + 1)?);
                            self.skip_ws_and_comments()?;
                            if self.peek() == Some(b',') {
                                self.pos += 1;
                            } else if self.peek() == Some(b')') {
                                self.pos += 1;
                                break;
                            } else {
                                return Err(self.err("expected `,` or `)` in enum tuple"));
                            }
                        }
                        Ok(RonValue::EnumTuple(ident, args))
                    }
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
            other => Err(self.err(format!("unexpected character `{}`", other as char))),
        }
    }

    fn looks_like_struct_fields(&self) -> bool {
        let mut p = self.pos;
        if p >= self.src.len() {
            return false;
        }
        if !(self.src[p].is_ascii_alphabetic() || self.src[p] == b'_') {
            return false;
        }
        while p < self.src.len() && (self.src[p].is_ascii_alphanumeric() || self.src[p] == b'_') {
            p += 1;
        }
        while p < self.src.len() && self.src[p].is_ascii_whitespace() {
            p += 1;
        }
        p < self.src.len() && self.src[p] == b':'
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|e| self.err(format!("invalid utf8 ident: {e}")))
    }

    fn parse_int(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self
            .peek()
            .is_some_and(|c| c == b'.' || c == b'e' || c == b'E')
        {
            return Err(self.err("floating-point numbers are not allowed"));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| self.err(format!("invalid utf8 number: {e}")))?;
        let cleaned = raw.replace('_', "");
        cleaned
            .parse::<i128>()
            .map(RonValue::Int)
            .map_err(|_| self.err(format!("invalid integer `{raw}`")))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // consume opening '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return Err(self.err("unterminated escape sequence"));
                }
                let esc = self.src[self.pos];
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
                            return Err(self.err("expected `{` in unicode escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(self.err("unterminated unicode escape"));
                        }
                        let hex =
                            std::str::from_utf8(&self.src[hex_start..self.pos]).map_err(|e| {
                                self.err(format!("invalid utf8 in unicode escape: {e}"))
                            })?;
                        self.pos += 1;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err(format!("invalid hex `{hex}`")))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| self.err(format!("invalid unicode scalar `{cp}`")))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(self.err(format!("unsupported escape `\\{}`", other as char)));
                    }
                }
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.src[start..])
                    .map_err(|e| self.err(format!("invalid utf8 string: {e}")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected end of string"))?;
                self.pos = start + ch.len_utf8();
                out.push(ch);
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            } else {
                return Err(self.err("expected `,` or `]` in RON list"));
            }
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(entries));
            }
            let key = self.parse_value(depth)?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` in RON map"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(entries));
            } else {
                return Err(self.err("expected `,` or `}` in RON map"));
            }
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1; // '('
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected `:` after field `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate RON field `{key}`")));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(fields));
            } else {
                return Err(self.err("expected `,` or `)` in RON struct"));
            }
        }
    }
}

fn ron_expect_struct<'a>(
    v: &'a RonValue,
    ctx: &str,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    let RonValue::Struct(map) = v else {
        return Err(format!("{ctx}: expected RON struct"));
    };
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown field `{k}`"));
        }
    }
    Ok(map)
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("{ctx}: missing required field `{key}`"))
}

fn ron_u32(v: &RonValue, ctx: &str) -> Result<u32, String> {
    match v {
        RonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("{ctx}: u32 out of range")),
        _ => Err(format!("{ctx}: expected u32")),
    }
}

fn ron_u64(v: &RonValue, ctx: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("{ctx}: u64 out of range")),
        _ => Err(format!("{ctx}: expected u64")),
    }
}

fn ron_i32(v: &RonValue, ctx: &str) -> Result<i32, String> {
    match v {
        RonValue::Int(n) => i32::try_from(*n).map_err(|_| format!("{ctx}: i32 out of range")),
        _ => Err(format!("{ctx}: expected i32")),
    }
}

fn ron_i64(v: &RonValue, ctx: &str) -> Result<i64, String> {
    match v {
        RonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("{ctx}: i64 out of range")),
        _ => Err(format!("{ctx}: expected i64")),
    }
}

fn ron_str<'a>(v: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match v {
        RonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_ident<'a>(v: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match v {
        RonValue::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected identifier")),
    }
}

fn ron_opt<'a, T, F>(v: &'a RonValue, ctx: &str, parse_inner: F) -> Result<Option<T>, String>
where
    F: FnOnce(&'a RonValue) -> Result<T, String>,
{
    match v {
        RonValue::Ident(id) if id == "None" => Ok(None),
        RonValue::EnumTuple(id, args) if id == "Some" && args.len() == 1 => {
            parse_inner(&args[0]).map(Some)
        }
        other => parse_inner(other)
            .map(Some)
            .map_err(|_| format!("{ctx}: expected `None` or `Some(...)`")),
    }
}

fn decode_ron_delta_key(v: &RonValue, ctx: &str) -> Result<I18nVariantDeltaKey, String> {
    let m = ron_expect_struct(v, ctx, &["logical_path", "locale_tag", "mount_id"])?;
    Ok(I18nVariantDeltaKey {
        logical_path: ron_str(ron_req(m, "logical_path", ctx)?, ctx)?.to_owned(),
        locale_tag: ron_str(ron_req(m, "locale_tag", ctx)?, ctx)?.to_owned(),
        mount_id: ron_str(ron_req(m, "mount_id", ctx)?, ctx)?.to_owned(),
    })
}

fn decode_ron_layer_tier(v: &RonValue, ctx: &str) -> Result<I18nVariantDeltaLayerTier, String> {
    match v {
        RonValue::Ident(id) if id == "Base" => Ok(I18nVariantDeltaLayerTier::Base),
        RonValue::EnumTuple(id, args) if args.len() == 1 => {
            let p = ron_i32(&args[0], ctx)?;
            match id.as_str() {
                "Dlc" => Ok(I18nVariantDeltaLayerTier::Dlc(p)),
                "Mod" => Ok(I18nVariantDeltaLayerTier::Mod(p)),
                "Patch" => Ok(I18nVariantDeltaLayerTier::Patch(p)),
                other => Err(format!("{ctx}: unknown layer tier `{other}`")),
            }
        }
        _ => Err(format!("{ctx}: expected layer tier variant")),
    }
}

fn decode_ron_variant_entry(v: &RonValue, ctx: &str) -> Result<I18nVariantDeltaEntry, String> {
    let m = ron_expect_struct(
        v,
        ctx,
        &[
            "logical_path",
            "kind",
            "locale_tag",
            "variant_path",
            "origin",
            "blake3_hex",
            "byte_size",
        ],
    )?;
    let origin_map = ron_expect_struct(
        ron_req(m, "origin", ctx)?,
        ctx,
        &["mount_id", "tier", "priority"],
    )?;
    let origin = I18nVariantDeltaOrigin {
        mount_id: ron_str(ron_req(origin_map, "mount_id", ctx)?, ctx)?.to_owned(),
        tier: decode_ron_layer_tier(ron_req(origin_map, "tier", ctx)?, ctx)?,
        priority: ron_i32(ron_req(origin_map, "priority", ctx)?, ctx)?,
    };
    Ok(I18nVariantDeltaEntry {
        logical_path: ron_str(ron_req(m, "logical_path", ctx)?, ctx)?.to_owned(),
        kind: I18nVariantDeltaAssetKind::parse(ron_ident(ron_req(m, "kind", ctx)?, ctx)?)?,
        locale_tag: ron_str(ron_req(m, "locale_tag", ctx)?, ctx)?.to_owned(),
        variant_path: ron_str(ron_req(m, "variant_path", ctx)?, ctx)?.to_owned(),
        origin,
        blake3_hex: ron_str(ron_req(m, "blake3_hex", ctx)?, ctx)?.to_owned(),
        byte_size: ron_u64(ron_req(m, "byte_size", ctx)?, ctx)?,
    })
}

fn decode_ron_constraint(v: &RonValue, ctx: &str) -> Result<I18nVariantDeltaConstraint, String> {
    let m = ron_expect_struct(
        v,
        ctx,
        &["platforms", "min_quality", "max_quality", "max_byte_size"],
    )?;
    let RonValue::List(plist) = ron_req(m, "platforms", ctx)? else {
        return Err(format!("{ctx}: expected platforms list"));
    };
    let mut platforms = BTreeSet::new();
    for item in plist {
        platforms.insert(I18nVariantDeltaPlatformTarget::parse(ron_ident(
            item, ctx,
        )?)?);
    }
    let min_quality =
        I18nVariantDeltaQualityTier::parse(ron_ident(ron_req(m, "min_quality", ctx)?, ctx)?)?;
    let max_quality =
        I18nVariantDeltaQualityTier::parse(ron_ident(ron_req(m, "max_quality", ctx)?, ctx)?)?;
    let max_byte_size = ron_opt(ron_req(m, "max_byte_size", ctx)?, ctx, |inner| {
        ron_u64(inner, ctx)
    })?;
    Ok(I18nVariantDeltaConstraint {
        platforms,
        min_quality,
        max_quality,
        max_byte_size,
    })
}

fn decode_snapshot_from_ron(
    raw: &str,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, String> {
    let mut parser = RonParser::new(raw, context);
    let root = parser.parse_value(0)?;
    parser.expect_eof()?;
    let m = ron_expect_struct(
        &root,
        context,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "registered_asset_deltas",
            "variant_deltas",
            "fallback_chain_deltas",
            "constraint_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
    )?;

    let RonValue::List(reg_list) = ron_req(m, "registered_asset_deltas", context)? else {
        return Err(format!("{context}: expected registered_asset_deltas list"));
    };
    let mut registered_asset_deltas = Vec::with_capacity(reg_list.len());
    for item in reg_list {
        let dm = ron_expect_struct(
            item,
            context,
            &["logical_path", "op", "base_kind", "target_kind"],
        )?;
        registered_asset_deltas.push(I18nRegisteredAssetDelta {
            logical_path: ron_str(ron_req(dm, "logical_path", context)?, context)?.to_owned(),
            op: I18nVariantDeltaOpKind::parse(ron_ident(ron_req(dm, "op", context)?, context)?)?,
            base_kind: ron_opt(ron_req(dm, "base_kind", context)?, context, |v| {
                I18nVariantDeltaAssetKind::parse(ron_ident(v, context)?)
            })?,
            target_kind: ron_opt(ron_req(dm, "target_kind", context)?, context, |v| {
                I18nVariantDeltaAssetKind::parse(ron_ident(v, context)?)
            })?,
        });
    }

    let RonValue::List(var_list) = ron_req(m, "variant_deltas", context)? else {
        return Err(format!("{context}: expected variant_deltas list"));
    };
    let mut variant_deltas = Vec::with_capacity(var_list.len());
    for item in var_list {
        let dm = ron_expect_struct(item, context, &["key", "op", "base_entry", "target_entry"])?;
        variant_deltas.push(I18nVariantEntryDelta {
            key: decode_ron_delta_key(ron_req(dm, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::parse(ron_ident(ron_req(dm, "op", context)?, context)?)?,
            base_entry: ron_opt(ron_req(dm, "base_entry", context)?, context, |v| {
                decode_ron_variant_entry(v, context)
            })?,
            target_entry: ron_opt(ron_req(dm, "target_entry", context)?, context, |v| {
                decode_ron_variant_entry(v, context)
            })?,
        });
    }

    let RonValue::List(fb_list) = ron_req(m, "fallback_chain_deltas", context)? else {
        return Err(format!("{context}: expected fallback_chain_deltas list"));
    };
    let mut fallback_chain_deltas = Vec::with_capacity(fb_list.len());
    for item in fb_list {
        let dm = ron_expect_struct(
            item,
            context,
            &["locale_tag", "op", "base_chain", "target_chain"],
        )?;
        let parse_chain = |v: &RonValue| -> Result<Vec<String>, String> {
            let RonValue::List(items) = v else {
                return Err(format!("{context}: expected fallback chain list"));
            };
            items
                .iter()
                .map(|x| ron_str(x, context).map(str::to_owned))
                .collect()
        };
        fallback_chain_deltas.push(I18nFallbackChainDelta {
            locale_tag: ron_str(ron_req(dm, "locale_tag", context)?, context)?.to_owned(),
            op: I18nVariantDeltaOpKind::parse(ron_ident(ron_req(dm, "op", context)?, context)?)?,
            base_chain: ron_opt(ron_req(dm, "base_chain", context)?, context, parse_chain)?,
            target_chain: ron_opt(ron_req(dm, "target_chain", context)?, context, parse_chain)?,
        });
    }

    let RonValue::List(c_list) = ron_req(m, "constraint_deltas", context)? else {
        return Err(format!("{context}: expected constraint_deltas list"));
    };
    let mut constraint_deltas = Vec::with_capacity(c_list.len());
    for item in c_list {
        let dm = ron_expect_struct(
            item,
            context,
            &["key", "op", "base_constraint", "target_constraint"],
        )?;
        constraint_deltas.push(I18nVariantConstraintDelta {
            key: decode_ron_delta_key(ron_req(dm, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::parse(ron_ident(ron_req(dm, "op", context)?, context)?)?,
            base_constraint: ron_opt(ron_req(dm, "base_constraint", context)?, context, |v| {
                decode_ron_constraint(v, context)
            })?,
            target_constraint: ron_opt(ron_req(dm, "target_constraint", context)?, context, |v| {
                decode_ron_constraint(v, context)
            })?,
        });
    }

    let st_map = ron_expect_struct(
        ron_req(m, "stats", context)?,
        context,
        &[
            "registered_assets_added",
            "registered_assets_modified",
            "registered_assets_removed",
            "variants_added",
            "variants_modified",
            "variants_removed",
            "fallback_chains_added",
            "fallback_chains_modified",
            "fallback_chains_removed",
            "constraints_added",
            "constraints_modified",
            "constraints_removed",
            "base_variant_total_bytes",
            "target_variant_total_bytes",
            "patch_variant_payload_bytes",
            "net_variant_byte_delta",
        ],
    )?;
    let stats = I18nVariantDeltaPatchStats {
        registered_assets_added: ron_u64(
            ron_req(st_map, "registered_assets_added", context)?,
            context,
        )?,
        registered_assets_modified: ron_u64(
            ron_req(st_map, "registered_assets_modified", context)?,
            context,
        )?,
        registered_assets_removed: ron_u64(
            ron_req(st_map, "registered_assets_removed", context)?,
            context,
        )?,
        variants_added: ron_u64(ron_req(st_map, "variants_added", context)?, context)?,
        variants_modified: ron_u64(ron_req(st_map, "variants_modified", context)?, context)?,
        variants_removed: ron_u64(ron_req(st_map, "variants_removed", context)?, context)?,
        fallback_chains_added: ron_u64(
            ron_req(st_map, "fallback_chains_added", context)?,
            context,
        )?,
        fallback_chains_modified: ron_u64(
            ron_req(st_map, "fallback_chains_modified", context)?,
            context,
        )?,
        fallback_chains_removed: ron_u64(
            ron_req(st_map, "fallback_chains_removed", context)?,
            context,
        )?,
        constraints_added: ron_u64(ron_req(st_map, "constraints_added", context)?, context)?,
        constraints_modified: ron_u64(ron_req(st_map, "constraints_modified", context)?, context)?,
        constraints_removed: ron_u64(ron_req(st_map, "constraints_removed", context)?, context)?,
        base_variant_total_bytes: ron_u64(
            ron_req(st_map, "base_variant_total_bytes", context)?,
            context,
        )?,
        target_variant_total_bytes: ron_u64(
            ron_req(st_map, "target_variant_total_bytes", context)?,
            context,
        )?,
        patch_variant_payload_bytes: ron_u64(
            ron_req(st_map, "patch_variant_payload_bytes", context)?,
            context,
        )?,
        net_variant_byte_delta: ron_i64(
            ron_req(st_map, "net_variant_byte_delta", context)?,
            context,
        )?,
    };

    let audit_map = ron_expect_struct(
        ron_req(m, "preflight_audit", context)?,
        context,
        &["status", "findings"],
    )?;
    let audit_status = I18nVariantDeltaAuditStatus::parse(ron_ident(
        ron_req(audit_map, "status", context)?,
        context,
    )?)?;
    let RonValue::List(f_list) = ron_req(audit_map, "findings", context)? else {
        return Err(format!("{context}: expected findings list"));
    };
    let mut findings = Vec::with_capacity(f_list.len());
    for item in f_list {
        let fm = ron_expect_struct(item, context, &["code", "severity", "target_key", "detail"])?;
        findings.push(I18nVariantDeltaAuditFinding {
            code: ron_str(ron_req(fm, "code", context)?, context)?.to_owned(),
            severity: I18nVariantDeltaAuditStatus::parse(ron_ident(
                ron_req(fm, "severity", context)?,
                context,
            )?)?,
            target_key: ron_str(ron_req(fm, "target_key", context)?, context)?.to_owned(),
            detail: ron_str(ron_req(fm, "detail", context)?, context)?.to_owned(),
        });
    }

    let RonValue::List(tag_list) = ron_req(m, "tags", context)? else {
        return Err(format!("{context}: expected tags list"));
    };
    let mut tags = BTreeSet::new();
    for t in tag_list {
        tags.insert(ron_str(t, context)?.to_owned());
    }

    let RonValue::Map(meta_entries) = ron_req(m, "metadata", context)? else {
        return Err(format!("{context}: expected metadata map"));
    };
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_entries {
        let ks = ron_str(k, context)?.to_owned();
        let vs = ron_str(v, context)?.to_owned();
        if metadata.insert(ks.clone(), vs).is_some() {
            return Err(format!("{context}: duplicate metadata key `{ks}`"));
        }
    }

    Ok(I18nVariantDeltaPatchSnapshot {
        schema_version: ron_u32(ron_req(m, "schema_version", context)?, context)?,
        snapshot_seq: ron_u64(ron_req(m, "snapshot_seq", context)?, context)?,
        logical_patch_version: ron_u64(ron_req(m, "logical_patch_version", context)?, context)?,
        patch_id: ron_str(ron_req(m, "patch_id", context)?, context)?.to_owned(),
        base_default_locale: ron_str(ron_req(m, "base_default_locale", context)?, context)?
            .to_owned(),
        target_default_locale: ron_str(ron_req(m, "target_default_locale", context)?, context)?
            .to_owned(),
        base_manifest_blake3_hex: ron_str(
            ron_req(m, "base_manifest_blake3_hex", context)?,
            context,
        )?
        .to_owned(),
        target_manifest_blake3_hex: ron_str(
            ron_req(m, "target_manifest_blake3_hex", context)?,
            context,
        )?
        .to_owned(),
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
        stats,
        preflight_audit: I18nVariantDeltaPreflightAudit {
            status: audit_status,
            findings,
        },
        tags,
        metadata,
        payload_blake3_hex: ron_str(ron_req(m, "payload_blake3_hex", context)?, context)?
            .to_owned(),
        content_blake3_hex: ron_str(ron_req(m, "content_blake3_hex", context)?, context)?
            .to_owned(),
    })
}

// ---- JSON 快照解码器（与 `to_canonical_i18n_variant_delta_patch_json` 逐字段对齐） ----

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing required JSON field `{key}`"))
}

fn json_check_keys(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown JSON field `{k}`"));
        }
    }
    Ok(())
}

fn decode_json_delta_key(v: &ParsedJson, ctx: &str) -> Result<I18nVariantDeltaKey, String> {
    let o = v.as_object().map_err(|e| format!("{ctx}: {e}"))?;
    json_check_keys(o, &["logical_path", "locale_tag", "mount_id"], ctx)?;
    Ok(I18nVariantDeltaKey {
        logical_path: json_req(o, "logical_path", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        locale_tag: json_req(o, "locale_tag", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        mount_id: json_req(o, "mount_id", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
    })
}

fn decode_json_variant_entry(v: &ParsedJson, ctx: &str) -> Result<I18nVariantDeltaEntry, String> {
    let o = v.as_object().map_err(|e| format!("{ctx}: {e}"))?;
    json_check_keys(
        o,
        &[
            "logical_path",
            "kind",
            "locale_tag",
            "variant_path",
            "origin",
            "blake3_hex",
            "byte_size",
        ],
        ctx,
    )?;
    let oo = json_req(o, "origin", ctx)?
        .as_object()
        .map_err(|e| format!("{ctx}: {e}"))?;
    json_check_keys(oo, &["mount_id", "tier", "priority"], ctx)?;
    let to = json_req(oo, "tier", ctx)?
        .as_object()
        .map_err(|e| format!("{ctx}: {e}"))?;
    json_check_keys(to, &["kind", "order"], ctx)?;
    let tier_kind = json_req(to, "kind", ctx)?
        .as_str()
        .map_err(|e| format!("{ctx}: {e}"))?;
    let tier_order_i64 = json_req(to, "order", ctx)?
        .as_i64()
        .map_err(|e| format!("{ctx}: {e}"))?;
    let tier_order =
        i32::try_from(tier_order_i64).map_err(|_| format!("{ctx}: tier order i32 overflow"))?;
    let tier = match tier_kind {
        "Base" => I18nVariantDeltaLayerTier::Base,
        "Dlc" => I18nVariantDeltaLayerTier::Dlc(tier_order),
        "Mod" => I18nVariantDeltaLayerTier::Mod(tier_order),
        "Patch" => I18nVariantDeltaLayerTier::Patch(tier_order),
        other => return Err(format!("{ctx}: unknown tier kind `{other}`")),
    };
    let priority_i64 = json_req(oo, "priority", ctx)?
        .as_i64()
        .map_err(|e| format!("{ctx}: {e}"))?;
    let priority =
        i32::try_from(priority_i64).map_err(|_| format!("{ctx}: priority i32 overflow"))?;
    Ok(I18nVariantDeltaEntry {
        logical_path: json_req(o, "logical_path", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        kind: I18nVariantDeltaAssetKind::parse(
            json_req(o, "kind", ctx)?
                .as_str()
                .map_err(|e| format!("{ctx}: {e}"))?,
        )?,
        locale_tag: json_req(o, "locale_tag", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        variant_path: json_req(o, "variant_path", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        origin: I18nVariantDeltaOrigin {
            mount_id: json_req(oo, "mount_id", ctx)?
                .as_str()
                .map_err(|e| format!("{ctx}: {e}"))?
                .to_owned(),
            tier,
            priority,
        },
        blake3_hex: json_req(o, "blake3_hex", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?
            .to_owned(),
        byte_size: json_req(o, "byte_size", ctx)?
            .as_u64()
            .map_err(|e| format!("{ctx}: {e}"))?,
    })
}

fn decode_json_constraint(v: &ParsedJson, ctx: &str) -> Result<I18nVariantDeltaConstraint, String> {
    let o = v.as_object().map_err(|e| format!("{ctx}: {e}"))?;
    json_check_keys(
        o,
        &["platforms", "min_quality", "max_quality", "max_byte_size"],
        ctx,
    )?;
    let mut platforms = BTreeSet::new();
    for item in json_req(o, "platforms", ctx)?
        .as_array()
        .map_err(|e| format!("{ctx}: {e}"))?
    {
        platforms.insert(I18nVariantDeltaPlatformTarget::parse(
            item.as_str().map_err(|e| format!("{ctx}: {e}"))?,
        )?);
    }
    let min_quality = I18nVariantDeltaQualityTier::parse(
        json_req(o, "min_quality", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?,
    )?;
    let max_quality = I18nVariantDeltaQualityTier::parse(
        json_req(o, "max_quality", ctx)?
            .as_str()
            .map_err(|e| format!("{ctx}: {e}"))?,
    )?;
    let max_byte_size = match json_req(o, "max_byte_size", ctx)? {
        ParsedJson::Null => None,
        other => Some(other.as_u64().map_err(|e| format!("{ctx}: {e}"))?),
    };
    Ok(I18nVariantDeltaConstraint {
        platforms,
        min_quality,
        max_quality,
        max_byte_size,
    })
}

fn decode_snapshot_from_json(
    root: &ParsedJson,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, String> {
    let o = root.as_object().map_err(|e| format!("{context}: {e}"))?;
    json_check_keys(
        o,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "registered_asset_deltas",
            "variant_deltas",
            "fallback_chain_deltas",
            "constraint_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_u64 = json_req(o, "schema_version", context)?
        .as_u64()
        .map_err(|e| format!("{context}: {e}"))?;
    let schema_version =
        u32::try_from(schema_u64).map_err(|_| format!("{context}: schema_version overflow"))?;

    let mut registered_asset_deltas = Vec::new();
    for item in json_req(o, "registered_asset_deltas", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let dm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_keys(
            dm,
            &["logical_path", "op", "base_kind", "target_kind"],
            context,
        )?;
        let base_kind = match json_req(dm, "base_kind", context)? {
            ParsedJson::Null => None,
            other => Some(I18nVariantDeltaAssetKind::parse(
                other.as_str().map_err(|e| format!("{context}: {e}"))?,
            )?),
        };
        let target_kind = match json_req(dm, "target_kind", context)? {
            ParsedJson::Null => None,
            other => Some(I18nVariantDeltaAssetKind::parse(
                other.as_str().map_err(|e| format!("{context}: {e}"))?,
            )?),
        };
        registered_asset_deltas.push(I18nRegisteredAssetDelta {
            logical_path: json_req(dm, "logical_path", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            op: I18nVariantDeltaOpKind::parse(
                json_req(dm, "op", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            base_kind,
            target_kind,
        });
    }

    let mut variant_deltas = Vec::new();
    for item in json_req(o, "variant_deltas", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let dm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_keys(dm, &["key", "op", "base_entry", "target_entry"], context)?;
        let base_entry = match json_req(dm, "base_entry", context)? {
            ParsedJson::Null => None,
            other => Some(decode_json_variant_entry(other, context)?),
        };
        let target_entry = match json_req(dm, "target_entry", context)? {
            ParsedJson::Null => None,
            other => Some(decode_json_variant_entry(other, context)?),
        };
        variant_deltas.push(I18nVariantEntryDelta {
            key: decode_json_delta_key(json_req(dm, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::parse(
                json_req(dm, "op", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            base_entry,
            target_entry,
        });
    }

    let mut fallback_chain_deltas = Vec::new();
    for item in json_req(o, "fallback_chain_deltas", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let dm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_keys(
            dm,
            &["locale_tag", "op", "base_chain", "target_chain"],
            context,
        )?;
        let parse_opt_chain = |v: &ParsedJson| -> Result<Option<Vec<String>>, String> {
            match v {
                ParsedJson::Null => Ok(None),
                other => {
                    let arr = other.as_array().map_err(|e| format!("{context}: {e}"))?;
                    let mut out = Vec::with_capacity(arr.len());
                    for elem in arr {
                        out.push(
                            elem.as_str()
                                .map_err(|e| format!("{context}: {e}"))?
                                .to_owned(),
                        );
                    }
                    Ok(Some(out))
                }
            }
        };
        fallback_chain_deltas.push(I18nFallbackChainDelta {
            locale_tag: json_req(dm, "locale_tag", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            op: I18nVariantDeltaOpKind::parse(
                json_req(dm, "op", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            base_chain: parse_opt_chain(json_req(dm, "base_chain", context)?)?,
            target_chain: parse_opt_chain(json_req(dm, "target_chain", context)?)?,
        });
    }

    let mut constraint_deltas = Vec::new();
    for item in json_req(o, "constraint_deltas", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let dm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_keys(
            dm,
            &["key", "op", "base_constraint", "target_constraint"],
            context,
        )?;
        let base_constraint = match json_req(dm, "base_constraint", context)? {
            ParsedJson::Null => None,
            other => Some(decode_json_constraint(other, context)?),
        };
        let target_constraint = match json_req(dm, "target_constraint", context)? {
            ParsedJson::Null => None,
            other => Some(decode_json_constraint(other, context)?),
        };
        constraint_deltas.push(I18nVariantConstraintDelta {
            key: decode_json_delta_key(json_req(dm, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::parse(
                json_req(dm, "op", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            base_constraint,
            target_constraint,
        });
    }

    let st = json_req(o, "stats", context)?
        .as_object()
        .map_err(|e| format!("{context}: {e}"))?;
    json_check_keys(
        st,
        &[
            "registered_assets_added",
            "registered_assets_modified",
            "registered_assets_removed",
            "variants_added",
            "variants_modified",
            "variants_removed",
            "fallback_chains_added",
            "fallback_chains_modified",
            "fallback_chains_removed",
            "constraints_added",
            "constraints_modified",
            "constraints_removed",
            "base_variant_total_bytes",
            "target_variant_total_bytes",
            "patch_variant_payload_bytes",
            "net_variant_byte_delta",
        ],
        context,
    )?;
    let stats = I18nVariantDeltaPatchStats {
        registered_assets_added: json_req(st, "registered_assets_added", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        registered_assets_modified: json_req(st, "registered_assets_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        registered_assets_removed: json_req(st, "registered_assets_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        variants_added: json_req(st, "variants_added", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        variants_modified: json_req(st, "variants_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        variants_removed: json_req(st, "variants_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        fallback_chains_added: json_req(st, "fallback_chains_added", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        fallback_chains_modified: json_req(st, "fallback_chains_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        fallback_chains_removed: json_req(st, "fallback_chains_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        constraints_added: json_req(st, "constraints_added", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        constraints_modified: json_req(st, "constraints_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        constraints_removed: json_req(st, "constraints_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        base_variant_total_bytes: json_req(st, "base_variant_total_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        target_variant_total_bytes: json_req(st, "target_variant_total_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        patch_variant_payload_bytes: json_req(st, "patch_variant_payload_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        net_variant_byte_delta: json_req(st, "net_variant_byte_delta", context)?
            .as_i64()
            .map_err(|e| format!("{context}: {e}"))?,
    };

    let au = json_req(o, "preflight_audit", context)?
        .as_object()
        .map_err(|e| format!("{context}: {e}"))?;
    json_check_keys(au, &["status", "findings"], context)?;
    let audit_status = I18nVariantDeltaAuditStatus::parse(
        json_req(au, "status", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?,
    )?;
    let mut findings = Vec::new();
    for item in json_req(au, "findings", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let fm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_keys(fm, &["code", "severity", "target_key", "detail"], context)?;
        findings.push(I18nVariantDeltaAuditFinding {
            code: json_req(fm, "code", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            severity: I18nVariantDeltaAuditStatus::parse(
                json_req(fm, "severity", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            target_key: json_req(fm, "target_key", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            detail: json_req(fm, "detail", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        });
    }

    let mut tags = BTreeSet::new();
    for item in json_req(o, "tags", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        tags.insert(
            item.as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        );
    }

    let mut metadata = BTreeMap::new();
    for (k, v) in json_req(o, "metadata", context)?
        .as_object()
        .map_err(|e| format!("{context}: {e}"))?
    {
        metadata.insert(
            k.clone(),
            v.as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        );
    }

    Ok(I18nVariantDeltaPatchSnapshot {
        schema_version,
        snapshot_seq: json_req(o, "snapshot_seq", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        logical_patch_version: json_req(o, "logical_patch_version", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        patch_id: json_req(o, "patch_id", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        base_default_locale: json_req(o, "base_default_locale", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        target_default_locale: json_req(o, "target_default_locale", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        base_manifest_blake3_hex: json_req(o, "base_manifest_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        target_manifest_blake3_hex: json_req(o, "target_manifest_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
        stats,
        preflight_audit: I18nVariantDeltaPreflightAudit {
            status: audit_status,
            findings,
        },
        tags,
        metadata,
        payload_blake3_hex: json_req(o, "payload_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        content_blake3_hex: json_req(o, "content_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(seed: &str) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed.as_bytes());
        hash_to_hex(&h.finalize())
    }

    fn sample_snapshot(
        seq: u64,
        byte_size: u64,
        max_bytes: Option<u64>,
    ) -> I18nVariantDeltaPatchSnapshot {
        let origin = I18nVariantDeltaOrigin::new("base", I18nVariantDeltaLayerTier::Base, 0)
            .expect("origin");
        let entry = I18nVariantDeltaEntry::new(
            "ui/title.png",
            I18nVariantDeltaAssetKind::Texture,
            "zh-Hant-TW",
            "ui/l10n/zh-Hant-TW/title.png",
            origin,
            hex_of(&format!("asset_{seq}_{byte_size}")),
            byte_size,
        )
        .expect("entry");
        let key = I18nVariantDeltaKey::new("ui/title.png", "zh-Hant-TW", "base").expect("key");
        let mut constraint_deltas = Vec::new();
        if let Some(limit) = max_bytes {
            let c = I18nVariantDeltaConstraint::new(
                BTreeSet::from([I18nVariantDeltaPlatformTarget::Windows]),
                I18nVariantDeltaQualityTier::Medium,
                I18nVariantDeltaQualityTier::High,
                Some(limit),
            )
            .expect("constraint");
            constraint_deltas.push(
                I18nVariantConstraintDelta::new(
                    key.clone(),
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(c),
                )
                .expect("constraint delta"),
            );
        }

        I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: format!("i18n-variant-patch-v{seq}"),
            base_default_locale: String::from("en-US"),
            target_default_locale: String::from("en-US"),
            base_manifest_blake3_hex: hex_of("base_manifest"),
            target_manifest_blake3_hex: hex_of(&format!("target_manifest_{seq}")),
            registered_asset_deltas: vec![
                I18nRegisteredAssetDelta::new(
                    "ui/title.png",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(I18nVariantDeltaAssetKind::Texture),
                )
                .expect("reg delta"),
            ],
            variant_deltas: vec![
                I18nVariantEntryDelta::new(key, I18nVariantDeltaOpKind::Add, None, Some(entry))
                    .expect("variant delta"),
            ],
            fallback_chain_deltas: vec![
                I18nFallbackChainDelta::new(
                    "zh-Hant-TW",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("zh-Hant"), String::from("en-US")]),
                )
                .expect("fallback delta"),
            ],
            constraint_deltas,
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::from([String::from("spec-297")]),
            metadata: BTreeMap::from([(String::from("author"), String::from("ci"))]),
        })
        .expect("build snapshot")
    }

    #[test]
    fn ron_roundtrip_and_dual_layer_digest_validation() {
        let snap = sample_snapshot(1, 2048, Some(4096));
        assert_eq!(
            snap.preflight_audit.status,
            I18nVariantDeltaAuditStatus::Clean
        );
        let ron = to_canonical_i18n_variant_delta_patch_ron(&snap).expect("to ron");
        let parsed =
            parse_i18n_variant_delta_patch_snapshot_str(&ron, "unit_test").expect("parse ron");
        assert_eq!(snap, parsed);

        let tampered = ron.replacen("i18n-variant-patch-v1", "i18n-variant-patch-xx", 1);
        let err = parse_i18n_variant_delta_patch_snapshot_str(&tampered, "tampered")
            .expect_err("tampered ron must fail digest verification");
        assert!(err.contains("content_blake3_hex"));
    }

    #[test]
    fn constraint_size_violation_triggers_blocked_preflight_audit() {
        let snap = sample_snapshot(1, 8192, Some(4096));
        assert_eq!(
            snap.preflight_audit.status,
            I18nVariantDeltaAuditStatus::Blocked
        );
        assert_eq!(snap.preflight_audit.findings.len(), 1);
        assert_eq!(
            snap.preflight_audit.findings[0].code,
            "CONSTRAINT_SIZE_LIMIT_EXCEEDED"
        );
    }

    #[test]
    fn fallback_cycle_is_rejected_deterministically() {
        let params = I18nVariantDeltaPatchBuildParams {
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: String::from("cycle-patch-v1"),
            base_default_locale: String::from("en-US"),
            target_default_locale: String::from("en-US"),
            base_manifest_blake3_hex: hex_of("b"),
            target_manifest_blake3_hex: hex_of("t"),
            registered_asset_deltas: Vec::new(),
            variant_deltas: Vec::new(),
            fallback_chain_deltas: vec![
                I18nFallbackChainDelta::new(
                    "fr-CA",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("fr-FR")]),
                )
                .expect("fr-CA"),
                I18nFallbackChainDelta::new(
                    "fr-FR",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("fr-CA")]),
                )
                .expect("fr-FR"),
            ],
            constraint_deltas: Vec::new(),
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };
        let err = I18nVariantDeltaPatchSnapshot::build(params).expect_err("cycle must fail");
        assert!(err.contains("fallback chain cycle detected"));
    }

    #[test]
    fn history_filename_parse_and_format_roundtrip() {
        let name = i18n_variant_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.i18n_variant_patch.ron");
        assert_eq!(
            parse_i18n_variant_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_i18n_variant_delta_patch_history_sequence(
                "seq_00000000000000000000.i18n_variant_patch.ron"
            ),
            None
        );
    }
}

//! 多语言文案目录增量补丁存储离线校验与审计 CLI 模块（Spec #297 · Hub 轨道）。
//!
//! 本模块与 `unbound-engine-persist::i18n_locale_catalog_delta_patch_store`（PR #551）的落盘契约、
//! 复数/占位符/锁定保护校验规范与双层域隔离 BLAKE3 摘要逐字节对齐，提供
//! `unbound-engine-hub i18n-locale-catalog-delta-patch-store` 子命令，支持 5 项确定性离线操作：
//! - `inspect`：检视存储布局、活跃快照、历史世代环、备份文件、隔离区坏文件与残留 `.tmp`；
//! - `verify`：逐文件校验结构合法性、拒绝未知字段、校验双层域隔离 BLAKE3 摘要（`payload` 与 `content`）及快照序列一致性（支持 `--strict` 与 `--seq`）；
//! - `diff`：对比任意两版快照（`--from`/`--to` 或 `--from-seq`/`--to-seq`）的语种、文案键、复数分支、占位符与保护策略结构化差异，并支持差异门禁开关；
//! - `audit`：对文案目录与增量补丁演进链执行离线合规门禁审计（缺失 `other` 复数分支、占位符契约漂移、受保护/锁定文案越权修改、空译文、字符宽度超限或高危变更阻断）；
//! - `prune`：修剪超限历史快照、隔离区坏文件与残留 `.tmp`，始终保护当前活跃快照（支持 `--dry-run`）。
//!
//! ## 专属退出码约定（与既有退出码严格不冲突）
//! - `0`（`EXIT_OK`）：操作成功且全部校验/审计门禁通过；
//! - `117`（`EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED`）：离线完整性校验失败（文件损坏、未知字段、双层 BLAKE3 摘要不匹配、契约非法或 `--strict` 发现残留文件）；
//! - `118`（`EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION`）：策略审计或差异门禁违规；
//! - `119`（`EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR`）：目录/文件读写失败、目标序号不存在、非法参数或输出格式错误。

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
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

/// CLI 结构化 JSON/RON 报告模式版本号。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;

/// 持久化多语言文案目录增量补丁快照模式版本号（与 `unbound-engine-persist` 逐字节对齐）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认多语言文案目录增量补丁存储子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_DIR_NAME: &str =
    "i18n_locale_catalog_delta_patches";

/// 当前生效的多语言文案目录增量补丁快照文件名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_locale_catalog_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION: &str = ".i18n_locale_catalog_patch.ron";

/// 原子替换备份文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-snapshot:v1\0";

/// 多语言文案目录快照 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-diff:v1\0";

/// Hub CLI 报告确定性 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:i18n-locale-catalog-delta-patch-store-cli:v1\0";

/// 单份补丁允许的最大文案增量条目数。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS: usize = 8192;

/// 单条文案允许的最大命名占位符数量。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS: usize = 32;

/// 单条文案模板最大字节数。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN: usize = 4096;

/// 默认有界历史版本保留上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

/// 最大 RON/JSON 嵌套深度。
pub const MAX_I18N_LOCALE_CATALOG_DELTA_PATCH_RON_DEPTH: usize = 64;

const CATALOG_ID_MIN_LEN: usize = 2;
const CATALOG_ID_MAX_LEN: usize = 64;
const MESSAGE_KEY_MIN_LEN: usize = 2;
const MESSAGE_KEY_MAX_LEN: usize = 128;
const PLACEHOLDER_NAME_MAX_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// CLI 公共枚举与领域模型（与 `unbound-engine-persist` 逐字段对齐）
// ============================================================================

/// CLI 确定性输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchStoreOutputFormat {
    /// 人类可读确定性文本报告。
    Text,
    /// 确定性格式化 JSON 报告。
    Json,
    /// 确定性格式化 RON 报告。
    Ron,
}

impl I18nLocaleCatalogDeltaPatchStoreOutputFormat {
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
pub enum I18nLocaleCatalogDeltaPatchStoreIntegrityStatus {
    /// 存储完好无损坏。
    Healthy,
    /// 存储为空（无激活与历史快照）。
    Empty,
    /// 存在损坏、篡改或校验失败文件。
    Corrupted,
}

impl I18nLocaleCatalogDeltaPatchStoreIntegrityStatus {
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

/// CLDR 复数规则分支类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocalePluralCategory {
    /// CLDR `zero` 分支。
    Zero,
    /// CLDR `one` 分支。
    One,
    /// CLDR `two` 分支。
    Two,
    /// CLDR `few` 分支。
    Few,
    /// CLDR `many` 分支。
    Many,
    /// CLDR `other` 必选兜底分支。
    Other,
}

impl I18nLocalePluralCategory {
    /// 返回稳定 CLDR 小写字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    /// 返回 RON 枚举变体名。
    #[must_use]
    pub const fn ron_variant(self) -> &'static str {
        match self {
            Self::Zero => "Zero",
            Self::One => "One",
            Self::Two => "Two",
            Self::Few => "Few",
            Self::Many => "Many",
            Self::Other => "Other",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Zero => 1,
            Self::One => 2,
            Self::Two => 3,
            Self::Few => 4,
            Self::Many => 5,
            Self::Other => 6,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "zero" | "Zero" => Ok(Self::Zero),
            "one" | "One" => Ok(Self::One),
            "two" | "Two" => Ok(Self::Two),
            "few" | "Few" => Ok(Self::Few),
            "many" | "Many" => Ok(Self::Many),
            "other" | "Other" => Ok(Self::Other),
            other => Err(format!("unknown I18nLocalePluralCategory `{other}`")),
        }
    }
}

/// 命名占位符类型契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocalePlaceholderType {
    /// 通用本地化文本字符串。
    String,
    /// 整数数值（如数量、伤害、等级）。
    Integer,
    /// 定点十进制数值（零浮点字符串表示）。
    FixedDecimal,
    /// 内部稳定标识符或按键/符号名。
    Identifier,
}

impl I18nLocalePlaceholderType {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Integer => "Integer",
            Self::FixedDecimal => "FixedDecimal",
            Self::Identifier => "Identifier",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::String => 1,
            Self::Integer => 2,
            Self::FixedDecimal => 3,
            Self::Identifier => 4,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "String" => Ok(Self::String),
            "Integer" => Ok(Self::Integer),
            "FixedDecimal" => Ok(Self::FixedDecimal),
            "Identifier" => Ok(Self::Identifier),
            other => Err(format!("unknown I18nLocalePlaceholderType `{other}`")),
        }
    }
}

/// 文案翻译审核状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleMessageStatus {
    /// 草稿态，允许常规迭代修改。
    Draft,
    /// 已审阅态，允许常规版本修订。
    Reviewed,
    /// 已锁定态，未经审批禁止覆写或删除。
    Locked,
    /// 已废弃态，允许在后续版本清理移除。
    Deprecated,
}

impl I18nLocaleMessageStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Reviewed => "Reviewed",
            Self::Locked => "Locked",
            Self::Deprecated => "Deprecated",
        }
    }

    /// 返回该审核状态是否受锁定门禁保护。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::Reviewed => 2,
            Self::Locked => 3,
            Self::Deprecated => 4,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Draft" => Ok(Self::Draft),
            "Reviewed" => Ok(Self::Reviewed),
            "Locked" => Ok(Self::Locked),
            "Deprecated" => Ok(Self::Deprecated),
            other => Err(format!("unknown I18nLocaleMessageStatus `{other}`")),
        }
    }
}

/// 文案保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleMessageProtectionPolicy {
    /// 常规策略：仅受 `status == Locked` 锁定门禁约束。
    Standard,
    /// 内容锁定：未经审批禁止修改译文内容/复数分支、降级保护策略或删除。
    LockContent,
    /// 契约锁定：未经审批禁止修改占位符契约/字符宽度预算、降级保护策略或删除。
    LockContract,
    /// 完全不可变：未经审批禁止任何修改或删除。
    Immutable,
}

impl I18nLocaleMessageProtectionPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::LockContent => "LockContent",
            Self::LockContract => "LockContract",
            Self::Immutable => "Immutable",
        }
    }

    /// 返回该保护策略是否启用了显式保护门禁。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::Standard)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::LockContent => 2,
            Self::LockContract => 3,
            Self::Immutable => 4,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "LockContent" => Ok(Self::LockContent),
            "LockContract" => Ok(Self::LockContract),
            "Immutable" => Ok(Self::Immutable),
            other => Err(format!(
                "unknown I18nLocaleMessageProtectionPolicy `{other}`"
            )),
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaOpKind {
    /// 新增文案条目。
    Add,
    /// 修改已有文案条目。
    Modify,
    /// 删除已有文案条目。
    Remove,
}

impl I18nLocaleCatalogDeltaOpKind {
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" | "add" => Ok(Self::Add),
            "Modify" | "modify" => Ok(Self::Modify),
            "Remove" | "remove" => Ok(Self::Remove),
            other => Err(format!("unknown I18nLocaleCatalogDeltaOpKind `{other}`")),
        }
    }
}

/// 单条多语言文案目录持久化记录（含复数分支、占位符契约、宽度预算与保护策略）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleMessageRecord {
    /// 确定性文案键（`[a-z0-9][a-z0-9._-]{1,127}`）。
    pub message_key: String,
    /// 默认文案文本（去除首尾空白、非空、无控制字符）。
    pub default_text: String,
    /// 可选 CLDR 复数规则分支映射（非空时必须包含 `Other` 分支）。
    pub plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    /// 命名占位符类型契约映射。
    pub placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    /// 可选最大字符宽度预算（按 Unicode 标量字符数计算，若指定须 `>= 1`）。
    pub max_char_width: Option<u32>,
    /// 翻译审核状态。
    pub status: I18nLocaleMessageStatus,
    /// 文案保护策略。
    pub protection_policy: I18nLocaleMessageProtectionPolicy,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

impl I18nLocaleMessageRecord {
    /// 构造并规范化校验一条多语言文案目录记录。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_key: impl Into<String>,
        default_text: impl Into<String>,
        plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
        placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
        max_char_width: Option<u32>,
        status: I18nLocaleMessageStatus,
        protection_policy: I18nLocaleMessageProtectionPolicy,
        notes: impl Into<String>,
    ) -> Result<Self, String> {
        let normalized_plurals = plural_forms
            .into_iter()
            .map(|(cat, text)| (cat, normalize_trimmed(&text)))
            .collect();
        let record = Self {
            message_key: message_key.into(),
            default_text: normalize_trimmed(&default_text.into()),
            plural_forms: normalized_plurals,
            placeholders,
            max_char_width,
            status,
            protection_policy,
            notes: normalize_trimmed(&notes.into()),
        };
        record.validate()?;
        Ok(record)
    }

    /// 校验键格式、复数必选 `other` 分支、命名占位符精确一致性、字符宽度预算与备注边界。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_locale_message_key(&self.message_key)?;

        if self.placeholders.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS {
            return Err(format!(
                "entry.placeholders count {} exceeds max {}",
                self.placeholders.len(),
                I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS
            ));
        }
        for name in self.placeholders.keys() {
            if !is_valid_placeholder_contract_name(name) {
                return Err(format!(
                    "invalid placeholder contract name `{name}` in `{}` (expected ASCII [a-zA-Z_][a-zA-Z0-9_.-]*, <= {PLACEHOLDER_NAME_MAX_LEN} bytes)",
                    self.message_key
                ));
            }
        }

        if let Some(budget) = self.max_char_width
            && budget == 0
        {
            return Err(format!(
                "invalid locale message `{}`: max_char_width budget must be >= 1 when specified",
                self.message_key
            ));
        }

        validate_message_text_form(
            &self.message_key,
            "default",
            &self.default_text,
            &self.placeholders,
            self.max_char_width,
        )?;

        if !self.plural_forms.is_empty()
            && !self
                .plural_forms
                .contains_key(&I18nLocalePluralCategory::Other)
        {
            return Err(format!(
                "plural catalog entry `{}` is missing required `other` branch",
                self.message_key
            ));
        }

        for (category, text) in &self.plural_forms {
            let form_label = format!("plural:{}", category.as_str());
            validate_message_text_form(
                &self.message_key,
                &form_label,
                text,
                &self.placeholders,
                self.max_char_width,
            )?;
        }

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(format!(
                "invalid locale message `{}`: notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters",
                self.message_key
            ));
        }

        Ok(())
    }

    /// 返回该文案条目是否受锁定或保护策略约束。
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.status.is_locked() || self.protection_policy.is_protected()
    }

    /// 返回该条文案中所有文本形式（默认 + 全部复数分支）的最大 Unicode 标量字符宽度。
    #[must_use]
    pub fn max_actual_char_width(&self) -> u32 {
        let mut max_w = u32::try_from(self.default_text.chars().count()).unwrap_or(u32::MAX);
        for text in self.plural_forms.values() {
            let w = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
            if w > max_w {
                max_w = w;
            }
        }
        max_w
    }
}

/// 单条多语言文案增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleMessageDelta {
    /// 规范化文案键名。
    pub message_key: String,
    /// 增量操作类别。
    pub op: I18nLocaleCatalogDeltaOpKind,
    /// 基线文案记录（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_entry: Option<I18nLocaleMessageRecord>,
    /// 目标文案记录（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_entry: Option<I18nLocaleMessageRecord>,
}

impl I18nLocaleMessageDelta {
    /// 构造并校验一条多语言文案增量记录。
    pub fn new(
        message_key: impl Into<String>,
        op: I18nLocaleCatalogDeltaOpKind,
        base_entry: Option<I18nLocaleMessageRecord>,
        target_entry: Option<I18nLocaleMessageRecord>,
    ) -> Result<Self, String> {
        let delta = Self {
            message_key: message_key.into(),
            op,
            base_entry,
            target_entry,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验增量记录结构、键一致性及文案条目复数/占位符契约。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_locale_message_key(&self.message_key)?;
        let check_entry = |entry: &I18nLocaleMessageRecord,
                           role: &'static str|
         -> Result<(), String> {
            entry.validate()?;
            if entry.message_key != self.message_key {
                return Err(format!(
                    "invalid message delta for `{}`: {role} message_key `{}` does not match delta key `{}`",
                    self.message_key, entry.message_key, self.message_key
                ));
            }
            Ok(())
        };
        match self.op {
            I18nLocaleCatalogDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(format!(
                        "invalid message delta for `{}`: Add requires base_entry=None",
                        self.message_key
                    ));
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(format!(
                        "invalid message delta for `{}`: Add requires target_entry=Some",
                        self.message_key
                    ));
                };
                check_entry(target, "target_entry")?;
            }
            I18nLocaleCatalogDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(format!(
                        "invalid message delta for `{}`: Modify requires both base_entry and target_entry",
                        self.message_key
                    ));
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(format!(
                        "invalid message delta for `{}`: Modify base_entry and target_entry must differ",
                        self.message_key
                    ));
                }
            }
            I18nLocaleCatalogDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(format!(
                        "invalid message delta for `{}`: Remove requires target_entry=None",
                        self.message_key
                    ));
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(format!(
                        "invalid message delta for `{}`: Remove requires base_entry=Some",
                        self.message_key
                    ));
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// 多语言文案目录增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStats {
    /// 新增文案条目数。
    pub messages_added: u64,
    /// 修改文案条目数。
    pub messages_modified: u64,
    /// 删除文案条目数。
    pub messages_removed: u64,
    /// 涉及受保护/锁定文案修改数。
    pub locked_messages_modified: u64,
    /// 涉及受保护/锁定文案删除数。
    pub locked_messages_removed: u64,
    /// 涉及命名占位符类型契约漂移的条目数。
    pub placeholder_type_drifts: u64,
    /// `catalog_id` 是否变化。
    pub catalog_id_changed: bool,
    /// `locale` 是否变化。
    pub locale_changed: bool,
    /// `fallback_locale` 是否变化。
    pub fallback_locale_changed: bool,
    /// 涉及变更的基线复数分支总数。
    pub base_total_plural_forms: u64,
    /// 涉及变更的目标复数分支总数。
    pub target_total_plural_forms: u64,
    /// 复数分支净变化（目标 - 基线，饱和算术）。
    pub net_plural_forms_delta: i64,
}

impl I18nLocaleCatalogDeltaPatchStats {
    /// 返回全部增量条目总数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.messages_added
            .saturating_add(self.messages_modified)
            .saturating_add(self.messages_removed)
    }

    /// 根据增量列表与目录头变更确定性计算统计摘要。
    #[must_use]
    pub fn compute(
        base_catalog_id: &str,
        target_catalog_id: &str,
        base_locale: &str,
        target_locale: &str,
        base_fallback_locale: &str,
        target_fallback_locale: &str,
        message_deltas: &[I18nLocaleMessageDelta],
    ) -> Self {
        let mut stats = Self {
            catalog_id_changed: base_catalog_id != target_catalog_id,
            locale_changed: base_locale != target_locale,
            fallback_locale_changed: base_fallback_locale != target_fallback_locale,
            ..Self::default()
        };
        for delta in message_deltas {
            match delta.op {
                I18nLocaleCatalogDeltaOpKind::Add => stats.messages_added += 1,
                I18nLocaleCatalogDeltaOpKind::Modify => {
                    stats.messages_modified += 1;
                    if let (Some(base), Some(target)) =
                        (delta.base_entry.as_ref(), delta.target_entry.as_ref())
                    {
                        if requires_protected_mutation_approval(base, Some(target)) {
                            stats.locked_messages_modified += 1;
                        }
                        if first_placeholder_type_drift(base, target).is_some() {
                            stats.placeholder_type_drifts += 1;
                        }
                    }
                }
                I18nLocaleCatalogDeltaOpKind::Remove => {
                    stats.messages_removed += 1;
                    if let Some(base) = delta.base_entry.as_ref()
                        && base.is_protected()
                    {
                        stats.locked_messages_removed += 1;
                    }
                }
            }
            if let Some(base) = delta.base_entry.as_ref() {
                stats.base_total_plural_forms = stats
                    .base_total_plural_forms
                    .saturating_add(base.plural_forms.len() as u64);
            }
            if let Some(target) = delta.target_entry.as_ref() {
                stats.target_total_plural_forms = stats
                    .target_total_plural_forms
                    .saturating_add(target.plural_forms.len() as u64);
            }
        }
        let delta_i128 =
            i128::from(stats.target_total_plural_forms) - i128::from(stats.base_total_plural_forms);
        stats.net_plural_forms_delta =
            delta_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在非阻断告警（例如受保护文案变更或占位符类型漂移需审批放行）。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl I18nLocaleCatalogDeltaAuditStatus {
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown I18nLocaleCatalogDeltaAuditStatus `{other}`"
            )),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nLocaleCatalogDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: I18nLocaleCatalogDeltaAuditStatus,
    /// 关联的文案键名或目录字段。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: I18nLocaleCatalogDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<I18nLocaleCatalogDeltaAuditFinding>,
}

impl Default for I18nLocaleCatalogDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: I18nLocaleCatalogDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl I18nLocaleCatalogDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性、规范顺序与状态一致性。
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {}",
                self.findings.len(),
                I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS
            ));
        }
        let mut derived = I18nLocaleCatalogDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].code length must be in 1..={MAX_AUDIT_CODE_LEN}"
                ));
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(format!(
                    "preflight_audit.findings is not in canonical ascending order at index {idx}"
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

/// 构造多语言文案目录增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符（规范小写字母/数字/`._-`）。
    pub patch_id: String,
    /// 基线文案目录标识符。
    pub base_catalog_id: String,
    /// 目标文案目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签（BCP-47）。
    pub base_locale: String,
    /// 目标语种标签（BCP-47）。
    pub target_locale: String,
    /// 基线回退语种标签（BCP-47）。
    pub base_fallback_locale: String,
    /// 目标回退语种标签（BCP-47）。
    pub target_fallback_locale: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// 本地化文案条目增量列表（输入顺序无关，构造时按 `message_key` 规范排序）。
    pub message_deltas: Vec<I18nLocaleMessageDelta>,
    /// 可选额外预检审计发现项。
    pub extra_audit_findings: Vec<I18nLocaleCatalogDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的多语言文案目录增量补丁完整快照（带双层域分离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchSnapshot {
    /// 模式版本号（固定为 [`I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线文案目录标识符。
    pub base_catalog_id: String,
    /// 目标文案目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签（规范化 BCP-47）。
    pub base_locale: String,
    /// 目标语种标签（规范化 BCP-47）。
    pub target_locale: String,
    /// 基线回退语种标签（规范化 BCP-47）。
    pub base_fallback_locale: String,
    /// 目标回退语种标签（规范化 BCP-47）。
    pub target_fallback_locale: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// 本地化文案增量列表（按 `message_key` 严格升序）。
    pub message_deltas: Vec<I18nLocaleMessageDelta>,
    /// 补丁确定性统计摘要。
    pub stats: I18nLocaleCatalogDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: I18nLocaleCatalogDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照。
    pub fn build(params: I18nLocaleCatalogDeltaPatchBuildParams) -> Result<Self, String> {
        if params.snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {} (must be >= 1)",
                params.snapshot_seq
            ));
        }
        if params.logical_patch_version == 0 {
            return Err(format!(
                "invalid logical patch version {} (must be >= 1)",
                params.logical_patch_version
            ));
        }
        let patch_id = validate_i18n_locale_catalog_delta_patch_id(&params.patch_id)?;
        validate_i18n_locale_catalog_id("base_catalog_id", &params.base_catalog_id)?;
        validate_i18n_locale_catalog_id("target_catalog_id", &params.target_catalog_id)?;
        let base_locale = normalize_locale("base_locale", &params.base_locale)?;
        let target_locale = normalize_locale("target_locale", &params.target_locale)?;
        let base_fallback_locale =
            normalize_locale("base_fallback_locale", &params.base_fallback_locale)?;
        let target_fallback_locale =
            normalize_locale("target_fallback_locale", &params.target_fallback_locale)?;
        validate_digest_hex("base_catalog_blake3_hex", &params.base_catalog_blake3_hex)?;
        validate_digest_hex(
            "target_catalog_blake3_hex",
            &params.target_catalog_blake3_hex,
        )?;
        validate_tags_and_metadata(&params.tags, &params.metadata)?;

        if params.message_deltas.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "message_deltas count {} exceeds max {}",
                params.message_deltas.len(),
                I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS
            ));
        }

        let mut message_deltas = Vec::with_capacity(params.message_deltas.len());
        for d in params.message_deltas {
            d.validate()?;
            message_deltas.push(d);
        }
        message_deltas.sort_by(|a, b| a.message_key.cmp(&b.message_key));
        ensure_unique_sorted_message_deltas(&message_deltas)?;

        let stats = I18nLocaleCatalogDeltaPatchStats::compute(
            &params.base_catalog_id,
            &params.target_catalog_id,
            &base_locale,
            &target_locale,
            &base_fallback_locale,
            &target_fallback_locale,
            &message_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_audit_findings(&message_deltas, &mut findings);
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(I18nLocaleCatalogDeltaAuditStatus::Clean);
        let preflight_audit = I18nLocaleCatalogDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_catalog_id: params.base_catalog_id,
            target_catalog_id: params.target_catalog_id,
            base_locale,
            target_locale,
            base_fallback_locale,
            target_fallback_locale,
            base_catalog_blake3_hex: params.base_catalog_blake3_hex,
            target_catalog_blake3_hex: params.target_catalog_blake3_hex,
            message_deltas,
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
        hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_catalog_id);
        hash_str(&mut hasher, &self.target_catalog_id);
        hash_str(&mut hasher, &self.base_locale);
        hash_str(&mut hasher, &self.target_locale);
        hash_str(&mut hasher, &self.base_fallback_locale);
        hash_str(&mut hasher, &self.target_fallback_locale);
        hash_str(&mut hasher, &self.base_catalog_blake3_hex);
        hash_str(&mut hasher, &self.target_catalog_blake3_hex);

        hash_usize(&mut hasher, self.message_deltas.len());
        for d in &self.message_deltas {
            hash_str(&mut hasher, &d.message_key);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_message_record(&mut hasher, d.base_entry.as_ref());
            hash_opt_message_record(&mut hasher, d.target_entry.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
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

    /// 校验快照全部结构约束、规范顺序、统计一致性、复数/占位符契约及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema version for I18nLocaleCatalogDeltaPatchSnapshot: found {}, expected {I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION}",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {} (must be >= 1)",
                self.snapshot_seq
            ));
        }
        if self.logical_patch_version == 0 {
            return Err(format!(
                "invalid logical patch version {} (must be >= 1)",
                self.logical_patch_version
            ));
        }
        let norm_patch_id = validate_i18n_locale_catalog_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(format!(
                "invalid patch_id `{}`: expected canonical `{norm_patch_id}`",
                self.patch_id
            ));
        }
        validate_i18n_locale_catalog_id("base_catalog_id", &self.base_catalog_id)?;
        validate_i18n_locale_catalog_id("target_catalog_id", &self.target_catalog_id)?;
        validate_canonical_locale("base_locale", &self.base_locale)?;
        validate_canonical_locale("target_locale", &self.target_locale)?;
        validate_canonical_locale("base_fallback_locale", &self.base_fallback_locale)?;
        validate_canonical_locale("target_fallback_locale", &self.target_fallback_locale)?;
        validate_digest_hex("base_catalog_blake3_hex", &self.base_catalog_blake3_hex)?;
        validate_digest_hex("target_catalog_blake3_hex", &self.target_catalog_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        if self.message_deltas.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "message_deltas count {} exceeds max {}",
                self.message_deltas.len(),
                I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS
            ));
        }

        for d in &self.message_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_message_deltas(&self.message_deltas)?;

        let expected_stats = I18nLocaleCatalogDeltaPatchStats::compute(
            &self.base_catalog_id,
            &self.target_catalog_id,
            &self.base_locale,
            &self.target_locale,
            &self.base_fallback_locale,
            &self.target_fallback_locale,
            &self.message_deltas,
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
    pub fn summary(&self) -> I18nLocaleCatalogDeltaPatchSummary {
        I18nLocaleCatalogDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_catalog_id: self.base_catalog_id.clone(),
            target_catalog_id: self.target_catalog_id.clone(),
            base_locale: self.base_locale.clone(),
            target_locale: self.target_locale.clone(),
            base_fallback_locale: self.base_fallback_locale.clone(),
            target_fallback_locale: self.target_fallback_locale.clone(),
            base_catalog_blake3_hex: self.base_catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: self.target_catalog_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            messages_added: self.stats.messages_added,
            messages_modified: self.stats.messages_modified,
            messages_removed: self.stats.messages_removed,
            locked_messages_modified: self.stats.locked_messages_modified,
            locked_messages_removed: self.stats.locked_messages_removed,
            placeholder_type_drifts: self.stats.placeholder_type_drifts,
            audit_status: self.preflight_audit.status,
            findings_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线目录标识符。
    pub base_catalog_id: String,
    /// 目标目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签。
    pub base_locale: String,
    /// 目标语种标签。
    pub target_locale: String,
    /// 基线回退语种标签。
    pub base_fallback_locale: String,
    /// 目标回退语种标签。
    pub target_fallback_locale: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 文案增量总条目数。
    pub total_deltas: u64,
    /// 新增文案条目数。
    pub messages_added: u64,
    /// 修改文案条目数。
    pub messages_modified: u64,
    /// 删除文案条目数。
    pub messages_removed: u64,
    /// 涉及受保护/锁定文案修改数。
    pub locked_messages_modified: u64,
    /// 涉及受保护/锁定文案删除数。
    pub locked_messages_removed: u64,
    /// 涉及命名占位符类型契约漂移的条目数。
    pub placeholder_type_drifts: u64,
    /// 预检审计状态。
    pub audit_status: I18nLocaleCatalogDeltaAuditStatus,
    /// 预检审计发现条目数。
    pub findings_count: usize,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

// ============================================================================
// 两版补丁差异模型（与 `unbound-engine-persist` 摘要兼容并补充细粒度差异标记）
// ============================================================================

/// 两版补丁差异变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nLocaleCatalogDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

impl I18nLocaleCatalogDeltaPatchDiffChangeKind {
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

/// 两版补丁结构化差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchDiffEntry {
    /// 文案键名 `message_key`。
    pub message_key: String,
    /// 变更方向。
    pub change: I18nLocaleCatalogDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<I18nLocaleCatalogDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<I18nLocaleCatalogDeltaOpKind>,
    /// 复数分支是否发生变化。
    pub plural_forms_changed: bool,
    /// 命名占位符声明是否发生变化。
    pub placeholders_changed: bool,
    /// 是否引入命名占位符类型漂移。
    pub placeholder_type_drifted: bool,
    /// 保护策略或锁定状态是否发生变化。
    pub protection_policy_changed: bool,
    /// 是否触及受保护或锁定文案。
    pub protected_message_touched: bool,
}

/// 两版多语言文案目录增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchDiff {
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
    /// 基线目录标识或摘要是否发生变化。
    pub base_catalog_changed: bool,
    /// 目标目录标识或摘要是否发生变化。
    pub target_catalog_changed: bool,
    /// 语种或回退语种是否发生变化。
    pub locale_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// 文案增量差异列表（按 `message_key` 升序）。
    pub message_delta_changes: Vec<I18nLocaleCatalogDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    pub diff_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_catalog_changed
            && !self.target_catalog_changed
            && !self.locale_changed
            && !self.audit_status_changed
            && self.message_delta_changes.is_empty()
    }

    /// 返回文案增量差异条目总数。
    #[must_use]
    pub fn total_change_count(&self) -> usize {
        self.message_delta_changes.len()
    }
}

// ============================================================================
// 五项 CLI 子操作选项与报告结构
// ============================================================================

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreInspectOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 历史快照目录检视条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreHistoryItem {
    /// 文件名。
    pub file_name: String,
    /// 从文件名解析的逻辑序号（若可解析）。
    pub filename_seq: Option<u64>,
    /// 文件是否通过完整校验。
    pub valid: bool,
    /// 若有效则为快照摘要。
    pub summary: Option<I18nLocaleCatalogDeltaPatchSummary>,
    /// 若损坏则为失败原因。
    pub error: Option<String>,
}

/// `inspect` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreInspectReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 存储整体完整性状态。
    pub integrity_status: I18nLocaleCatalogDeltaPatchStoreIntegrityStatus,
    /// 激活快照文件是否存在。
    pub active_present: bool,
    /// 激活快照是否通过完整校验。
    pub active_valid: bool,
    /// 激活快照摘要（若有效）。
    pub active_summary: Option<I18nLocaleCatalogDeltaPatchSummary>,
    /// 激活快照错误详情（若损坏）。
    pub active_error: Option<String>,
    /// `.bak` 备份文件是否存在。
    pub backup_present: bool,
    /// 有效历史快照数量。
    pub valid_history_count: usize,
    /// 损坏历史快照数量。
    pub corrupted_history_count: usize,
    /// 历史快照明细列表（按文件名升序）。
    pub history_items: Vec<I18nLocaleCatalogDeltaPatchStoreHistoryItem>,
    /// 隔离区坏文件列表（按文件名升序）。
    pub quarantine_files: Vec<String>,
    /// 残留 `.tmp` 临时文件列表（按相对路径升序）。
    pub leftover_tmp_files: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 严格模式（残留 `.tmp` 或隔离区文件也将触发校验失败）。
    pub strict: bool,
    /// 仅校验指定历史逻辑序号。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 单文件离线校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreFileCheck {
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
pub struct I18nLocaleCatalogDeltaPatchStoreVerifyReport {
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
    pub checks: Vec<I18nLocaleCatalogDeltaPatchStoreFileCheck>,
    /// 严格模式告警/违规说明。
    pub strict_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreDiffOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 若存在任何差异则以审计违规退出码 `118` 失败。
    pub fail_on_change: bool,
    /// 若存在删除类文案差异或移除操作则失败（退出码 `118`）。
    pub fail_on_removed: bool,
    /// 若差异涉及受保护/锁定文案修改、删除或保护策略变化则失败（退出码 `118`）。
    pub fail_on_protected_change: bool,
    /// 若差异涉及命名占位符类型契约漂移则失败（退出码 `118`）。
    pub fail_on_placeholder_drift: bool,
    /// 若预检审计状态恶化则失败（退出码 `118`）。
    pub fail_on_audit_regression: bool,
    /// 若目标补丁状态为 `Blocked` 则失败（退出码 `118`）。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreDiffReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 核心差异报告。
    pub diff: I18nLocaleCatalogDeltaPatchDiff,
    /// 是否检测到任何差异。
    pub changed: bool,
    /// 涉及移除的差异条目数。
    pub removed_change_count: usize,
    /// 涉及受保护/锁定文案的差异条目数。
    pub protected_change_count: usize,
    /// 涉及占位符类型漂移的差异条目数。
    pub placeholder_drift_count: usize,
    /// 源审计状态。
    pub from_audit_status: I18nLocaleCatalogDeltaAuditStatus,
    /// 目标审计状态。
    pub to_audit_status: I18nLocaleCatalogDeltaAuditStatus,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 是否通过全部差异门禁。
    pub gate_passed: bool,
    /// 触发的门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreAuditOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 要求当前激活补丁预检状态必须为 `Clean`。
    pub require_clean: bool,
    /// 若激活或历史快照中存在 `Blocked` 状态则失败（退出码 `118`）。
    pub fail_on_blocked: bool,
    /// 若存在 `Warning`（或更高级别）告警则失败（退出码 `118`）。
    pub fail_on_warnings: bool,
    /// 禁止未审批的受保护/锁定文案修改或删除。
    pub disallow_protected_change: bool,
    /// 禁止命名占位符类型契约漂移。
    pub disallow_placeholder_drift: bool,
    /// 禁止修改语种标签（`base_locale != target_locale`）。
    pub disallow_locale_change: bool,
    /// 禁止修改回退语种标签（`base_fallback_locale != target_fallback_locale`）。
    pub disallow_fallback_locale_change: bool,
    /// 禁止修改目录标识符（`base_catalog_id != target_catalog_id`）。
    pub disallow_catalog_id_change: bool,
    /// 允许的最大审计发现数（超过则失败，退出码 `118`）。
    pub max_findings: Option<usize>,
    /// 全局最大字符宽度审计上限（若任一目标文案或复数分支超过则失败，退出码 `118`）。
    pub max_char_width: Option<u32>,
    /// 输出格式。
    pub format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 相邻两版历史补丁之间的演进审计跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreAuditTransition {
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
pub struct I18nLocaleCatalogDeltaPatchStoreAuditReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 当前激活补丁摘要。
    pub active_summary: I18nLocaleCatalogDeltaPatchSummary,
    /// 有效历史快照数量。
    pub history_count: usize,
    /// 相邻版本演进记录。
    pub transitions: Vec<I18nLocaleCatalogDeltaPatchStoreAuditTransition>,
    /// 是否通过全部策略审计门禁。
    pub policy_gate_passed: bool,
    /// 策略审计违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStorePruneOptions {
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
    pub format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStorePruneReport {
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
// 文件名、校验与快照持久化辅助
// ============================================================================

/// 返回指定逻辑序号对应的标准历史快照文件名。
#[must_use]
pub fn i18n_locale_catalog_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史快照文件名中解析逻辑序号。
#[must_use]
pub fn parse_i18n_locale_catalog_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION)?;
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq >= 1)
}

/// 校验并规范化补丁唯一标识符。
pub fn validate_i18n_locale_catalog_delta_patch_id(raw: &str) -> Result<String, String> {
    if raw.len() < I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(format!(
            "invalid patch_id `{raw}`: length must be in {I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN}..={I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN}"
        ));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid patch_id `{raw}`: must start with lowercase ASCII letter or digit"
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(format!(
                "invalid patch_id `{raw}`: only lowercase ASCII letters, digits, '.', '_', '-' allowed"
            ));
        }
    }
    if raw.contains("..") {
        return Err(format!(
            "invalid patch_id `{raw}`: must not contain consecutive dots `..`"
        ));
    }
    Ok(raw.to_owned())
}

/// 校验文案目录标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_i18n_locale_catalog_id(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < CATALOG_ID_MIN_LEN || bytes.len() > CATALOG_ID_MAX_LEN {
        return Err(format!(
            "invalid catalog_id `{value}` in `{field}`: length must be within {CATALOG_ID_MIN_LEN}..={CATALOG_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid catalog_id `{value}` in `{field}`: must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid catalog_id `{value}` in `{field}`: contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

/// 校验本地化文案键 `message_key` 格式（长度 2..=128，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_i18n_locale_message_key(key: &str) -> Result<(), String> {
    let bytes = key.as_bytes();
    if bytes.len() < MESSAGE_KEY_MIN_LEN || bytes.len() > MESSAGE_KEY_MAX_LEN {
        return Err(format!(
            "invalid message_key `{key}`: length must be within {MESSAGE_KEY_MIN_LEN}..={MESSAGE_KEY_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid message_key `{key}`: must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid message_key `{key}`: contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    if key.contains("..") {
        return Err(format!(
            "invalid message_key `{key}`: must not contain consecutive dots `..`"
        ));
    }
    Ok(())
}

/// 将多语言文案目录增量补丁快照编码为确定性 LF 结尾 RON 文本。
pub fn to_canonical_i18n_locale_catalog_delta_patch_ron(
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::new();
    write_snapshot_ron(snapshot, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "encoded RON payload {} bytes exceeds max {}",
            out.len(),
            I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    Ok(out)
}

/// 从 RON 或 JSON 文本严格解析并校验多语言文案目录增量补丁快照（拒绝未知字段、浮点与双层 BLAKE3 篡改）。
pub fn parse_i18n_locale_catalog_delta_patch_snapshot_str(
    input: &str,
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, String> {
    if input.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "{context}: payload {} bytes exceeds max {}",
            input.len(),
            I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(input).map_err(|e| format!("{context}: {e}"))?;
        decode_snapshot_from_json(&parsed, context)?
    } else {
        let mut parser = RonParser::new(input, context);
        let value = parser.parse_value(0)?;
        parser.expect_eof()?;
        decode_snapshot_from_ron(&value, context)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

/// 将补丁快照以原子落盘方式写入指定存储目录（同时写入历史与激活快照，并保留原激活 `.bak`）。
pub fn save_i18n_locale_catalog_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(store_dir)
        .map_err(|e| format!("create store dir `{}`: {e}", store_dir.display()))?;
    fs::create_dir_all(&history_dir)
        .map_err(|e| format!("create history dir `{}`: {e}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine dir `{}`: {e}", quarantine_dir.display()))?;

    let canonical_ron = to_canonical_i18n_locale_catalog_delta_patch_ron(snapshot)?;
    let history_path = history_dir.join(i18n_locale_catalog_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    atomic_write_bytes(&history_path, canonical_ron.as_bytes())?;

    let active_path = store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let existing_bytes = fs::read(&active_path)
            .map_err(|e| format!("read existing active `{}`: {e}", active_path.display()))?;
        let backup_path = backup_path_for(&active_path);
        atomic_write_bytes(&backup_path, &existing_bytes)?;
    }
    atomic_write_bytes(&active_path, canonical_ron.as_bytes())?;
    Ok(active_path)
}

/// 计算两版多语言文案目录增量补丁快照的确定性结构化差异（`diff_blake3_hex` 与 `unbound-engine-persist` 逐字节一致）。
pub fn compute_i18n_locale_catalog_delta_patch_diff(
    from: &I18nLocaleCatalogDeltaPatchSnapshot,
    to: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<I18nLocaleCatalogDeltaPatchDiff, String> {
    from.validate()?;
    to.validate()?;

    let mut from_map: BTreeMap<&str, &I18nLocaleMessageDelta> = BTreeMap::new();
    for item in &from.message_deltas {
        from_map.insert(item.message_key.as_str(), item);
    }
    let mut to_map: BTreeMap<&str, &I18nLocaleMessageDelta> = BTreeMap::new();
    for item in &to.message_deltas {
        to_map.insert(item.message_key.as_str(), item);
    }

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut message_delta_changes = Vec::new();
    for key in all_keys {
        match (from_map.get(key), to_map.get(key)) {
            (None, Some(&to_item)) => {
                message_delta_changes.push(build_diff_entry(
                    key,
                    I18nLocaleCatalogDeltaPatchDiffChangeKind::Added,
                    None,
                    Some(to_item),
                ));
            }
            (Some(&from_item), None) => {
                message_delta_changes.push(build_diff_entry(
                    key,
                    I18nLocaleCatalogDeltaPatchDiffChangeKind::Removed,
                    Some(from_item),
                    None,
                ));
            }
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                message_delta_changes.push(build_diff_entry(
                    key,
                    I18nLocaleCatalogDeltaPatchDiffChangeKind::Modified,
                    Some(from_item),
                    Some(to_item),
                ));
            }
            _ => {}
        }
    }

    let base_catalog_changed = from.base_catalog_blake3_hex != to.base_catalog_blake3_hex
        || from.base_catalog_id != to.base_catalog_id;
    let target_catalog_changed = from.target_catalog_blake3_hex != to.target_catalog_blake3_hex
        || from.target_catalog_id != to.target_catalog_id;
    let locale_changed = from.base_locale != to.base_locale
        || from.target_locale != to.target_locale
        || from.base_fallback_locale != to.base_fallback_locale
        || from.target_fallback_locale != to.target_fallback_locale;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.write_bytes(&[
        u8::from(base_catalog_changed),
        u8::from(target_catalog_changed),
        u8::from(locale_changed),
        u8::from(audit_status_changed),
    ]);
    hash_usize(&mut hasher, message_delta_changes.len());
    for e in &message_delta_changes {
        hash_str(&mut hasher, &e.message_key);
        hasher.write_bytes(&[e.change.digest_tag()]);
        hasher.write_bytes(&[e
            .from_op
            .map_or(0, I18nLocaleCatalogDeltaOpKind::digest_tag)]);
        hasher.write_bytes(&[e.to_op.map_or(0, I18nLocaleCatalogDeltaOpKind::digest_tag)]);
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(I18nLocaleCatalogDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_catalog_changed,
        target_catalog_changed,
        locale_changed,
        audit_status_changed,
        message_delta_changes,
        diff_blake3_hex,
    })
}

fn build_diff_entry(
    key: &str,
    change: I18nLocaleCatalogDeltaPatchDiffChangeKind,
    from_item: Option<&I18nLocaleMessageDelta>,
    to_item: Option<&I18nLocaleMessageDelta>,
) -> I18nLocaleCatalogDeltaPatchDiffEntry {
    let from_effective = from_item.and_then(|d| d.target_entry.as_ref().or(d.base_entry.as_ref()));
    let to_effective = to_item.and_then(|d| d.target_entry.as_ref().or(d.base_entry.as_ref()));

    let plural_forms_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.plural_forms != b.plural_forms,
        (None, Some(b)) => !b.plural_forms.is_empty(),
        (Some(a), None) => !a.plural_forms.is_empty(),
        (None, None) => false,
    };

    let placeholders_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.placeholders != b.placeholders,
        (None, Some(b)) => !b.placeholders.is_empty(),
        (Some(a), None) => !a.placeholders.is_empty(),
        (None, None) => false,
    };

    let placeholder_type_drifted = to_item.is_some_and(|d| {
        matches!(
            (d.base_entry.as_ref(), d.target_entry.as_ref()),
            (Some(b), Some(t)) if first_placeholder_type_drift(b, t).is_some()
        )
    }) || match (from_effective, to_effective) {
        (Some(a), Some(b)) => first_placeholder_type_drift(a, b).is_some(),
        _ => false,
    };

    let protection_policy_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.status != b.status || a.protection_policy != b.protection_policy,
        (None, Some(b)) => b.is_protected(),
        (Some(a), None) => a.is_protected(),
        (None, None) => false,
    };

    let protected_message_touched = to_item.is_some_and(|d| match d.op {
        I18nLocaleCatalogDeltaOpKind::Modify => {
            matches!(
                (d.base_entry.as_ref(), d.target_entry.as_ref()),
                (Some(b), Some(t)) if requires_protected_mutation_approval(b, Some(t))
            )
        }
        I18nLocaleCatalogDeltaOpKind::Remove => {
            d.base_entry.as_ref().is_some_and(|b| b.is_protected())
        }
        I18nLocaleCatalogDeltaOpKind::Add => {
            d.target_entry.as_ref().is_some_and(|t| t.is_protected())
        }
    }) || from_item.is_some_and(|d| {
        d.base_entry.as_ref().is_some_and(|b| b.is_protected())
            || d.target_entry.as_ref().is_some_and(|t| t.is_protected())
    });

    I18nLocaleCatalogDeltaPatchDiffEntry {
        message_key: key.to_owned(),
        change,
        from_op: from_item.map(|d| d.op),
        to_op: to_item.map(|d| d.op),
        plural_forms_changed,
        placeholders_changed,
        placeholder_type_drifted,
        protection_policy_changed,
        protected_message_touched,
    }
}

// ============================================================================
// 五项核心离线 CLI 操作实现
// ============================================================================

/// 执行 `inspect` 离线检视操作。
pub fn inspect_i18n_locale_catalog_delta_patch_store_cli(
    options: &I18nLocaleCatalogDeltaPatchStoreInspectOptions,
) -> Result<(I18nLocaleCatalogDeltaPatchStoreInspectReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_present = active_path.is_file();
    let backup_present = backup_path_for(&active_path).is_file();

    let (active_valid, active_summary, active_error) = if active_present {
        match read_and_validate_snapshot(&active_path) {
            Ok(snap) => (true, Some(snap.summary()), None),
            Err(err) => (false, None, Some(err)),
        }
    } else {
        (false, None, None)
    };

    let history_dir = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;

    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file_name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let filename_seq = parse_i18n_locale_catalog_delta_patch_history_sequence(file_name);
        match read_and_validate_snapshot(&path) {
            Ok(snap) => {
                if let Some(expected_seq) = filename_seq
                    && snap.snapshot_seq != expected_seq
                {
                    corrupted_history_count += 1;
                    history_items.push(I18nLocaleCatalogDeltaPatchStoreHistoryItem {
                        file_name: file_name.to_owned(),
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
                    history_items.push(I18nLocaleCatalogDeltaPatchStoreHistoryItem {
                        file_name: file_name.to_owned(),
                        filename_seq,
                        valid: true,
                        summary: Some(snap.summary()),
                        error: None,
                    });
                }
            }
            Err(err) => {
                corrupted_history_count += 1;
                history_items.push(I18nLocaleCatalogDeltaPatchStoreHistoryItem {
                    file_name: file_name.to_owned(),
                    filename_seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;

    let integrity_status = if (active_present && !active_valid) || corrupted_history_count > 0 {
        I18nLocaleCatalogDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && valid_history_count == 0 {
        I18nLocaleCatalogDeltaPatchStoreIntegrityStatus::Empty
    } else {
        I18nLocaleCatalogDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = I18nLocaleCatalogDeltaPatchStoreInspectReport {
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
    Ok((report, rendered))
}

/// 执行 `verify` 逐文件离线完整性校验操作。
pub fn verify_i18n_locale_catalog_delta_patch_store_cli(
    options: &I18nLocaleCatalogDeltaPatchStoreVerifyOptions,
) -> Result<(I18nLocaleCatalogDeltaPatchStoreVerifyReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let mut checks = Vec::new();
    let mut sequence_consistency_violations = Vec::new();

    if let Some(target_seq) = options.target_seq {
        if target_seq == 0 {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_SEQ",
                "target `--seq` must be >= 1",
                options.format,
            ));
        }
        let history_name = i18n_locale_catalog_delta_patch_history_file_name(target_seq);
        let history_path = options
            .store_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(&history_name);
        if !history_path.is_file() {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
                &format!(
                    "history snapshot sequence {target_seq} not found in `{store_dir_display}`"
                ),
                options.format,
            ));
        }
        let rel = format!("{I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME}/{history_name}");
        checks.push(check_snapshot_file(
            "history",
            &rel,
            &history_path,
            Some(target_seq),
        ));
    } else {
        let active_path = options
            .store_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
        let mut active_seq: Option<u64> = None;
        if active_path.is_file() {
            let check = check_snapshot_file(
                "active",
                I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME,
                &active_path,
                None,
            );
            active_seq = check.snapshot_seq;
            checks.push(check);
        }
        let backup_path = backup_path_for(&active_path);
        if backup_path.is_file() {
            let bak_rel = format!(
                "{I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX}"
            );
            checks.push(check_snapshot_file("backup", &bak_rel, &backup_path, None));
        }
        let history_dir = options
            .store_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME);
        let mut seen_history_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut max_history_seq: u64 = 0;
        for path in list_sorted_files(&history_dir).map_err(|e| {
            make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
                &e,
                options.format,
            )
        })? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION) {
                continue;
            }
            let expected_seq = parse_i18n_locale_catalog_delta_patch_history_sequence(name);
            let rel = format!("{I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
            let check = check_snapshot_file("history", &rel, &path, expected_seq);
            if check.valid
                && let Some(seq) = check.snapshot_seq
            {
                if !seen_history_seqs.insert(seq) {
                    sequence_consistency_violations.push(format!(
                        "duplicate history snapshot sequence {seq} detected in `{rel}`"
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
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })?;
    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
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

    let mut report = I18nLocaleCatalogDeltaPatchStoreVerifyReport {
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
        return Err(HubError::I18nLocaleCatalogDeltaPatchStoreVerifyFailed {
            code: "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `diff` 两版补丁差异对比与可选策略门禁。
pub fn diff_i18n_locale_catalog_delta_patch_store_cli(
    options: &I18nLocaleCatalogDeltaPatchStoreDiffOptions,
) -> Result<(I18nLocaleCatalogDeltaPatchStoreDiffReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let from_snap = load_sequence_snapshot(&options.store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_snapshot(&options.store_dir, options.to_seq, options.format)?;

    let diff = compute_i18n_locale_catalog_delta_patch_diff(&from_snap, &to_snap).map_err(|e| {
        make_verify_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED",
            &e,
            options.format,
        )
    })?;

    let changed = !diff.is_empty();
    let removed_change_count = diff
        .message_delta_changes
        .iter()
        .filter(|e| {
            e.change == I18nLocaleCatalogDeltaPatchDiffChangeKind::Removed
                || e.to_op == Some(I18nLocaleCatalogDeltaOpKind::Remove)
        })
        .count();
    let protected_change_count = diff
        .message_delta_changes
        .iter()
        .filter(|e| e.protected_message_touched || e.protection_policy_changed)
        .count();
    let placeholder_drift_count = diff
        .message_delta_changes
        .iter()
        .filter(|e| e.placeholder_type_drifted)
        .count();
    let from_audit_status = from_snap.preflight_audit.status;
    let to_audit_status = to_snap.preflight_audit.status;
    let audit_regressed = to_audit_status > from_audit_status;

    let mut gate_violations = Vec::new();
    if options.fail_on_change && changed {
        gate_violations.push(format!(
            "diff detected {} message delta change(s) between seq {} and seq {}",
            diff.total_change_count(),
            options.from_seq,
            options.to_seq
        ));
    }
    if options.fail_on_removed && removed_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {removed_change_count} removed message delta change(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_protected_change && protected_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {protected_change_count} protected/locked message change(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_placeholder_drift && placeholder_drift_count > 0 {
        gate_violations.push(format!(
            "diff detected {placeholder_drift_count} placeholder type drift(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_audit_regression && audit_regressed {
        gate_violations.push(format!(
            "preflight audit status regressed from {} to {}",
            from_audit_status.as_str(),
            to_audit_status.as_str()
        ));
    }
    if options.fail_on_blocked && to_audit_status == I18nLocaleCatalogDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "target snapshot seq {} has Blocked preflight audit status",
            options.to_seq
        ));
    }

    let gate_passed = gate_violations.is_empty();
    let mut report = I18nLocaleCatalogDeltaPatchStoreDiffReport {
        store_dir: store_dir_display,
        diff,
        changed,
        removed_change_count,
        protected_change_count,
        placeholder_drift_count,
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
        return Err(HubError::I18nLocaleCatalogDeltaPatchStoreAuditViolation {
            code: "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `audit` 离线合规门禁审计操作。
pub fn audit_i18n_locale_catalog_delta_patch_store_cli(
    options: &I18nLocaleCatalogDeltaPatchStoreAuditOptions,
) -> Result<(I18nLocaleCatalogDeltaPatchStoreAuditReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    if !active_path.is_file() {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_EMPTY",
            &format!("no active snapshot found in `{store_dir_display}`"),
            options.format,
        ));
    }
    let active_snap = read_and_validate_snapshot(&active_path).map_err(|e| {
        make_verify_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CORRUPTED",
            &e,
            options.format,
        )
    })?;

    let history_dir = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_snaps: Vec<I18nLocaleCatalogDeltaPatchSnapshot> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let snap = read_and_validate_snapshot(&path).map_err(|e| {
            make_verify_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                options.format,
            )
        })?;
        history_snaps.push(snap);
    }
    history_snaps.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in history_snaps.windows(2) {
        let diff =
            compute_i18n_locale_catalog_delta_patch_diff(&pair[0], &pair[1]).map_err(|e| {
                make_verify_error(
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED",
                    &e,
                    options.format,
                )
            })?;
        transitions.push(I18nLocaleCatalogDeltaPatchStoreAuditTransition {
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
    if options.require_clean && active_status != I18nLocaleCatalogDeltaAuditStatus::Clean {
        gate_violations.push(format!(
            "active snapshot seq {} audit status is {} (required Clean)",
            active_snap.snapshot_seq,
            active_status.as_str()
        ));
    }
    if options.fail_on_blocked && active_status == I18nLocaleCatalogDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) is Blocked with {} finding(s)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_snap.preflight_audit.findings.len()
        ));
    }
    if options.fail_on_warnings && active_status >= I18nLocaleCatalogDeltaAuditStatus::Warning {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) has audit status {} (>= Warning)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_status.as_str()
        ));
    }
    if options.disallow_protected_change
        && (active_snap.stats.locked_messages_modified > 0
            || active_snap.stats.locked_messages_removed > 0)
    {
        gate_violations.push(format!(
            "active snapshot seq {} touches protected/locked messages (modified={}, removed={}) while --disallow-protected-change is set",
            active_snap.snapshot_seq,
            active_snap.stats.locked_messages_modified,
            active_snap.stats.locked_messages_removed
        ));
    }
    if options.disallow_placeholder_drift && active_snap.stats.placeholder_type_drifts > 0 {
        gate_violations.push(format!(
            "active snapshot seq {} contains {} placeholder type drift(s) while --disallow-placeholder-drift is set",
            active_snap.snapshot_seq, active_snap.stats.placeholder_type_drifts
        ));
    }
    if options.disallow_locale_change && active_snap.stats.locale_changed {
        gate_violations.push(format!(
            "active snapshot changes locale from `{}` to `{}` while --disallow-locale-change is set",
            active_snap.base_locale, active_snap.target_locale
        ));
    }
    if options.disallow_fallback_locale_change && active_snap.stats.fallback_locale_changed {
        gate_violations.push(format!(
            "active snapshot changes fallback_locale from `{}` to `{}` while --disallow-fallback-locale-change is set",
            active_snap.base_fallback_locale, active_snap.target_fallback_locale
        ));
    }
    if options.disallow_catalog_id_change && active_snap.stats.catalog_id_changed {
        gate_violations.push(format!(
            "active snapshot changes catalog_id from `{}` to `{}` while --disallow-catalog-id-change is set",
            active_snap.base_catalog_id, active_snap.target_catalog_id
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
    if let Some(max_width) = options.max_char_width {
        for delta in &active_snap.message_deltas {
            if let Some(target) = delta.target_entry.as_ref() {
                let actual_width = target.max_actual_char_width();
                if actual_width > max_width {
                    gate_violations.push(format!(
                        "message `{}` max char width {actual_width} exceeds --max-char-width {max_width}",
                        delta.message_key
                    ));
                }
            }
        }
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = I18nLocaleCatalogDeltaPatchStoreAuditReport {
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
        return Err(HubError::I18nLocaleCatalogDeltaPatchStoreAuditViolation {
            code: "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `prune` 安全修剪操作（始终保护当前激活快照序号，支持 `--dry-run`）。
pub fn prune_i18n_locale_catalog_delta_patch_store_cli(
    options: &I18nLocaleCatalogDeltaPatchStorePruneOptions,
) -> Result<(I18nLocaleCatalogDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-history` must be within 1..={I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT} (got {})",
                options.max_history
            ),
            options.format,
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-quarantine` must be within 1..={I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT} (got {})",
                options.max_quarantine
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.is_file() {
        read_and_validate_snapshot(&active_path)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let history_dir = options
        .store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_entries: Vec<(u64, String, PathBuf)> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
            &e,
            options.format,
        )
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let seq = parse_i18n_locale_catalog_delta_patch_history_sequence(name)
            .or_else(|| {
                read_and_validate_snapshot(&path)
                    .ok()
                    .map(|s| s.snapshot_seq)
            })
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
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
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
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_paths = list_sorted_files(&quarantine_dir).map_err(|e| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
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
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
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
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
                &e,
                options.format,
            )
        })?;
        for (rel, path) in tmp_entries {
            if !options.dry_run {
                fs::remove_file(&path).map_err(|e| {
                    make_io_or_format_error(
                        "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO",
                        &format!("remove residual temp file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = I18nLocaleCatalogDeltaPatchStorePruneReport {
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

/// 返回 `i18n-locale-catalog-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn i18n_locale_catalog_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub i18n-locale-catalog-delta-patch-store - offline verification, diff, audit, and prune CLI for i18n locale catalog delta patch stores (Spec #297)",
        "",
        "Usage:",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store diff (<store_dir> | --store <store_dir>) (--from <seq> | --from-seq <seq>) (--to <seq> | --to-seq <seq>) [--fail-on-change] [--fail-on-removed] [--fail-on-protected-change] [--fail-on-placeholder-drift] [--fail-on-audit-regression] [--fail-on-blocked] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-clean] [--fail-on-blocked] [--fail-on-warnings] [--disallow-protected-change] [--disallow-placeholder-drift] [--disallow-locale-change] [--disallow-fallback-locale-change] [--disallow-catalog-id-change] [--max-findings <usize>] [--max-char-width <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-locale-catalog-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "Exit codes:",
        "  0   - Success (all checks and policy gates passed)",
        "  117 - Verification failure (corrupted/tampered snapshot, unknown field, dual-layer BLAKE3 mismatch, or strict residual files)",
        "  118 - Audit violation (compliance policy gate or diff gate failure)",
        "  119 - I/O, missing store/sequence, invalid config, or format error",
    ]
    .join("\n")
}

/// 分发 `unbound-engine-hub i18n-locale-catalog-delta-patch-store` 子命令参数。
pub fn run_i18n_locale_catalog_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    };
    match action.as_str() {
        "help" | "--help" | "-h" => Ok(i18n_locale_catalog_delta_patch_store_usage_text()),
        "inspect" => run_inspect_args(rest),
        "verify" => run_verify_args(rest),
        "diff" => run_diff_args(rest),
        "audit" => run_audit_args(rest),
        "prune" => run_prune_args(rest),
        other => Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` for `i18n-locale-catalog-delta-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
            detect_requested_format(rest),
        )),
    }
}

fn detect_requested_format(args: &[String]) -> I18nLocaleCatalogDeltaPatchStoreOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json;
        }
        if arg == "--ron" {
            return I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1)
            && let Ok(fmt) = I18nLocaleCatalogDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = I18nLocaleCatalogDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    let err_fmt = *format;
    if arg == "--store" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_FORMAT",
                "missing value for `--format` (expected `text`, `json`, or `ron`)",
                err_fmt,
            ));
        };
        *format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--format=") {
        *format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--json" {
        *format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--ron" {
        *format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--out" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_MISSING_STORE",
            &format!("missing `<store_dir>` or `--store <store_dir>` for `{action}`"),
            format,
        )
    })
}

fn run_inspect_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text;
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
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `inspect`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "inspect", format)?;
    let (_, rendered) = inspect_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreInspectOptions {
            store_dir,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_verify_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text;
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
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `verify`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "verify", format)?;
    let (_, rendered) = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_diff_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_protected_change = false;
    let mut fail_on_placeholder_drift = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--from" || arg == "--from-seq" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                    &format!("missing value for `{arg}`"),
                    detect_requested_format(args),
                ));
            };
            from_seq = Some(parse_u64_flag(arg, val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--from=")
            .or_else(|| arg.strip_prefix("--from-seq="))
        {
            from_seq = Some(parse_u64_flag(
                "--from",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if arg == "--to" || arg == "--to-seq" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                    &format!("missing value for `{arg}`"),
                    detect_requested_format(args),
                ));
            };
            to_seq = Some(parse_u64_flag(arg, val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--to=")
            .or_else(|| arg.strip_prefix("--to-seq="))
        {
            to_seq = Some(parse_u64_flag("--to", val, detect_requested_format(args))?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-removed" {
            fail_on_removed = true;
            idx += 1;
        } else if arg == "--fail-on-protected-change" {
            fail_on_protected_change = true;
            idx += 1;
        } else if arg == "--fail-on-placeholder-drift" {
            fail_on_placeholder_drift = true;
            idx += 1;
        } else if arg == "--fail-on-audit-regression" {
            fail_on_audit_regression = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `diff`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "diff", format)?;
    let Some(from_seq) = from_seq else {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--from <seq>` / `--from-seq <seq>` for `diff`",
            format,
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--to <seq>` / `--to-seq <seq>` for `diff`",
            format,
        ));
    };
    let (_, rendered) = diff_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_removed,
            fail_on_protected_change,
            fail_on_placeholder_drift,
            fail_on_audit_regression,
            fail_on_blocked,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_audit_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut require_clean = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut disallow_protected_change = false;
    let mut disallow_placeholder_drift = false;
    let mut disallow_locale_change = false;
    let mut disallow_fallback_locale_change = false;
    let mut disallow_catalog_id_change = false;
    let mut max_findings: Option<usize> = None;
    let mut max_char_width: Option<u32> = None;
    let mut format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text;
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
        } else if arg == "--disallow-protected-change" {
            disallow_protected_change = true;
            idx += 1;
        } else if arg == "--disallow-placeholder-drift" {
            disallow_placeholder_drift = true;
            idx += 1;
        } else if arg == "--disallow-locale-change" {
            disallow_locale_change = true;
            idx += 1;
        } else if arg == "--disallow-fallback-locale-change" {
            disallow_fallback_locale_change = true;
            idx += 1;
        } else if arg == "--disallow-catalog-id-change" {
            disallow_catalog_id_change = true;
            idx += 1;
        } else if arg == "--max-findings" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
        } else if arg == "--max-char-width" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--max-char-width`",
                    detect_requested_format(args),
                ));
            };
            max_char_width = Some(parse_u32_flag(
                "--max-char-width",
                val,
                detect_requested_format(args),
            )?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--max-char-width=") {
            max_char_width = Some(parse_u32_flag(
                "--max-char-width",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `audit`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "audit", format)?;
    let (_, rendered) = audit_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreAuditOptions {
            store_dir,
            require_clean,
            fail_on_blocked,
            fail_on_warnings,
            disallow_protected_change,
            disallow_placeholder_drift,
            disallow_locale_change,
            disallow_fallback_locale_change,
            disallow_catalog_id_change,
            max_findings,
            max_char_width,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_prune_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(i18n_locale_catalog_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text;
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
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
                    "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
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
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `prune`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "prune", format)?;
    let (_, rendered) = prune_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStorePruneOptions {
            store_dir,
            max_history,
            max_quarantine,
            clean_tmp,
            dry_run,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn parse_u32_flag(
    flag: &str,
    raw: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<u32, HubError> {
    let val = raw.parse::<u32>().map_err(|_| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid u32 value `{raw}` for `{flag}`"),
            format,
        )
    })?;
    if val == 0 {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("value for `{flag}` must be >= 1"),
            format,
        ));
    }
    Ok(val)
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid u64 value `{raw}` for `{flag}`"),
            format,
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid usize value `{raw}` for `{flag}`"),
            format,
        )
    })
}

// ============================================================================
// 内部校验、占位符解析、哈希与文件系统辅助
// ============================================================================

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

fn normalize_locale(field: &str, raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).map_err(|_| format!("invalid BCP-47 locale `{raw}` in `{field}`"))
}

fn validate_canonical_locale(field: &str, raw: &str) -> Result<(), String> {
    let normalized = normalize_locale(field, raw)?;
    if normalized != raw {
        return Err(format!(
            "invalid locale `{raw}` in `{field}`: expected canonical BCP-47 locale `{normalized}`"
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

fn is_valid_placeholder_contract_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > PLACEHOLDER_NAME_MAX_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn extract_named_placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err(format!("nested `{{` in placeholder at byte {end}"));
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err(format!("unclosed `{{` at byte {i}"));
                }
                let name = std::str::from_utf8(&bytes[start..end])
                    .map_err(|_| String::from("invalid UTF-8 inside placeholder"))?;
                if !is_valid_placeholder_contract_name(name) {
                    return Err(format!("invalid placeholder name `{{{name}}}`"));
                }
                found.insert(name.to_owned());
                i = end + 1;
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    i += 2;
                    continue;
                }
                return Err(format!("unmatched `}}` at byte {i}"));
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(found)
}

fn validate_message_text_form(
    message_key: &str,
    form: &str,
    text: &str,
    declared_placeholders: &BTreeMap<String, I18nLocalePlaceholderType>,
    max_char_width: Option<u32>,
) -> Result<(), String> {
    if text.is_empty()
        || text.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(format!(
            "invalid locale message `{message_key}`: {form} text must be trimmed, non-empty, <= {I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN} bytes, and contain no control characters"
        ));
    }

    if let Some(max_width) = max_char_width {
        let actual_width = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
        if actual_width > max_width {
            return Err(format!(
                "message `{message_key}` ({form}) width {actual_width} exceeds max_char_width budget {max_width}"
            ));
        }
    }

    let extracted = extract_named_placeholders(text)
        .map_err(|reason| format!("malformed placeholder in `{message_key}` ({form}): {reason}"))?;

    for declared in declared_placeholders.keys() {
        if !extracted.contains(declared) {
            return Err(format!(
                "message `{message_key}` ({form}) is missing declared placeholder `{{{declared}}}`"
            ));
        }
    }
    for found in &extracted {
        if !declared_placeholders.contains_key(found) {
            return Err(format!(
                "message `{message_key}` ({form}) contains undeclared placeholder `{{{found}}}`"
            ));
        }
    }
    Ok(())
}

fn requires_protected_mutation_approval(
    base: &I18nLocaleMessageRecord,
    target: Option<&I18nLocaleMessageRecord>,
) -> bool {
    if !base.is_protected() {
        return false;
    }
    let Some(next) = target else {
        return true;
    };
    if base.status.is_locked()
        || base.protection_policy == I18nLocaleMessageProtectionPolicy::Immutable
    {
        return base != next;
    }
    match base.protection_policy {
        I18nLocaleMessageProtectionPolicy::Standard => false,
        I18nLocaleMessageProtectionPolicy::LockContent => {
            base.default_text != next.default_text
                || base.plural_forms != next.plural_forms
                || (next.protection_policy != I18nLocaleMessageProtectionPolicy::LockContent
                    && next.protection_policy != I18nLocaleMessageProtectionPolicy::Immutable)
        }
        I18nLocaleMessageProtectionPolicy::LockContract => {
            base.placeholders != next.placeholders
                || base.max_char_width != next.max_char_width
                || (next.protection_policy != I18nLocaleMessageProtectionPolicy::LockContract
                    && next.protection_policy != I18nLocaleMessageProtectionPolicy::Immutable)
        }
        I18nLocaleMessageProtectionPolicy::Immutable => base != next,
    }
}

fn first_placeholder_type_drift(
    base: &I18nLocaleMessageRecord,
    target: &I18nLocaleMessageRecord,
) -> Option<(String, I18nLocalePlaceholderType, I18nLocalePlaceholderType)> {
    for (name, &base_ty) in &base.placeholders {
        if let Some(&target_ty) = target.placeholders.get(name)
            && base_ty != target_ty
        {
            return Some((name.clone(), base_ty, target_ty));
        }
    }
    None
}

fn ensure_unique_sorted_message_deltas(deltas: &[I18nLocaleMessageDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].message_key.cmp(&pair[1].message_key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!(
                    "duplicate message delta key `{}`",
                    pair[1].message_key
                ));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "message deltas are not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].message_key, pair[1].message_key
                ));
            }
        }
    }
    Ok(())
}

fn collect_deterministic_audit_findings(
    message_deltas: &[I18nLocaleMessageDelta],
    findings: &mut Vec<I18nLocaleCatalogDeltaAuditFinding>,
) {
    for d in message_deltas {
        match d.op {
            I18nLocaleCatalogDeltaOpKind::Modify => {
                if let (Some(base), Some(target)) = (d.base_entry.as_ref(), d.target_entry.as_ref())
                {
                    if requires_protected_mutation_approval(base, Some(target)) {
                        findings.push(I18nLocaleCatalogDeltaAuditFinding {
                            code: String::from("PROTECTED_MESSAGE_MUTATION_REQUIRES_APPROVAL"),
                            severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                            target_key: d.message_key.clone(),
                            detail: format!(
                                "modifying protected message `{}` (status={}, policy={}) requires approval",
                                d.message_key,
                                base.status.as_str(),
                                base.protection_policy.as_str()
                            ),
                        });
                    }
                    if let Some((ph, base_ty, target_ty)) =
                        first_placeholder_type_drift(base, target)
                    {
                        findings.push(I18nLocaleCatalogDeltaAuditFinding {
                            code: String::from("PLACEHOLDER_TYPE_DRIFT_REQUIRES_APPROVAL"),
                            severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                            target_key: d.message_key.clone(),
                            detail: format!(
                                "placeholder `{{{ph}}}` type drifted from {} to {}",
                                base_ty.as_str(),
                                target_ty.as_str()
                            ),
                        });
                    }
                }
            }
            I18nLocaleCatalogDeltaOpKind::Remove => {
                if let Some(base) = d.base_entry.as_ref()
                    && base.is_protected()
                {
                    findings.push(I18nLocaleCatalogDeltaAuditFinding {
                        code: String::from("PROTECTED_MESSAGE_REMOVAL_REQUIRES_APPROVAL"),
                        severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                        target_key: d.message_key.clone(),
                        detail: format!(
                            "removing protected message `{}` (status={}, policy={}) requires approval",
                            d.message_key,
                            base.status.as_str(),
                            base.protection_policy.as_str()
                        ),
                    });
                }
            }
            I18nLocaleCatalogDeltaOpKind::Add => {}
        }
    }
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds max {MAX_TAG_COUNT}",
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
            "metadata count {} exceeds max {MAX_METADATA_COUNT}",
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

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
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

fn hash_message_record(hasher: &mut Blake3Hasher, r: &I18nLocaleMessageRecord) {
    hash_str(hasher, &r.message_key);
    hash_str(hasher, &r.default_text);
    hash_usize(hasher, r.plural_forms.len());
    for (cat, text) in &r.plural_forms {
        hasher.write_bytes(&[cat.digest_tag()]);
        hash_str(hasher, text);
    }
    hash_usize(hasher, r.placeholders.len());
    for (name, ty) in &r.placeholders {
        hash_str(hasher, name);
        hasher.write_bytes(&[ty.digest_tag()]);
    }
    match r.max_char_width {
        None => {
            hasher.write_bytes(&[0]);
        }
        Some(w) => {
            hasher.write_bytes(&[1]);
            hash_u32(hasher, w);
        }
    }
    hasher.write_bytes(&[r.status.digest_tag(), r.protection_policy.digest_tag()]);
    hash_str(hasher, &r.notes);
}

fn hash_opt_message_record(hasher: &mut Blake3Hasher, entry: Option<&I18nLocaleMessageRecord>) {
    match entry {
        None => {
            hasher.write_bytes(&[0]);
        }
        Some(r) => {
            hasher.write_bytes(&[1]);
            hash_message_record(hasher, r);
        }
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, s: &I18nLocaleCatalogDeltaPatchStats) {
    hash_u64(hasher, s.messages_added);
    hash_u64(hasher, s.messages_modified);
    hash_u64(hasher, s.messages_removed);
    hash_u64(hasher, s.locked_messages_modified);
    hash_u64(hasher, s.locked_messages_removed);
    hash_u64(hasher, s.placeholder_type_drifts);
    hasher.write_bytes(&[
        u8::from(s.catalog_id_changed),
        u8::from(s.locale_changed),
        u8::from(s.fallback_locale_changed),
    ]);
    hash_u64(hasher, s.base_total_plural_forms);
    hash_u64(hasher, s.target_total_plural_forms);
    hash_i64(hasher, s.net_plural_forms_delta);
}

fn hash_audit(hasher: &mut Blake3Hasher, audit: &I18nLocaleCatalogDeltaPreflightAudit) {
    hasher.write_bytes(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.write_bytes(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.is_dir() {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_NOT_FOUND",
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
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in
        fs::read_dir(dir).map_err(|e| format!("read directory `{}`: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("read dir entry in `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn list_quarantine_file_names(store_dir: &Path) -> Result<Vec<String>, String> {
    let qdir = store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut names = Vec::new();
    for path in list_sorted_files(&qdir)? {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn list_leftover_tmp_entries(store_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let dirs = [
        ("", store_dir.to_path_buf()),
        (
            I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME,
            store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME),
        ),
        (
            I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME,
            store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME),
        ),
    ];
    let mut out = Vec::new();
    for (prefix, dir) in dirs {
        for path in list_sorted_files(&dir)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX) {
                let rel = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                out.push((rel, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn list_leftover_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_leftover_tmp_entries(store_dir)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect())
}

fn read_and_validate_snapshot(path: &Path) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read snapshot `{}`: {e}", path.display()))?;
    if bytes.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "snapshot `{}` size {} exceeds max {}",
            path.display(),
            bytes.len(),
            I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("invalid UTF-8 in `{}`: {e}", path.display()))?;
    parse_i18n_locale_catalog_delta_patch_snapshot_str(text, &normalize_display_path(path))
}

fn load_sequence_snapshot(
    store_dir: &Path,
    seq: u64,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, HubError> {
    if seq == 0 {
        return Err(make_io_or_format_error(
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_INVALID_SEQ",
            "snapshot sequence must be >= 1",
            format,
        ));
    }
    let history_path = store_dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_locale_catalog_delta_patch_history_file_name(seq));
    if history_path.is_file() {
        let snap = read_and_validate_snapshot(&history_path).map_err(|e| {
            make_verify_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                format,
            )
        })?;
        if snap.snapshot_seq != seq {
            return Err(make_verify_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_SEQ_MISMATCH",
                &format!(
                    "history file `{}` has snapshot_seq {}, expected {seq}",
                    normalize_display_path(&history_path),
                    snap.snapshot_seq
                ),
                format,
            ));
        }
        return Ok(snap);
    }
    let active_path = store_dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let snap = read_and_validate_snapshot(&active_path).map_err(|e| {
            make_verify_error(
                "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                format,
            )
        })?;
        if snap.snapshot_seq == seq {
            return Ok(snap);
        }
    }
    Err(make_io_or_format_error(
        "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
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
) -> I18nLocaleCatalogDeltaPatchStoreFileCheck {
    match read_and_validate_snapshot(path) {
        Ok(snap) => {
            if let Some(exp) = expected_seq
                && snap.snapshot_seq != exp
            {
                return I18nLocaleCatalogDeltaPatchStoreFileCheck {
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
            I18nLocaleCatalogDeltaPatchStoreFileCheck {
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
        Err(err) => I18nLocaleCatalogDeltaPatchStoreFileCheck {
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
        ".{file_name}.{pid}.{seq}{I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX}"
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
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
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
            "I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            format,
        )
    })
}

fn make_verify_error(
    code: &'static str,
    message: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::I18nLocaleCatalogDeltaPatchStoreVerifyFailed {
        code,
        report: render_error_payload(
            code,
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
            message,
            format,
        ),
    }
}

fn make_io_or_format_error(
    code: &'static str,
    message: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::I18nLocaleCatalogDeltaPatchStoreIoOrFormatError {
        code,
        report: render_error_payload(
            code,
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            message,
            format,
        ),
    }
}

fn render_error_payload(
    code: &str,
    exit_code: u8,
    message: &str,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "command",
                JsonValue::string("i18n-locale-catalog-delta-patch-store"),
            ),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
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

fn compute_inspect_report_digest(r: &I18nLocaleCatalogDeltaPatchStoreInspectReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, &r.store_dir);
    hash_str(&mut h, r.integrity_status.as_str());
    h.write_bytes(&[
        u8::from(r.active_present),
        u8::from(r.active_valid),
        u8::from(r.backup_present),
    ]);
    if let Some(s) = &r.active_summary {
        hash_summary(&mut h, s);
    }
    hash_usize(&mut h, r.valid_history_count);
    hash_usize(&mut h, r.corrupted_history_count);
    for item in &r.history_items {
        hash_str(&mut h, &item.file_name);
        h.write_bytes(&[u8::from(item.valid)]);
        if let Some(s) = &item.summary {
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

fn compute_verify_report_digest(r: &I18nLocaleCatalogDeltaPatchStoreVerifyReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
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
        hash_str(&mut h, c.content_blake3_hex.as_deref().unwrap_or(""));
    }
    for v in &r.strict_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(r: &I18nLocaleCatalogDeltaPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &r.store_dir);
    hash_str(&mut h, &r.diff.diff_blake3_hex);
    h.write_bytes(&[
        u8::from(r.changed),
        u8::from(r.audit_regressed),
        u8::from(r.gate_passed),
    ]);
    hash_usize(&mut h, r.removed_change_count);
    hash_usize(&mut h, r.protected_change_count);
    hash_usize(&mut h, r.placeholder_drift_count);
    for v in &r.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(r: &I18nLocaleCatalogDeltaPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_str(&mut h, &r.store_dir);
    hash_summary(&mut h, &r.active_summary);
    hash_usize(&mut h, r.history_count);
    h.write_bytes(&[u8::from(r.policy_gate_passed)]);
    for tr in &r.transitions {
        hash_u64(&mut h, tr.from_seq);
        hash_u64(&mut h, tr.to_seq);
        hash_str(&mut h, &tr.diff_blake3_hex);
    }
    for v in &r.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(r: &I18nLocaleCatalogDeltaPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_LOCALE_CATALOG_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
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
    hash_to_hex(&h.finalize())
}

fn hash_summary(h: &mut Blake3Hasher, s: &I18nLocaleCatalogDeltaPatchSummary) {
    hash_u64(h, s.snapshot_seq);
    hash_u64(h, s.logical_patch_version);
    hash_str(h, &s.patch_id);
    hash_str(h, &s.base_catalog_id);
    hash_str(h, &s.target_catalog_id);
    hash_str(h, &s.base_locale);
    hash_str(h, &s.target_locale);
    hash_str(h, &s.payload_blake3_hex);
    hash_str(h, &s.content_blake3_hex);
}

// ============================================================================
// 确定性报告渲染（Text / JSON / RON）
// ============================================================================

fn summary_to_json(s: &I18nLocaleCatalogDeltaPatchSummary) -> JsonValue {
    JsonValue::object([
        ("audit_status", JsonValue::string(s.audit_status.as_str())),
        (
            "base_catalog_blake3_hex",
            JsonValue::string(&s.base_catalog_blake3_hex),
        ),
        ("base_catalog_id", JsonValue::string(&s.base_catalog_id)),
        (
            "base_fallback_locale",
            JsonValue::string(&s.base_fallback_locale),
        ),
        ("base_locale", JsonValue::string(&s.base_locale)),
        (
            "content_blake3_hex",
            JsonValue::string(&s.content_blake3_hex),
        ),
        ("findings_count", JsonValue::U64(s.findings_count as u64)),
        (
            "locked_messages_modified",
            JsonValue::U64(s.locked_messages_modified),
        ),
        (
            "locked_messages_removed",
            JsonValue::U64(s.locked_messages_removed),
        ),
        (
            "logical_patch_version",
            JsonValue::U64(s.logical_patch_version),
        ),
        ("messages_added", JsonValue::U64(s.messages_added)),
        ("messages_modified", JsonValue::U64(s.messages_modified)),
        ("messages_removed", JsonValue::U64(s.messages_removed)),
        ("patch_id", JsonValue::string(&s.patch_id)),
        (
            "payload_blake3_hex",
            JsonValue::string(&s.payload_blake3_hex),
        ),
        (
            "placeholder_type_drifts",
            JsonValue::U64(s.placeholder_type_drifts),
        ),
        ("snapshot_seq", JsonValue::U64(s.snapshot_seq)),
        (
            "target_catalog_blake3_hex",
            JsonValue::string(&s.target_catalog_blake3_hex),
        ),
        ("target_catalog_id", JsonValue::string(&s.target_catalog_id)),
        (
            "target_fallback_locale",
            JsonValue::string(&s.target_fallback_locale),
        ),
        ("target_locale", JsonValue::string(&s.target_locale)),
        ("total_deltas", JsonValue::U64(s.total_deltas)),
    ])
}

fn write_summary_ron(out: &mut String, s: &I18nLocaleCatalogDeltaPatchSummary) {
    out.push('(');
    let _ = write!(
        out,
        "snapshot_seq: {}, logical_patch_version: {}, patch_id: ",
        s.snapshot_seq, s.logical_patch_version
    );
    write_ron_str(out, &s.patch_id);
    out.push_str(", base_catalog_id: ");
    write_ron_str(out, &s.base_catalog_id);
    out.push_str(", target_catalog_id: ");
    write_ron_str(out, &s.target_catalog_id);
    out.push_str(", base_locale: ");
    write_ron_str(out, &s.base_locale);
    out.push_str(", target_locale: ");
    write_ron_str(out, &s.target_locale);
    let _ = write!(
        out,
        ", total_deltas: {}, audit_status: {}, findings_count: {}, payload_blake3_hex: ",
        s.total_deltas,
        s.audit_status.as_str(),
        s.findings_count
    );
    write_ron_str(out, &s.payload_blake3_hex);
    out.push_str(", content_blake3_hex: ");
    write_ron_str(out, &s.content_blake3_hex);
    out.push(')');
}

fn render_inspect_report(
    r: &I18nLocaleCatalogDeltaPatchStoreInspectReport,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-catalog-delta-patch-store inspect");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(out, "integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "active: present={} valid={} backup_present={}",
                r.active_present, r.active_valid, r.backup_present
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "active_snapshot: seq={} version={} patch_id={} catalog={}->{} locale={}->{} deltas={} audit={}",
                    s.snapshot_seq,
                    s.logical_patch_version,
                    s.patch_id,
                    s.base_catalog_id,
                    s.target_catalog_id,
                    s.base_locale,
                    s.target_locale,
                    s.total_deltas,
                    s.audit_status.as_str()
                );
            }
            if let Some(err) = &r.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(
                out,
                "history: valid={} corrupted={} total={}",
                r.valid_history_count,
                r.corrupted_history_count,
                r.history_items.len()
            );
            for item in &r.history_items {
                let _ = writeln!(
                    out,
                    "  - {} valid={} seq={}",
                    item.file_name,
                    item.valid,
                    item.filename_seq
                        .map_or_else(|| String::from("none"), |s| s.to_string())
                );
            }
            let _ = writeln!(out, "quarantine_files: {}", r.quarantine_files.len());
            let _ = writeln!(out, "leftover_tmp_files: {}", r.leftover_tmp_files.len());
            let _ = write!(out, "report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => {
            let history_json = JsonValue::Array(
                r.history_items
                    .iter()
                    .map(|item| {
                        JsonValue::object([
                            (
                                "error",
                                item.error
                                    .as_deref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            ("file_name", JsonValue::string(&item.file_name)),
                            (
                                "filename_seq",
                                item.filename_seq.map_or(JsonValue::Null, JsonValue::U64),
                            ),
                            (
                                "summary",
                                item.summary
                                    .as_ref()
                                    .map_or(JsonValue::Null, summary_to_json),
                            ),
                            ("valid", JsonValue::Bool(item.valid)),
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
                    JsonValue::string("i18n-locale-catalog-delta-patch-store"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::U64(r.corrupted_history_count as u64),
                ),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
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
                    JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_dir", JsonValue::string(&r.store_dir)),
                (
                    "valid_history_count",
                    JsonValue::U64(r.valid_history_count as u64),
                ),
            ])
            .to_pretty_string()
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
            out.push_str("    action: \"inspect\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(
                out,
                ",\n    integrity_status: \"{}\",",
                r.integrity_status.as_str()
            );
            let _ = writeln!(out, "    active_present: {},", r.active_present);
            let _ = writeln!(out, "    active_valid: {},", r.active_valid);
            out.push_str("    active_summary: ");
            write_opt_ron(&mut out, r.active_summary.as_ref(), write_summary_ron);
            let _ = writeln!(out, ",\n    backup_present: {},", r.backup_present);
            let _ = writeln!(out, "    valid_history_count: {},", r.valid_history_count);
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                r.corrupted_history_count
            );
            out.push_str("    quarantine_files: ");
            write_ron_str_list(&mut out, &r.quarantine_files);
            out.push_str(",\n    leftover_tmp_files: ");
            write_ron_str_list(&mut out, &r.leftover_tmp_files);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    r: &I18nLocaleCatalogDeltaPatchStoreVerifyReport,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.verified {
        EXIT_OK
    } else {
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED
    };
    let status = if r.verified { "ok" } else { "failed" };
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-catalog-delta-patch-store verify");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "verified: {} strict={} valid_files={} failed_files={}",
                r.verified, r.strict, r.valid_file_count, r.failed_file_count
            );
            for c in &r.checks {
                let _ = writeln!(
                    out,
                    "  - [{}] {} valid={} seq={}",
                    c.role,
                    c.relative_path,
                    c.valid,
                    c.snapshot_seq
                        .map_or_else(|| String::from("none"), |s| s.to_string())
                );
                if let Some(err) = &c.error {
                    let _ = writeln!(out, "    error: {err}");
                }
            }
            for v in &r.strict_violations {
                let _ = writeln!(out, "  strict_violation: {v}");
            }
            let _ = write!(out, "report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => {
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
                    JsonValue::string("i18n-locale-catalog-delta-patch-store"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "failed_file_count",
                    JsonValue::U64(r.failed_file_count as u64),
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
                    JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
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
                (
                    "valid_file_count",
                    JsonValue::U64(r.valid_file_count as u64),
                ),
                ("verified", JsonValue::Bool(r.verified)),
            ])
            .to_pretty_string()
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
            out.push_str("    action: \"verify\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(out, ",\n    strict: {},", r.strict);
            let _ = writeln!(out, "    verified: {},", r.verified);
            let _ = writeln!(out, "    valid_file_count: {},", r.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", r.failed_file_count);
            out.push_str("    strict_violations: ");
            write_ron_str_list(&mut out, &r.strict_violations);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn diff_entries_to_json(entries: &[I18nLocaleCatalogDeltaPatchDiffEntry]) -> JsonValue {
    JsonValue::Array(
        entries
            .iter()
            .map(|e| {
                JsonValue::object([
                    ("change", JsonValue::string(e.change.as_str())),
                    (
                        "from_op",
                        e.from_op
                            .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
                    ),
                    ("message_key", JsonValue::string(&e.message_key)),
                    (
                        "placeholder_type_drifted",
                        JsonValue::Bool(e.placeholder_type_drifted),
                    ),
                    (
                        "placeholders_changed",
                        JsonValue::Bool(e.placeholders_changed),
                    ),
                    (
                        "plural_forms_changed",
                        JsonValue::Bool(e.plural_forms_changed),
                    ),
                    (
                        "protected_message_touched",
                        JsonValue::Bool(e.protected_message_touched),
                    ),
                    (
                        "protection_policy_changed",
                        JsonValue::Bool(e.protection_policy_changed),
                    ),
                    (
                        "to_op",
                        e.to_op
                            .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
                    ),
                ])
            })
            .collect(),
    )
}

fn render_diff_report(
    r: &I18nLocaleCatalogDeltaPatchStoreDiffReport,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.gate_passed {
        EXIT_OK
    } else {
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let status = if r.gate_passed { "ok" } else { "failed" };
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-catalog-delta-patch-store diff");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "range: seq {} (`{}`) -> seq {} (`{}`)",
                r.diff.from_seq, r.diff.from_patch_id, r.diff.to_seq, r.diff.to_patch_id
            );
            let _ = writeln!(
                out,
                "changed: {} total_changes={} removed={} protected={} placeholder_drifts={} audit={}->{} gate_passed={}",
                r.changed,
                r.diff.total_change_count(),
                r.removed_change_count,
                r.protected_change_count,
                r.placeholder_drift_count,
                r.from_audit_status.as_str(),
                r.to_audit_status.as_str(),
                r.gate_passed
            );
            for e in &r.diff.message_delta_changes {
                let _ = writeln!(
                    out,
                    "  - {} [{}] from={} to={} plural_changed={} placeholders_changed={} drift={} protected={}",
                    e.message_key,
                    e.change.as_str(),
                    e.from_op
                        .map_or("None", I18nLocaleCatalogDeltaOpKind::as_str),
                    e.to_op.map_or("None", I18nLocaleCatalogDeltaOpKind::as_str),
                    e.plural_forms_changed,
                    e.placeholders_changed,
                    e.placeholder_type_drifted,
                    e.protected_message_touched
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "  gate_violation: {v}");
            }
            let _ = writeln!(out, "diff_blake3_hex: {}", r.diff.diff_blake3_hex);
            let _ = write!(out, "report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("diff")),
            ("audit_regressed", JsonValue::Bool(r.audit_regressed)),
            (
                "audit_status_changed",
                JsonValue::Bool(r.diff.audit_status_changed),
            ),
            (
                "base_catalog_changed",
                JsonValue::Bool(r.diff.base_catalog_changed),
            ),
            ("changed", JsonValue::Bool(r.changed)),
            (
                "command",
                JsonValue::string("i18n-locale-catalog-delta-patch-store"),
            ),
            (
                "diff_blake3_hex",
                JsonValue::string(&r.diff.diff_blake3_hex),
            ),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "from_audit_status",
                JsonValue::string(r.from_audit_status.as_str()),
            ),
            (
                "from_logical_patch_version",
                JsonValue::U64(r.diff.from_logical_patch_version),
            ),
            ("from_patch_id", JsonValue::string(&r.diff.from_patch_id)),
            ("from_seq", JsonValue::U64(r.diff.from_seq)),
            ("gate_passed", JsonValue::Bool(r.gate_passed)),
            (
                "gate_violations",
                JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
            ),
            ("locale_changed", JsonValue::Bool(r.diff.locale_changed)),
            (
                "message_delta_changes",
                diff_entries_to_json(&r.diff.message_delta_changes),
            ),
            (
                "placeholder_drift_count",
                JsonValue::U64(r.placeholder_drift_count as u64),
            ),
            (
                "protected_change_count",
                JsonValue::U64(r.protected_change_count as u64),
            ),
            (
                "removed_change_count",
                JsonValue::U64(r.removed_change_count as u64),
            ),
            ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
            (
                "schema_version",
                JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("store_dir", JsonValue::string(&r.store_dir)),
            (
                "target_catalog_changed",
                JsonValue::Bool(r.diff.target_catalog_changed),
            ),
            (
                "to_audit_status",
                JsonValue::string(r.to_audit_status.as_str()),
            ),
            (
                "to_logical_patch_version",
                JsonValue::U64(r.diff.to_logical_patch_version),
            ),
            ("to_patch_id", JsonValue::string(&r.diff.to_patch_id)),
            ("to_seq", JsonValue::U64(r.diff.to_seq)),
            (
                "total_change_count",
                JsonValue::U64(r.diff.total_change_count() as u64),
            ),
        ])
        .to_pretty_string(),
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
            out.push_str("    action: \"diff\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(out, ",\n    from_seq: {},", r.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", r.diff.to_seq);
            let _ = writeln!(out, "    changed: {},", r.changed);
            let _ = writeln!(out, "    removed_change_count: {},", r.removed_change_count);
            let _ = writeln!(
                out,
                "    protected_change_count: {},",
                r.protected_change_count
            );
            let _ = writeln!(
                out,
                "    placeholder_drift_count: {},",
                r.placeholder_drift_count
            );
            let _ = writeln!(out, "    gate_passed: {},", r.gate_passed);
            out.push_str("    gate_violations: ");
            write_ron_str_list(&mut out, &r.gate_violations);
            out.push_str(",\n    diff_blake3_hex: ");
            write_ron_str(&mut out, &r.diff.diff_blake3_hex);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    r: &I18nLocaleCatalogDeltaPatchStoreAuditReport,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.policy_gate_passed {
        EXIT_OK
    } else {
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let status = if r.policy_gate_passed { "ok" } else { "failed" };
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-catalog-delta-patch-store audit");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "active: seq={} patch_id={} catalog={}->{} locale={}->{} audit={} findings={} locked_mod={} locked_rem={} drifts={}",
                r.active_summary.snapshot_seq,
                r.active_summary.patch_id,
                r.active_summary.base_catalog_id,
                r.active_summary.target_catalog_id,
                r.active_summary.base_locale,
                r.active_summary.target_locale,
                r.active_summary.audit_status.as_str(),
                r.active_summary.findings_count,
                r.active_summary.locked_messages_modified,
                r.active_summary.locked_messages_removed,
                r.active_summary.placeholder_type_drifts
            );
            let _ = writeln!(
                out,
                "history_count: {} transitions={} policy_gate_passed={}",
                r.history_count,
                r.transitions.len(),
                r.policy_gate_passed
            );
            for v in &r.gate_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            let _ = write!(out, "report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => {
            let transitions_json = JsonValue::Array(
                r.transitions
                    .iter()
                    .map(|tr| {
                        JsonValue::object([
                            ("audit_regressed", JsonValue::Bool(tr.audit_regressed)),
                            ("diff_blake3_hex", JsonValue::string(&tr.diff_blake3_hex)),
                            ("from_patch_id", JsonValue::string(&tr.from_patch_id)),
                            ("from_seq", JsonValue::U64(tr.from_seq)),
                            ("to_patch_id", JsonValue::string(&tr.to_patch_id)),
                            ("to_seq", JsonValue::U64(tr.to_seq)),
                            ("total_changes", JsonValue::U64(tr.total_changes as u64)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("audit")),
                ("active_summary", summary_to_json(&r.active_summary)),
                (
                    "command",
                    JsonValue::string("i18n-locale-catalog-delta-patch-store"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "gate_violations",
                    JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
                ),
                ("history_count", JsonValue::U64(r.history_count as u64)),
                ("policy_gate_passed", JsonValue::Bool(r.policy_gate_passed)),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("transitions", transitions_json),
            ])
            .to_pretty_string()
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
            out.push_str("    action: \"audit\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            out.push_str(",\n    active_summary: ");
            write_summary_ron(&mut out, &r.active_summary);
            let _ = writeln!(out, ",\n    history_count: {},", r.history_count);
            let _ = writeln!(out, "    policy_gate_passed: {},", r.policy_gate_passed);
            out.push_str("    gate_violations: ");
            write_ron_str_list(&mut out, &r.gate_violations);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    r: &I18nLocaleCatalogDeltaPatchStorePruneReport,
    format: I18nLocaleCatalogDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-catalog-delta-patch-store prune");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "dry_run={} max_history={} max_quarantine={} protected_active_seq={}",
                r.dry_run,
                r.max_history,
                r.max_quarantine,
                r.protected_active_seq
                    .map_or_else(|| String::from("none"), |s| s.to_string())
            );
            let _ = writeln!(
                out,
                "pruned: history={} quarantine={} tmp={} retained_history={} retained_quarantine={}",
                r.pruned_history_files.len(),
                r.pruned_quarantine_files.len(),
                r.cleaned_tmp_files.len(),
                r.retained_history_count,
                r.retained_quarantine_count
            );
            let _ = write!(out, "report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("prune")),
            (
                "cleaned_tmp_files",
                JsonValue::Array(r.cleaned_tmp_files.iter().map(JsonValue::string).collect()),
            ),
            (
                "command",
                JsonValue::string("i18n-locale-catalog-delta-patch-store"),
            ),
            ("dry_run", JsonValue::Bool(r.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("max_history", JsonValue::U64(r.max_history as u64)),
            ("max_quarantine", JsonValue::U64(r.max_quarantine as u64)),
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
                JsonValue::U64(r.retained_history_count as u64),
            ),
            (
                "retained_quarantine_count",
                JsonValue::U64(r.retained_quarantine_count as u64),
            ),
            (
                "schema_version",
                JsonValue::U64(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&r.store_dir)),
        ])
        .to_pretty_string(),
        I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"i18n-locale-catalog-delta-patch-store\",\n");
            out.push_str("    action: \"prune\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            let _ = writeln!(out, ",\n    dry_run: {},", r.dry_run);
            let _ = writeln!(out, "    max_history: {},", r.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", r.max_quarantine);
            let _ = writeln!(
                out,
                "    protected_active_seq: {},",
                r.protected_active_seq
                    .map_or_else(|| String::from("None"), |s| format!("Some({s})"))
            );
            out.push_str("    pruned_history_files: ");
            write_ron_str_list(&mut out, &r.pruned_history_files);
            out.push_str(",\n    pruned_quarantine_files: ");
            write_ron_str_list(&mut out, &r.pruned_quarantine_files);
            out.push_str(",\n    cleaned_tmp_files: ");
            write_ron_str_list(&mut out, &r.cleaned_tmp_files);
            let _ = writeln!(
                out,
                ",\n    retained_history_count: {},",
                r.retained_history_count
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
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
// 规范 RON 序列化（与 `unbound-engine-persist` 兼容）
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
            c if c.is_control() => {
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

fn write_message_record_ron(out: &mut String, r: &I18nLocaleMessageRecord) {
    out.push_str("(message_key: ");
    write_ron_str(out, &r.message_key);
    out.push_str(", default_text: ");
    write_ron_str(out, &r.default_text);
    out.push_str(", plural_forms: {");
    for (idx, (cat, text)) in r.plural_forms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(cat.ron_variant());
        out.push_str(": ");
        write_ron_str(out, text);
    }
    out.push_str("}, placeholders: {");
    for (idx, (name, ty)) in r.placeholders.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_ron_str(out, name);
        out.push_str(": ");
        out.push_str(ty.as_str());
    }
    out.push_str("}, max_char_width: ");
    match r.max_char_width {
        None => out.push_str("None"),
        Some(w) => {
            let _ = write!(out, "Some({w})");
        }
    }
    let _ = write!(
        out,
        ", status: {}, protection_policy: {}, notes: ",
        r.status.as_str(),
        r.protection_policy.as_str()
    );
    write_ron_str(out, &r.notes);
    out.push(')');
}

fn write_snapshot_ron(s: &I18nLocaleCatalogDeltaPatchSnapshot, out: &mut String) {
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
    out.push_str(",\n    base_catalog_id: ");
    write_ron_str(out, &s.base_catalog_id);
    out.push_str(",\n    target_catalog_id: ");
    write_ron_str(out, &s.target_catalog_id);
    out.push_str(",\n    base_locale: ");
    write_ron_str(out, &s.base_locale);
    out.push_str(",\n    target_locale: ");
    write_ron_str(out, &s.target_locale);
    out.push_str(",\n    base_fallback_locale: ");
    write_ron_str(out, &s.base_fallback_locale);
    out.push_str(",\n    target_fallback_locale: ");
    write_ron_str(out, &s.target_fallback_locale);
    out.push_str(",\n    base_catalog_blake3_hex: ");
    write_ron_str(out, &s.base_catalog_blake3_hex);
    out.push_str(",\n    target_catalog_blake3_hex: ");
    write_ron_str(out, &s.target_catalog_blake3_hex);

    out.push_str(",\n    message_deltas: [\n");
    for d in &s.message_deltas {
        out.push_str("        (message_key: ");
        write_ron_str(out, &d.message_key);
        let _ = write!(out, ", op: {}, base_entry: ", d.op.as_str());
        write_opt_ron(out, d.base_entry.as_ref(), write_message_record_ron);
        out.push_str(", target_entry: ");
        write_opt_ron(out, d.target_entry.as_ref(), write_message_record_ron);
        out.push_str("),\n");
    }
    out.push_str("    ],\n");

    let _ = writeln!(
        out,
        "    stats: (\n        messages_added: {},\n        messages_modified: {},\n        messages_removed: {},\n        locked_messages_modified: {},\n        locked_messages_removed: {},\n        placeholder_type_drifts: {},\n        catalog_id_changed: {},\n        locale_changed: {},\n        fallback_locale_changed: {},\n        base_total_plural_forms: {},\n        target_total_plural_forms: {},\n        net_plural_forms_delta: {},\n    ),",
        s.stats.messages_added,
        s.stats.messages_modified,
        s.stats.messages_removed,
        s.stats.locked_messages_modified,
        s.stats.locked_messages_removed,
        s.stats.placeholder_type_drifts,
        s.stats.catalog_id_changed,
        s.stats.locale_changed,
        s.stats.fallback_locale_changed,
        s.stats.base_total_plural_forms,
        s.stats.target_total_plural_forms,
        s.stats.net_plural_forms_delta,
    );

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

// ============================================================================
// 严格 RON 解析器（拒绝未知字段、浮点数与超深嵌套）
// ============================================================================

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
        if depth > MAX_I18N_LOCALE_CATALOG_DELTA_PATCH_RON_DEPTH {
            return Err(self.err(format!(
                "RON nesting depth exceeds maximum {MAX_I18N_LOCALE_CATALOG_DELTA_PATCH_RON_DEPTH}"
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
                    let saved = self.pos;
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    let is_named_struct = self.looks_like_struct_fields();
                    self.pos = saved;
                    if is_named_struct {
                        self.parse_struct(depth + 1)
                    } else {
                        self.pos += 1;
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
        self.pos += 1;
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
        self.pos += 1;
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
        self.pos += 1;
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
        self.pos += 1;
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
    field: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field `{field}`"))
}

fn ron_u32(v: &RonValue, ctx: &str) -> Result<u32, String> {
    match v {
        RonValue::Int(i) => u32::try_from(*i).map_err(|_| format!("{ctx}: invalid u32 `{i}`")),
        _ => Err(format!("{ctx}: expected u32 integer")),
    }
}

fn ron_u64(v: &RonValue, ctx: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(i) => u64::try_from(*i).map_err(|_| format!("{ctx}: invalid u64 `{i}`")),
        _ => Err(format!("{ctx}: expected u64 integer")),
    }
}

fn ron_i64(v: &RonValue, ctx: &str) -> Result<i64, String> {
    match v {
        RonValue::Int(i) => i64::try_from(*i).map_err(|_| format!("{ctx}: invalid i64 `{i}`")),
        _ => Err(format!("{ctx}: expected i64 integer")),
    }
}

fn ron_bool(v: &RonValue, ctx: &str) -> Result<bool, String> {
    match v {
        RonValue::Ident(s) if s == "true" => Ok(true),
        RonValue::Ident(s) if s == "false" => Ok(false),
        _ => Err(format!("{ctx}: expected bool (`true` or `false`)")),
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
    F: FnOnce(&'a RonValue, &str) -> Result<T, String>,
{
    match v {
        RonValue::Ident(name) if name == "None" => Ok(None),
        RonValue::EnumTuple(name, args) if name == "Some" && args.len() == 1 => {
            Ok(Some(parse_inner(&args[0], ctx)?))
        }
        _ => Err(format!("{ctx}: expected `None` or `Some(...)`")),
    }
}

fn decode_ron_message_record(v: &RonValue, ctx: &str) -> Result<I18nLocaleMessageRecord, String> {
    const FIELDS: &[&str] = &[
        "message_key",
        "default_text",
        "plural_forms",
        "placeholders",
        "max_char_width",
        "status",
        "protection_policy",
        "notes",
    ];
    let map = ron_expect_struct(v, ctx, FIELDS)?;
    let message_key = ron_str(ron_req(map, "message_key", ctx)?, ctx)?.to_owned();
    let default_text = ron_str(ron_req(map, "default_text", ctx)?, ctx)?.to_owned();

    let RonValue::Map(plural_entries) = ron_req(map, "plural_forms", ctx)? else {
        return Err(format!("{ctx}.plural_forms: expected RON map"));
    };
    let mut plural_forms = BTreeMap::new();
    for (k, val) in plural_entries {
        let cat_str = match k {
            RonValue::Ident(s) | RonValue::Str(s) => s.as_str(),
            _ => return Err(format!("{ctx}.plural_forms: expected category key")),
        };
        let cat = I18nLocalePluralCategory::parse_str(cat_str)?;
        let text = ron_str(val, &format!("{ctx}.plural_forms.{cat_str}"))?.to_owned();
        if plural_forms.insert(cat, text).is_some() {
            return Err(format!(
                "{ctx}.plural_forms: duplicate plural category `{cat_str}`"
            ));
        }
    }

    let RonValue::Map(placeholder_entries) = ron_req(map, "placeholders", ctx)? else {
        return Err(format!("{ctx}.placeholders: expected RON map"));
    };
    let mut placeholders = BTreeMap::new();
    for (k, val) in placeholder_entries {
        let name = ron_str(k, &format!("{ctx}.placeholders.key"))?.to_owned();
        let ty_str = match val {
            RonValue::Ident(s) | RonValue::Str(s) => s.as_str(),
            _ => return Err(format!("{ctx}.placeholders.{name}: expected type ident")),
        };
        let ty = I18nLocalePlaceholderType::parse_str(ty_str)?;
        if placeholders.insert(name.clone(), ty).is_some() {
            return Err(format!(
                "{ctx}.placeholders: duplicate placeholder key `{name}`"
            ));
        }
    }

    let max_char_width = ron_opt(ron_req(map, "max_char_width", ctx)?, ctx, ron_u32)?;
    let status = I18nLocaleMessageStatus::parse_str(ron_ident(ron_req(map, "status", ctx)?, ctx)?)?;
    let protection_policy = I18nLocaleMessageProtectionPolicy::parse_str(ron_ident(
        ron_req(map, "protection_policy", ctx)?,
        ctx,
    )?)?;
    let notes = ron_str(ron_req(map, "notes", ctx)?, ctx)?.to_owned();

    Ok(I18nLocaleMessageRecord {
        message_key,
        default_text,
        plural_forms,
        placeholders,
        max_char_width,
        status,
        protection_policy,
        notes,
    })
}

fn decode_snapshot_from_ron(
    v: &RonValue,
    ctx: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, String> {
    const ROOT_FIELDS: &[&str] = &[
        "schema_version",
        "snapshot_seq",
        "logical_patch_version",
        "patch_id",
        "base_catalog_id",
        "target_catalog_id",
        "base_locale",
        "target_locale",
        "base_fallback_locale",
        "target_fallback_locale",
        "base_catalog_blake3_hex",
        "target_catalog_blake3_hex",
        "message_deltas",
        "stats",
        "preflight_audit",
        "tags",
        "metadata",
        "payload_blake3_hex",
        "content_blake3_hex",
    ];
    let map = ron_expect_struct(v, ctx, ROOT_FIELDS)?;

    let schema_version = ron_u32(ron_req(map, "schema_version", ctx)?, ctx)?;
    let snapshot_seq = ron_u64(ron_req(map, "snapshot_seq", ctx)?, ctx)?;
    let logical_patch_version = ron_u64(ron_req(map, "logical_patch_version", ctx)?, ctx)?;
    let patch_id = ron_str(ron_req(map, "patch_id", ctx)?, ctx)?.to_owned();
    let base_catalog_id = ron_str(ron_req(map, "base_catalog_id", ctx)?, ctx)?.to_owned();
    let target_catalog_id = ron_str(ron_req(map, "target_catalog_id", ctx)?, ctx)?.to_owned();
    let base_locale = ron_str(ron_req(map, "base_locale", ctx)?, ctx)?.to_owned();
    let target_locale = ron_str(ron_req(map, "target_locale", ctx)?, ctx)?.to_owned();
    let base_fallback_locale = ron_str(ron_req(map, "base_fallback_locale", ctx)?, ctx)?.to_owned();
    let target_fallback_locale =
        ron_str(ron_req(map, "target_fallback_locale", ctx)?, ctx)?.to_owned();
    let base_catalog_blake3_hex =
        ron_str(ron_req(map, "base_catalog_blake3_hex", ctx)?, ctx)?.to_owned();
    let target_catalog_blake3_hex =
        ron_str(ron_req(map, "target_catalog_blake3_hex", ctx)?, ctx)?.to_owned();

    let RonValue::List(delta_items) = ron_req(map, "message_deltas", ctx)? else {
        return Err(format!("{ctx}.message_deltas: expected RON list"));
    };
    let mut message_deltas = Vec::with_capacity(delta_items.len());
    for (idx, item) in delta_items.iter().enumerate() {
        let dctx = format!("{ctx}.message_deltas[{idx}]");
        let dmap = ron_expect_struct(
            item,
            &dctx,
            &["message_key", "op", "base_entry", "target_entry"],
        )?;
        let message_key = ron_str(ron_req(dmap, "message_key", &dctx)?, &dctx)?.to_owned();
        let op = I18nLocaleCatalogDeltaOpKind::parse_str(ron_ident(
            ron_req(dmap, "op", &dctx)?,
            &dctx,
        )?)?;
        let base_entry = ron_opt(
            ron_req(dmap, "base_entry", &dctx)?,
            &format!("{dctx}.base_entry"),
            decode_ron_message_record,
        )?;
        let target_entry = ron_opt(
            ron_req(dmap, "target_entry", &dctx)?,
            &format!("{dctx}.target_entry"),
            decode_ron_message_record,
        )?;
        message_deltas.push(I18nLocaleMessageDelta {
            message_key,
            op,
            base_entry,
            target_entry,
        });
    }

    let sctx = format!("{ctx}.stats");
    let smap = ron_expect_struct(
        ron_req(map, "stats", ctx)?,
        &sctx,
        &[
            "messages_added",
            "messages_modified",
            "messages_removed",
            "locked_messages_modified",
            "locked_messages_removed",
            "placeholder_type_drifts",
            "catalog_id_changed",
            "locale_changed",
            "fallback_locale_changed",
            "base_total_plural_forms",
            "target_total_plural_forms",
            "net_plural_forms_delta",
        ],
    )?;
    let stats = I18nLocaleCatalogDeltaPatchStats {
        messages_added: ron_u64(ron_req(smap, "messages_added", &sctx)?, &sctx)?,
        messages_modified: ron_u64(ron_req(smap, "messages_modified", &sctx)?, &sctx)?,
        messages_removed: ron_u64(ron_req(smap, "messages_removed", &sctx)?, &sctx)?,
        locked_messages_modified: ron_u64(
            ron_req(smap, "locked_messages_modified", &sctx)?,
            &sctx,
        )?,
        locked_messages_removed: ron_u64(ron_req(smap, "locked_messages_removed", &sctx)?, &sctx)?,
        placeholder_type_drifts: ron_u64(ron_req(smap, "placeholder_type_drifts", &sctx)?, &sctx)?,
        catalog_id_changed: ron_bool(ron_req(smap, "catalog_id_changed", &sctx)?, &sctx)?,
        locale_changed: ron_bool(ron_req(smap, "locale_changed", &sctx)?, &sctx)?,
        fallback_locale_changed: ron_bool(ron_req(smap, "fallback_locale_changed", &sctx)?, &sctx)?,
        base_total_plural_forms: ron_u64(ron_req(smap, "base_total_plural_forms", &sctx)?, &sctx)?,
        target_total_plural_forms: ron_u64(
            ron_req(smap, "target_total_plural_forms", &sctx)?,
            &sctx,
        )?,
        net_plural_forms_delta: ron_i64(ron_req(smap, "net_plural_forms_delta", &sctx)?, &sctx)?,
    };

    let actx = format!("{ctx}.preflight_audit");
    let amap = ron_expect_struct(
        ron_req(map, "preflight_audit", ctx)?,
        &actx,
        &["status", "findings"],
    )?;
    let audit_status = I18nLocaleCatalogDeltaAuditStatus::parse_str(ron_ident(
        ron_req(amap, "status", &actx)?,
        &actx,
    )?)?;
    let RonValue::List(finding_items) = ron_req(amap, "findings", &actx)? else {
        return Err(format!("{actx}.findings: expected RON list"));
    };
    let mut findings = Vec::with_capacity(finding_items.len());
    for (idx, item) in finding_items.iter().enumerate() {
        let fctx = format!("{actx}.findings[{idx}]");
        let fmap = ron_expect_struct(item, &fctx, &["code", "severity", "target_key", "detail"])?;
        findings.push(I18nLocaleCatalogDeltaAuditFinding {
            code: ron_str(ron_req(fmap, "code", &fctx)?, &fctx)?.to_owned(),
            severity: I18nLocaleCatalogDeltaAuditStatus::parse_str(ron_ident(
                ron_req(fmap, "severity", &fctx)?,
                &fctx,
            )?)?,
            target_key: ron_str(ron_req(fmap, "target_key", &fctx)?, &fctx)?.to_owned(),
            detail: ron_str(ron_req(fmap, "detail", &fctx)?, &fctx)?.to_owned(),
        });
    }
    let preflight_audit = I18nLocaleCatalogDeltaPreflightAudit {
        status: audit_status,
        findings,
    };

    let RonValue::List(tag_items) = ron_req(map, "tags", ctx)? else {
        return Err(format!("{ctx}.tags: expected RON list"));
    };
    let mut tags = BTreeSet::new();
    for item in tag_items {
        tags.insert(ron_str(item, &format!("{ctx}.tags"))?.to_owned());
    }

    let RonValue::Map(meta_entries) = ron_req(map, "metadata", ctx)? else {
        return Err(format!("{ctx}.metadata: expected RON map"));
    };
    let mut metadata = BTreeMap::new();
    for (k, val) in meta_entries {
        let mk = ron_str(k, &format!("{ctx}.metadata.key"))?.to_owned();
        let mv = ron_str(val, &format!("{ctx}.metadata.value"))?.to_owned();
        if metadata.insert(mk.clone(), mv).is_some() {
            return Err(format!("{ctx}.metadata: duplicate key `{mk}`"));
        }
    }

    let payload_blake3_hex = ron_str(ron_req(map, "payload_blake3_hex", ctx)?, ctx)?.to_owned();
    let content_blake3_hex = ron_str(ron_req(map, "content_blake3_hex", ctx)?, ctx)?.to_owned();

    Ok(I18nLocaleCatalogDeltaPatchSnapshot {
        schema_version,
        snapshot_seq,
        logical_patch_version,
        patch_id,
        base_catalog_id,
        target_catalog_id,
        base_locale,
        target_locale,
        base_fallback_locale,
        target_fallback_locale,
        base_catalog_blake3_hex,
        target_catalog_blake3_hex,
        message_deltas,
        stats,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

// ============================================================================
// 严格 JSON 快照解码器（支持读取 `unbound-engine-persist` 导出的 JSON 快照）
// ============================================================================

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(field)
        .ok_or_else(|| format!("{ctx}: missing required JSON field `{field}`"))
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

fn json_str<'a>(v: &'a ParsedJson, ctx: &str) -> Result<&'a str, String> {
    v.as_str()
        .map_err(|_| format!("{ctx}: expected JSON string"))
}

fn json_u32(v: &ParsedJson, ctx: &str) -> Result<u32, String> {
    let raw = v
        .as_u64()
        .map_err(|_| format!("{ctx}: expected JSON u32"))?;
    u32::try_from(raw).map_err(|_| format!("{ctx}: u32 overflow `{raw}`"))
}

fn json_u64(v: &ParsedJson, ctx: &str) -> Result<u64, String> {
    v.as_u64().map_err(|_| format!("{ctx}: expected JSON u64"))
}

fn json_i64(v: &ParsedJson, ctx: &str) -> Result<i64, String> {
    v.as_i64().map_err(|_| format!("{ctx}: expected JSON i64"))
}

fn json_bool(v: &ParsedJson, ctx: &str) -> Result<bool, String> {
    v.as_bool()
        .map_err(|_| format!("{ctx}: expected JSON bool"))
}

fn decode_json_message_record(
    v: &ParsedJson,
    ctx: &str,
) -> Result<I18nLocaleMessageRecord, String> {
    const FIELDS: &[&str] = &[
        "message_key",
        "default_text",
        "plural_forms",
        "placeholders",
        "max_char_width",
        "status",
        "protection_policy",
        "notes",
    ];
    let obj = v
        .as_object()
        .map_err(|_| format!("{ctx}: expected JSON object"))?;
    json_check_keys(obj, FIELDS, ctx)?;

    let message_key = json_str(json_req(obj, "message_key", ctx)?, ctx)?.to_owned();
    let default_text = json_str(json_req(obj, "default_text", ctx)?, ctx)?.to_owned();

    let plural_obj = json_req(obj, "plural_forms", ctx)?
        .as_object()
        .map_err(|_| format!("{ctx}.plural_forms: expected JSON object"))?;
    let mut plural_forms = BTreeMap::new();
    for (k, val) in plural_obj {
        let cat = I18nLocalePluralCategory::parse_str(k)?;
        let text = json_str(val, &format!("{ctx}.plural_forms.{k}"))?.to_owned();
        plural_forms.insert(cat, text);
    }

    let ph_obj = json_req(obj, "placeholders", ctx)?
        .as_object()
        .map_err(|_| format!("{ctx}.placeholders: expected JSON object"))?;
    let mut placeholders = BTreeMap::new();
    for (k, val) in ph_obj {
        let ty = I18nLocalePlaceholderType::parse_str(json_str(
            val,
            &format!("{ctx}.placeholders.{k}"),
        )?)?;
        placeholders.insert(k.clone(), ty);
    }

    let max_char_width = match json_req(obj, "max_char_width", ctx)? {
        ParsedJson::Null => None,
        other => Some(json_u32(other, &format!("{ctx}.max_char_width"))?),
    };
    let status = I18nLocaleMessageStatus::parse_str(json_str(json_req(obj, "status", ctx)?, ctx)?)?;
    let protection_policy = I18nLocaleMessageProtectionPolicy::parse_str(json_str(
        json_req(obj, "protection_policy", ctx)?,
        ctx,
    )?)?;
    let notes = json_str(json_req(obj, "notes", ctx)?, ctx)?.to_owned();

    Ok(I18nLocaleMessageRecord {
        message_key,
        default_text,
        plural_forms,
        placeholders,
        max_char_width,
        status,
        protection_policy,
        notes,
    })
}

fn decode_snapshot_from_json(
    v: &ParsedJson,
    ctx: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, String> {
    const ROOT_FIELDS: &[&str] = &[
        "schema_version",
        "snapshot_seq",
        "logical_patch_version",
        "patch_id",
        "base_catalog_id",
        "target_catalog_id",
        "base_locale",
        "target_locale",
        "base_fallback_locale",
        "target_fallback_locale",
        "base_catalog_blake3_hex",
        "target_catalog_blake3_hex",
        "message_deltas",
        "stats",
        "preflight_audit",
        "tags",
        "metadata",
        "payload_blake3_hex",
        "content_blake3_hex",
    ];
    let obj = v
        .as_object()
        .map_err(|_| format!("{ctx}: expected JSON root object"))?;
    json_check_keys(obj, ROOT_FIELDS, ctx)?;

    let schema_version = json_u32(json_req(obj, "schema_version", ctx)?, ctx)?;
    let snapshot_seq = json_u64(json_req(obj, "snapshot_seq", ctx)?, ctx)?;
    let logical_patch_version = json_u64(json_req(obj, "logical_patch_version", ctx)?, ctx)?;
    let patch_id = json_str(json_req(obj, "patch_id", ctx)?, ctx)?.to_owned();
    let base_catalog_id = json_str(json_req(obj, "base_catalog_id", ctx)?, ctx)?.to_owned();
    let target_catalog_id = json_str(json_req(obj, "target_catalog_id", ctx)?, ctx)?.to_owned();
    let base_locale = json_str(json_req(obj, "base_locale", ctx)?, ctx)?.to_owned();
    let target_locale = json_str(json_req(obj, "target_locale", ctx)?, ctx)?.to_owned();
    let base_fallback_locale =
        json_str(json_req(obj, "base_fallback_locale", ctx)?, ctx)?.to_owned();
    let target_fallback_locale =
        json_str(json_req(obj, "target_fallback_locale", ctx)?, ctx)?.to_owned();
    let base_catalog_blake3_hex =
        json_str(json_req(obj, "base_catalog_blake3_hex", ctx)?, ctx)?.to_owned();
    let target_catalog_blake3_hex =
        json_str(json_req(obj, "target_catalog_blake3_hex", ctx)?, ctx)?.to_owned();

    let delta_arr = json_req(obj, "message_deltas", ctx)?
        .as_array()
        .map_err(|_| format!("{ctx}.message_deltas: expected JSON array"))?;
    let mut message_deltas = Vec::with_capacity(delta_arr.len());
    for (idx, item) in delta_arr.iter().enumerate() {
        let dctx = format!("{ctx}.message_deltas[{idx}]");
        let dobj = item
            .as_object()
            .map_err(|_| format!("{dctx}: expected JSON object"))?;
        json_check_keys(
            dobj,
            &["message_key", "op", "base_entry", "target_entry"],
            &dctx,
        )?;
        let message_key = json_str(json_req(dobj, "message_key", &dctx)?, &dctx)?.to_owned();
        let op = I18nLocaleCatalogDeltaOpKind::parse_str(json_str(
            json_req(dobj, "op", &dctx)?,
            &dctx,
        )?)?;
        let base_entry = match json_req(dobj, "base_entry", &dctx)? {
            ParsedJson::Null => None,
            other => Some(decode_json_message_record(
                other,
                &format!("{dctx}.base_entry"),
            )?),
        };
        let target_entry = match json_req(dobj, "target_entry", &dctx)? {
            ParsedJson::Null => None,
            other => Some(decode_json_message_record(
                other,
                &format!("{dctx}.target_entry"),
            )?),
        };
        message_deltas.push(I18nLocaleMessageDelta {
            message_key,
            op,
            base_entry,
            target_entry,
        });
    }

    let sctx = format!("{ctx}.stats");
    let sobj = json_req(obj, "stats", ctx)?
        .as_object()
        .map_err(|_| format!("{sctx}: expected JSON object"))?;
    json_check_keys(
        sobj,
        &[
            "messages_added",
            "messages_modified",
            "messages_removed",
            "locked_messages_modified",
            "locked_messages_removed",
            "placeholder_type_drifts",
            "catalog_id_changed",
            "locale_changed",
            "fallback_locale_changed",
            "base_total_plural_forms",
            "target_total_plural_forms",
            "net_plural_forms_delta",
        ],
        &sctx,
    )?;
    let stats = I18nLocaleCatalogDeltaPatchStats {
        messages_added: json_u64(json_req(sobj, "messages_added", &sctx)?, &sctx)?,
        messages_modified: json_u64(json_req(sobj, "messages_modified", &sctx)?, &sctx)?,
        messages_removed: json_u64(json_req(sobj, "messages_removed", &sctx)?, &sctx)?,
        locked_messages_modified: json_u64(
            json_req(sobj, "locked_messages_modified", &sctx)?,
            &sctx,
        )?,
        locked_messages_removed: json_u64(
            json_req(sobj, "locked_messages_removed", &sctx)?,
            &sctx,
        )?,
        placeholder_type_drifts: json_u64(
            json_req(sobj, "placeholder_type_drifts", &sctx)?,
            &sctx,
        )?,
        catalog_id_changed: json_bool(json_req(sobj, "catalog_id_changed", &sctx)?, &sctx)?,
        locale_changed: json_bool(json_req(sobj, "locale_changed", &sctx)?, &sctx)?,
        fallback_locale_changed: json_bool(
            json_req(sobj, "fallback_locale_changed", &sctx)?,
            &sctx,
        )?,
        base_total_plural_forms: json_u64(
            json_req(sobj, "base_total_plural_forms", &sctx)?,
            &sctx,
        )?,
        target_total_plural_forms: json_u64(
            json_req(sobj, "target_total_plural_forms", &sctx)?,
            &sctx,
        )?,
        net_plural_forms_delta: json_i64(json_req(sobj, "net_plural_forms_delta", &sctx)?, &sctx)?,
    };

    let actx = format!("{ctx}.preflight_audit");
    let aobj = json_req(obj, "preflight_audit", ctx)?
        .as_object()
        .map_err(|_| format!("{actx}: expected JSON object"))?;
    json_check_keys(aobj, &["status", "findings"], &actx)?;
    let audit_status = I18nLocaleCatalogDeltaAuditStatus::parse_str(json_str(
        json_req(aobj, "status", &actx)?,
        &actx,
    )?)?;
    let finding_arr = json_req(aobj, "findings", &actx)?
        .as_array()
        .map_err(|_| format!("{actx}.findings: expected JSON array"))?;
    let mut findings = Vec::with_capacity(finding_arr.len());
    for (idx, item) in finding_arr.iter().enumerate() {
        let fctx = format!("{actx}.findings[{idx}]");
        let fobj = item
            .as_object()
            .map_err(|_| format!("{fctx}: expected JSON object"))?;
        json_check_keys(fobj, &["code", "severity", "target_key", "detail"], &fctx)?;
        findings.push(I18nLocaleCatalogDeltaAuditFinding {
            code: json_str(json_req(fobj, "code", &fctx)?, &fctx)?.to_owned(),
            severity: I18nLocaleCatalogDeltaAuditStatus::parse_str(json_str(
                json_req(fobj, "severity", &fctx)?,
                &fctx,
            )?)?,
            target_key: json_str(json_req(fobj, "target_key", &fctx)?, &fctx)?.to_owned(),
            detail: json_str(json_req(fobj, "detail", &fctx)?, &fctx)?.to_owned(),
        });
    }
    let preflight_audit = I18nLocaleCatalogDeltaPreflightAudit {
        status: audit_status,
        findings,
    };

    let tag_arr = json_req(obj, "tags", ctx)?
        .as_array()
        .map_err(|_| format!("{ctx}.tags: expected JSON array"))?;
    let mut tags = BTreeSet::new();
    for item in tag_arr {
        tags.insert(json_str(item, &format!("{ctx}.tags"))?.to_owned());
    }

    let meta_obj = json_req(obj, "metadata", ctx)?
        .as_object()
        .map_err(|_| format!("{ctx}.metadata: expected JSON object"))?;
    let mut metadata = BTreeMap::new();
    for (k, val) in meta_obj {
        metadata.insert(
            k.clone(),
            json_str(val, &format!("{ctx}.metadata.{k}"))?.to_owned(),
        );
    }

    let payload_blake3_hex = json_str(json_req(obj, "payload_blake3_hex", ctx)?, ctx)?.to_owned();
    let content_blake3_hex = json_str(json_req(obj, "content_blake3_hex", ctx)?, ctx)?.to_owned();

    Ok(I18nLocaleCatalogDeltaPatchSnapshot {
        schema_version,
        snapshot_seq,
        logical_patch_version,
        patch_id,
        base_catalog_id,
        target_catalog_id,
        base_locale,
        target_locale,
        base_fallback_locale,
        target_fallback_locale,
        base_catalog_blake3_hex,
        target_catalog_blake3_hex,
        message_deltas,
        stats,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(seed: &str) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed.as_bytes());
        hash_to_hex(&h.finalize())
    }

    fn make_record(
        key: &str,
        text: &str,
        plurals: BTreeMap<I18nLocalePluralCategory, String>,
        placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
        max_char_width: Option<u32>,
        status: I18nLocaleMessageStatus,
        policy: I18nLocaleMessageProtectionPolicy,
    ) -> I18nLocaleMessageRecord {
        I18nLocaleMessageRecord::new(
            key,
            text,
            plurals,
            placeholders,
            max_char_width,
            status,
            policy,
            "note",
        )
        .expect("valid message record")
    }

    #[test]
    fn ron_roundtrip_and_dual_layer_blake3_are_deterministic() {
        let mut plurals = BTreeMap::new();
        plurals.insert(I18nLocalePluralCategory::One, String::from("{count} item"));
        plurals.insert(
            I18nLocalePluralCategory::Other,
            String::from("{count} items"),
        );
        let mut ph = BTreeMap::new();
        ph.insert(String::from("count"), I18nLocalePlaceholderType::Integer);

        let rec = make_record(
            "ui.bag.count",
            "{count} items",
            plurals,
            ph,
            Some(32),
            I18nLocaleMessageStatus::Reviewed,
            I18nLocaleMessageProtectionPolicy::Standard,
        );
        let delta = I18nLocaleMessageDelta::new(
            "ui.bag.count",
            I18nLocaleCatalogDeltaOpKind::Add,
            None,
            Some(rec),
        )
        .expect("delta");

        let snap =
            I18nLocaleCatalogDeltaPatchSnapshot::build(I18nLocaleCatalogDeltaPatchBuildParams {
                snapshot_seq: 1,
                logical_patch_version: 1,
                patch_id: String::from("catalog-patch-v1"),
                base_catalog_id: String::from("core-ui"),
                target_catalog_id: String::from("core-ui"),
                base_locale: String::from("en-US"),
                target_locale: String::from("en-US"),
                base_fallback_locale: String::from("en"),
                target_fallback_locale: String::from("en"),
                base_catalog_blake3_hex: hex_of("base-1"),
                target_catalog_blake3_hex: hex_of("target-1"),
                message_deltas: vec![delta],
                extra_audit_findings: Vec::new(),
                tags: BTreeSet::from([String::from("release")]),
                metadata: BTreeMap::from([(String::from("author"), String::from("qa"))]),
            })
            .expect("build snapshot");

        let ron1 = to_canonical_i18n_locale_catalog_delta_patch_ron(&snap).expect("encode ron");
        let ron2 = to_canonical_i18n_locale_catalog_delta_patch_ron(&snap).expect("encode ron 2");
        assert_eq!(ron1, ron2);

        let decoded =
            parse_i18n_locale_catalog_delta_patch_snapshot_str(&ron1, "unit").expect("decode ron");
        assert_eq!(decoded, snap);
    }

    #[test]
    fn rejects_missing_plural_other_and_unknown_ron_fields() {
        let mut plurals = BTreeMap::new();
        plurals.insert(I18nLocalePluralCategory::One, String::from("one item"));
        let err = I18nLocaleMessageRecord::new(
            "ui.plural.bad",
            "one item",
            plurals,
            BTreeMap::new(),
            None,
            I18nLocaleMessageStatus::Draft,
            I18nLocaleMessageProtectionPolicy::Standard,
            "",
        )
        .expect_err("missing other branch must fail");
        assert!(err.contains("missing required `other` branch"));

        let unknown_ron = "(schema_version: 1, unexpected_extra_field: 42)";
        let err = parse_i18n_locale_catalog_delta_patch_snapshot_str(unknown_ron, "unknown")
            .expect_err("unknown field must be rejected");
        assert!(err.contains("unknown field `unexpected_extra_field`"));
    }

    #[test]
    fn history_filename_parse_roundtrip() {
        let name = i18n_locale_catalog_delta_patch_history_file_name(42);
        assert_eq!(
            name,
            "seq_00000000000000000042.i18n_locale_catalog_patch.ron"
        );
        assert_eq!(
            parse_i18n_locale_catalog_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_i18n_locale_catalog_delta_patch_history_sequence(
                "seq_00000000000000000000.i18n_locale_catalog_patch.ron"
            ),
            None
        );
    }
}

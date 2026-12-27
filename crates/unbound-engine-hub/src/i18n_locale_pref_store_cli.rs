//! 用户语言与回退链偏好持久化存储（`LocalePrefStore`）离线校验、差异比对、合规审计与回滚日志恢复 CLI（Spec #297）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与规范序列化；
//! - 与 Persist 层 `i18n_locale_pref_store.rs` 的数据契约、BCP-47 规范化规则、排版边界约束、
//!   域隔离 BLAKE3 摘要（`LOCALE_PREF_DIGEST_DOMAIN` / `LOCALE_PREF_JOURNAL_DIGEST_DOMAIN`）
//!   及回滚日志恢复状态机逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap`/`BTreeSet` 字典序输出；
//! - 支持 `inspect` / `verify` / `diff` / `audit` / `recover` 子命令、`text|json|ron` 输出格式与 `--out` 原子落盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::HubError;
use crate::json::ParsedJson;

/// Hub 离线本地化偏好存储 CLI 输出协议版本号。
pub const I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 用户语言偏好记录当前支持的模式版本号（与 Persist 层对齐）。
pub const I18N_LOCALE_PREF_SCHEMA_VERSION: u32 = 1;

/// 用户语言偏好文件标准扩展名。
pub const I18N_LOCALE_PREF_FILE_EXTENSION: &str = ".locale.pref.ron";

/// 目录下默认的用户语言偏好文件名。
pub const I18N_LOCALE_PREF_DEFAULT_FILE_NAME: &str = "locale_preferences.ron";

/// 用户语言偏好内容摘要域隔离前缀（与 Persist `LOCALE_PREF_DIGEST_DOMAIN` 逐字节对齐）。
pub const I18N_LOCALE_PREF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:i18n-locale-pref:v1\0";

/// 用户语言偏好回滚日志当前支持的模式版本号。
pub const I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// 用户语言偏好回滚日志标准扩展名。
pub const I18N_LOCALE_PREF_JOURNAL_EXTENSION: &str = ".rollback.ron";

/// 用户语言偏好回滚日志内容摘要域隔离前缀（与 Persist `LOCALE_PREF_JOURNAL_DIGEST_DOMAIN` 逐字节对齐）。
pub const I18N_LOCALE_PREF_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-pref-journal:v1\0";

/// 自定义回退链允许的最大唯一语言数量。
pub const I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES: usize = 16;

/// 字体缩放百分比允许下限（50%）。
pub const I18N_LOCALE_PREF_MIN_FONT_SCALE_PERCENT: u16 = 50;

/// 字体缩放百分比允许上限（300%）。
pub const I18N_LOCALE_PREF_MAX_FONT_SCALE_PERCENT: u16 = 300;

/// 行高百分比允许下限（100%）。
pub const I18N_LOCALE_PREF_MIN_LINE_HEIGHT_PERCENT: u16 = 100;

/// 行高百分比允许上限（250%）。
pub const I18N_LOCALE_PREF_MAX_LINE_HEIGHT_PERCENT: u16 = 250;

/// 字距偏移（千分之 em）允许下限（-0.200 em）。
pub const I18N_LOCALE_PREF_MIN_LETTER_SPACING_MILLI_EM: i16 = -200;

/// 字距偏移（千分之 em）允许上限（+0.500 em）。
pub const I18N_LOCALE_PREF_MAX_LETTER_SPACING_MILLI_EM: i16 = 500;

/// 单文件最大允许载荷字节数（2 MiB）。
pub const I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

const DIGEST_HEX_LEN: usize = 64;
const MAX_LOCALE_TAG_LEN: usize = 64;
const MAX_FONT_FAMILY_LEN: usize = 128;
const MAX_TAG_LEN: usize = 64;
const MAX_UPDATED_BY_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 领域数据结构（与 Persist `i18n_locale_pref_store.rs` 逐字段对齐）
// ============================================================================

/// 界面排版文字方向偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum I18nLocaleLayoutDirectionPreference {
    /// 按当前激活语言的脚本方向自动决定（默认）。
    #[default]
    Auto,
    /// 强制从左到右（LTR）。
    LeftToRight,
    /// 强制从右到左（RTL）。
    RightToLeft,
}

impl I18nLocaleLayoutDirectionPreference {
    /// 返回 JSON 小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::LeftToRight => "left_to_right",
            Self::RightToLeft => "right_to_left",
        }
    }

    /// 返回 RON 枚举变体标识。
    #[must_use]
    pub const fn as_ron_ident(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::LeftToRight => "LeftToRight",
            Self::RightToLeft => "RightToLeft",
        }
    }

    fn parse_ron(raw: &str) -> Result<Self, String> {
        match raw {
            "Auto" => Ok(Self::Auto),
            "LeftToRight" => Ok(Self::LeftToRight),
            "RightToLeft" => Ok(Self::RightToLeft),
            other => Err(format!("invalid RON layout_direction: {other:?}")),
        }
    }

    fn parse_json(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "left_to_right" => Ok(Self::LeftToRight),
            "right_to_left" => Ok(Self::RightToLeft),
            other => Err(format!("invalid JSON layout_direction: {other:?}")),
        }
    }
}

/// 界面默认字重偏好。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum I18nLocaleFontWeightPreference {
    /// 标准常规字重（400）。
    #[default]
    Regular,
    /// 中等字重（500）。
    Medium,
    /// 半粗字重（600）。
    SemiBold,
    /// 粗体字重（700）。
    Bold,
}

impl I18nLocaleFontWeightPreference {
    /// 返回 JSON 小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Medium => "medium",
            Self::SemiBold => "semi_bold",
            Self::Bold => "bold",
        }
    }

    /// 返回 RON 枚举变体标识。
    #[must_use]
    pub const fn as_ron_ident(self) -> &'static str {
        match self {
            Self::Regular => "Regular",
            Self::Medium => "Medium",
            Self::SemiBold => "SemiBold",
            Self::Bold => "Bold",
        }
    }

    fn parse_ron(raw: &str) -> Result<Self, String> {
        match raw {
            "Regular" => Ok(Self::Regular),
            "Medium" => Ok(Self::Medium),
            "SemiBold" => Ok(Self::SemiBold),
            "Bold" => Ok(Self::Bold),
            other => Err(format!("invalid RON font_weight: {other:?}")),
        }
    }

    fn parse_json(raw: &str) -> Result<Self, String> {
        match raw {
            "regular" => Ok(Self::Regular),
            "medium" => Ok(Self::Medium),
            "semi_bold" => Ok(Self::SemiBold),
            "bold" => Ok(Self::Bold),
            other => Err(format!("invalid JSON font_weight: {other:?}")),
        }
    }
}

/// 用户字体与排版偏好配置（全整数确定性编码）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleTypographyPreferences {
    /// 首选字体族名称（可选）。
    pub preferred_font_family: Option<String>,
    /// 字体缩放百分比（50..=300，默认 100）。
    pub font_scale_percent: u16,
    /// 行高百分比（100..=250，默认 120）。
    pub line_height_percent: u16,
    /// 字距偏移（千分之 em，-200..=500，默认 0）。
    pub letter_spacing_milli_em: i16,
    /// 排版文字方向偏好。
    pub layout_direction: I18nLocaleLayoutDirectionPreference,
    /// 默认字重偏好。
    pub font_weight: I18nLocaleFontWeightPreference,
    /// 是否启用等宽数字。
    pub tabular_numerals: bool,
    /// 是否启用字体连字。
    pub enable_ligatures: bool,
    /// 是否启用多脚本回退字体链路。
    pub enable_script_fallback: bool,
}

impl Default for I18nLocaleTypographyPreferences {
    fn default() -> Self {
        Self {
            preferred_font_family: None,
            font_scale_percent: 100,
            line_height_percent: 120,
            letter_spacing_milli_em: 0,
            layout_direction: I18nLocaleLayoutDirectionPreference::Auto,
            font_weight: I18nLocaleFontWeightPreference::Regular,
            tabular_numerals: false,
            enable_ligatures: true,
            enable_script_fallback: true,
        }
    }
}

impl I18nLocaleTypographyPreferences {
    /// 校验所有字体与排版参数是否在合法范围内。
    pub fn validate(&self) -> Result<(), String> {
        if let Some(family) = &self.preferred_font_family {
            if family.is_empty() {
                return Err(String::from(
                    "typography.preferred_font_family must not be empty",
                ));
            }
            if family.len() > MAX_FONT_FAMILY_LEN {
                return Err(format!(
                    "typography.preferred_font_family exceeds maximum length of {MAX_FONT_FAMILY_LEN} bytes"
                ));
            }
            if family.trim() != family {
                return Err(String::from(
                    "typography.preferred_font_family must not have leading or trailing whitespace",
                ));
            }
            if family.chars().any(char::is_control) {
                return Err(String::from(
                    "typography.preferred_font_family must not contain control characters",
                ));
            }
        }

        if !(I18N_LOCALE_PREF_MIN_FONT_SCALE_PERCENT..=I18N_LOCALE_PREF_MAX_FONT_SCALE_PERCENT)
            .contains(&self.font_scale_percent)
        {
            return Err(format!(
                "typography.font_scale_percent {} out of range {}..={}",
                self.font_scale_percent,
                I18N_LOCALE_PREF_MIN_FONT_SCALE_PERCENT,
                I18N_LOCALE_PREF_MAX_FONT_SCALE_PERCENT
            ));
        }

        if !(I18N_LOCALE_PREF_MIN_LINE_HEIGHT_PERCENT..=I18N_LOCALE_PREF_MAX_LINE_HEIGHT_PERCENT)
            .contains(&self.line_height_percent)
        {
            return Err(format!(
                "typography.line_height_percent {} out of range {}..={}",
                self.line_height_percent,
                I18N_LOCALE_PREF_MIN_LINE_HEIGHT_PERCENT,
                I18N_LOCALE_PREF_MAX_LINE_HEIGHT_PERCENT
            ));
        }

        if !(I18N_LOCALE_PREF_MIN_LETTER_SPACING_MILLI_EM
            ..=I18N_LOCALE_PREF_MAX_LETTER_SPACING_MILLI_EM)
            .contains(&self.letter_spacing_milli_em)
        {
            return Err(format!(
                "typography.letter_spacing_milli_em {} out of range {}..={}",
                self.letter_spacing_milli_em,
                I18N_LOCALE_PREF_MIN_LETTER_SPACING_MILLI_EM,
                I18N_LOCALE_PREF_MAX_LETTER_SPACING_MILLI_EM
            ));
        }

        Ok(())
    }
}

/// 版本化用户语言与回退链偏好记录（与 Persist `LocalePreferenceRecord` 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePreferenceRecord {
    /// 模式版本号（当前固定为 [`I18N_LOCALE_PREF_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 单调递增修订号（从 1 开始）。
    pub revision: u64,
    /// 主语言 BCP-47 标签。
    pub primary_locale: String,
    /// 用户自定义有序回退链（规范化后不含主语言且无重复项）。
    pub fallback_chain: Vec<String>,
    /// 字体与排版偏好配置。
    pub typography: I18nLocaleTypographyPreferences,
    /// 确定性有序扩展标签集合。
    pub tags: BTreeSet<String>,
    /// 可选的写入来源或用户标识。
    pub updated_by: Option<String>,
}

impl I18nLocalePreferenceRecord {
    /// 构造默认修订号为 1 的用户语言偏好记录。
    #[must_use]
    pub fn new(primary_locale: impl Into<String>) -> Self {
        Self {
            schema_version: I18N_LOCALE_PREF_SCHEMA_VERSION,
            revision: 1,
            primary_locale: primary_locale.into(),
            fallback_chain: Vec::new(),
            typography: I18nLocaleTypographyPreferences::default(),
            tags: BTreeSet::new(),
            updated_by: None,
        }
    }

    /// 执行规范化与全量语义校验。
    pub fn normalize(&self) -> Result<Self, String> {
        if self.schema_version != I18N_LOCALE_PREF_SCHEMA_VERSION {
            return Err(format!(
                "unsupported locale_pref schema_version {} (expected {I18N_LOCALE_PREF_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.revision == 0 {
            return Err(String::from("invalid revision 0 (must be >= 1)"));
        }

        let canonical_primary = validate_bcp47_locale(&self.primary_locale, "primary_locale")?;
        let mut seen = BTreeSet::new();
        seen.insert(canonical_primary.clone());

        let mut canonical_fallbacks = Vec::with_capacity(self.fallback_chain.len());
        for (idx, raw_locale) in self.fallback_chain.iter().enumerate() {
            let field = format!("fallback_chain[{idx}]");
            let canonical_fb = validate_bcp47_locale(raw_locale, &field)?;
            if seen.insert(canonical_fb.clone()) {
                canonical_fallbacks.push(canonical_fb);
            }
        }

        if canonical_fallbacks.len() > I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES {
            return Err(format!(
                "fallback_chain length {} exceeds maximum allowed {I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES}",
                canonical_fallbacks.len()
            ));
        }

        self.typography.validate()?;
        validate_tags(&self.tags)?;
        if let Some(updated_by) = &self.updated_by {
            validate_updated_by(updated_by)?;
        }

        Ok(Self {
            schema_version: self.schema_version,
            revision: self.revision,
            primary_locale: canonical_primary,
            fallback_chain: canonical_fallbacks,
            typography: self.typography.clone(),
            tags: self.tags.clone(),
            updated_by: self.updated_by.clone(),
        })
    }

    /// 执行严格校验（不静默去重或改写大小写）。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != I18N_LOCALE_PREF_SCHEMA_VERSION {
            return Err(format!(
                "unsupported locale_pref schema_version {} (expected {I18N_LOCALE_PREF_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.revision == 0 {
            return Err(String::from("invalid revision 0 (must be >= 1)"));
        }

        let canonical_primary = validate_bcp47_locale(&self.primary_locale, "primary_locale")?;
        if self.primary_locale != canonical_primary {
            return Err(format!(
                "non-canonical BCP-47 locale in primary_locale: got {:?}, expected {canonical_primary:?}",
                self.primary_locale
            ));
        }

        if self.fallback_chain.len() > I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES {
            return Err(format!(
                "fallback_chain length {} exceeds maximum allowed {I18N_LOCALE_PREF_MAX_CUSTOM_FALLBACK_LOCALES}",
                self.fallback_chain.len()
            ));
        }

        let mut seen = BTreeSet::new();
        for (idx, raw_locale) in self.fallback_chain.iter().enumerate() {
            let field = format!("fallback_chain[{idx}]");
            let canonical_fb = validate_bcp47_locale(raw_locale, &field)?;
            if raw_locale != &canonical_fb {
                return Err(format!(
                    "non-canonical BCP-47 locale in {field}: got {raw_locale:?}, expected {canonical_fb:?}"
                ));
            }
            if canonical_fb == canonical_primary {
                return Err(format!(
                    "fallback_chain must not contain primary_locale {canonical_fb:?}"
                ));
            }
            if !seen.insert(canonical_fb.clone()) {
                return Err(format!(
                    "duplicate locale {canonical_fb:?} in fallback_chain"
                ));
            }
        }

        self.typography.validate()?;
        validate_tags(&self.tags)?;
        if let Some(updated_by) = &self.updated_by {
            validate_updated_by(updated_by)?;
        }

        Ok(())
    }

    /// 返回生效的完整有序语言解析链：`[primary_locale, fallback_chain...]`。
    pub fn effective_locale_chain(&self) -> Result<Vec<String>, String> {
        let normalized = self.normalize()?;
        let mut chain = Vec::with_capacity(1 + normalized.fallback_chain.len());
        chain.push(normalized.primary_locale);
        chain.extend(normalized.fallback_chain);
        Ok(chain)
    }

    /// 序列化为与 Persist 层逐字节一致的规范 LF RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, String> {
        serialize_i18n_locale_pref_to_canonical_ron(self)
    }

    /// 序列化为与 Persist 层逐字节一致的规范 LF JSON 文本。
    pub fn to_canonical_json(&self) -> Result<String, String> {
        serialize_i18n_locale_pref_to_canonical_json(self)
    }

    /// 计算与 Persist 层逐字节一致的 64 字符小写十六进制域隔离 BLAKE3 摘要。
    pub fn compute_digest_hex(&self) -> Result<String, String> {
        compute_i18n_locale_pref_digest_hex(self)
    }
}

/// 用户语言偏好原子保存回滚日志的事务状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nLocalePrefJournalState {
    /// 已持久化前置状态快照，准备覆盖写入目标文件。
    Prepared,
    /// 目标文件已原子落盘并通过回读指纹校验。
    Committed,
    /// 写入或校验期间发生故障，已依据回滚日志恢复前置状态。
    RolledBack,
}

impl I18nLocalePrefJournalState {
    /// 返回稳定的小写蛇形字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    /// 返回 RON 枚举变体标识。
    #[must_use]
    pub const fn as_ron_ident(self) -> &'static str {
        match self {
            Self::Prepared => "Prepared",
            Self::Committed => "Committed",
            Self::RolledBack => "RolledBack",
        }
    }

    fn parse_ron(raw: &str) -> Result<Self, String> {
        match raw {
            "Prepared" => Ok(Self::Prepared),
            "Committed" => Ok(Self::Committed),
            "RolledBack" => Ok(Self::RolledBack),
            other => Err(format!("invalid RON journal state: {other:?}")),
        }
    }
}

/// 用户语言偏好磁盘原子保存事务的持久化回滚日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefRollbackJournal {
    /// 回滚日志模式版本号（固定为 [`I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 当前事务状态。
    pub state: I18nLocalePrefJournalState,
    /// 目标语言偏好文件路径字符串。
    pub target_path: String,
    /// 事务开始前目标文件是否已存在。
    pub had_previous_file: bool,
    /// 事务开始前目标文件的修订号（新建时为 `None`）。
    pub previous_revision: Option<u64>,
    /// 事务开始前目标文件的域隔离 BLAKE3 指纹（新建时为 `None`）。
    pub previous_digest_hex: Option<String>,
    /// 本次拟提交目标记录的修订号。
    pub target_revision: u64,
    /// 本次拟提交目标记录的域隔离 BLAKE3 指纹。
    pub target_digest_hex: String,
    /// 事务开始前目标文件的完整 UTF-8 原始快照（`had_previous_file == true` 时必填）。
    pub backup_content: Option<String>,
    /// 故障或回滚原因说明（正常提交时为 `None`）。
    pub failure_reason: Option<String>,
}

impl I18nLocalePrefRollbackJournal {
    /// 校验回滚日志版本、指纹格式及前置备份快照与前置指纹的一致性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION {
            return Err(format!(
                "unsupported locale_pref_journal schema_version {} (expected {I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.target_path.is_empty() {
            return Err(String::from("journal target_path must not be empty"));
        }
        if self.target_revision == 0 {
            return Err(String::from(
                "invalid journal target_revision 0 (must be >= 1)",
            ));
        }
        validate_digest_hex("target_digest_hex", &self.target_digest_hex)?;

        if self.had_previous_file {
            let Some(prev_rev) = self.previous_revision else {
                return Err(String::from(
                    "had_previous_file is true but previous_revision is missing",
                ));
            };
            if prev_rev == 0 {
                return Err(String::from("invalid previous_revision 0 (must be >= 1)"));
            }
            let Some(prev_digest) = &self.previous_digest_hex else {
                return Err(String::from(
                    "had_previous_file is true but previous_digest_hex is missing",
                ));
            };
            validate_digest_hex("previous_digest_hex", prev_digest)?;
            let Some(backup) = &self.backup_content else {
                return Err(String::from(
                    "had_previous_file is true but backup_content is missing",
                ));
            };
            let parsed_backup = parse_i18n_locale_pref_ron_str(backup)?;
            if parsed_backup.revision != prev_rev {
                return Err(format!(
                    "journal backup revision mismatch: expected {prev_rev}, found {}",
                    parsed_backup.revision
                ));
            }
            let actual_backup_digest = compute_i18n_locale_pref_digest_hex(&parsed_backup)?;
            if actual_backup_digest != *prev_digest {
                return Err(format!(
                    "journal backup digest mismatch: expected {prev_digest}, found {actual_backup_digest}"
                ));
            }
        } else if self.previous_revision.is_some()
            || self.previous_digest_hex.is_some()
            || self.backup_content.is_some()
        {
            return Err(String::from(
                "had_previous_file is false but previous state fields are present",
            ));
        }

        Ok(())
    }

    /// 序列化为与 Persist 层逐字节一致的规范 LF RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, String> {
        serialize_i18n_locale_pref_journal_to_canonical_ron(self)
    }

    /// 计算与 Persist 层逐字节一致的 64 字符小写十六进制域隔离 BLAKE3 摘要。
    pub fn compute_digest_hex(&self) -> Result<String, String> {
        compute_i18n_locale_pref_journal_digest_hex(self)
    }
}

// ============================================================================
// CLI 选项与报告数据结构
// ============================================================================

/// 文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nLocalePrefStoreIntegrityStatus {
    /// 有效且通过严格校验。
    Valid,
    /// 文件不存在。
    Missing,
    /// 损坏、格式非法或摘要校验失败。
    Corrupt,
}

impl I18nLocalePrefStoreIntegrityStatus {
    /// 返回稳定字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
        }
    }
}

/// CLI 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nLocalePrefStoreOutputFormat {
    /// 人类可读文本格式（默认）。
    #[default]
    Text,
    /// 确定性紧凑 JSON 格式。
    Json,
    /// 确定性规范 LF RON 格式。
    Ron,
}

impl I18nLocalePrefStoreOutputFormat {
    /// 返回稳定字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 偏好记录摘要（用于 inspect / verify / diff / audit 报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefRecordSummary {
    /// 记录 schema 版本。
    pub schema_version: u32,
    /// 修订号。
    pub revision: u64,
    /// 域隔离 BLAKE3 十六进制摘要。
    pub digest_hex: String,
    /// 主语言 BCP-47 标签。
    pub primary_locale: String,
    /// 自定义回退链。
    pub fallback_chain: Vec<String>,
    /// 生效完整语言链（主语言 + 回退链）。
    pub effective_locale_chain: Vec<String>,
    /// 排版偏好。
    pub typography: I18nLocaleTypographyPreferences,
    /// 扩展标签集合。
    pub tags: BTreeSet<String>,
    /// 写入来源标识。
    pub updated_by: Option<String>,
}

/// 回滚日志摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefJournalSummary {
    /// 回滚日志 schema 版本。
    pub schema_version: u32,
    /// 当前事务状态。
    pub state: I18nLocalePrefJournalState,
    /// 目标偏好文件路径。
    pub target_path: String,
    /// 事务前是否存在目标文件。
    pub had_previous_file: bool,
    /// 事务前修订号。
    pub previous_revision: Option<u64>,
    /// 事务前摘要。
    pub previous_digest_hex: Option<String>,
    /// 拟提交修订号。
    pub target_revision: u64,
    /// 拟提交摘要。
    pub target_digest_hex: String,
    /// 是否包含前置完整快照。
    pub has_backup_content: bool,
    /// 故障/回滚原因。
    pub failure_reason: Option<String>,
    /// 回滚日志自身域隔离 BLAKE3 摘要。
    pub journal_digest_hex: String,
}

/// 差异字段变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nLocalePrefDiffKind {
    /// 新增字段值或集合元素。
    Added,
    /// 移除字段值或集合元素。
    Removed,
    /// 修改字段值。
    Modified,
}

impl I18nLocalePrefDiffKind {
    /// 返回稳定字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// 单个字段级差异条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nLocalePrefDiffEntry {
    /// 差异字段路径。
    pub field: String,
    /// 变更类型。
    pub kind: I18nLocalePrefDiffKind,
    /// 左侧快照值摘要。
    pub left: Option<String>,
    /// 右侧快照值摘要。
    pub right: Option<String>,
}

/// 崩溃恢复结果分类（与 Persist `LocalePrefRecoveryOutcome` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nLocalePrefRecoveryOutcome {
    /// 不存在待处理的回滚日志。
    NoPendingJournal,
    /// 回滚日志已处于 `Committed` 状态且目标文件指纹核验一致。
    AlreadyCommitted,
    /// 已依据回滚日志备份快照无损恢复前置偏好文件并核验指纹一致。
    RestoredPrevious,
    /// 原先不存在偏好文件，已清理未完成的目标文件以恢复空状态。
    RemovedIncompleteTarget,
}

impl I18nLocalePrefRecoveryOutcome {
    /// 返回稳定字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoPendingJournal => "no_pending_journal",
            Self::AlreadyCommitted => "already_committed",
            Self::RestoredPrevious => "restored_previous",
            Self::RemovedIncompleteTarget => "removed_incomplete_target",
        }
    }
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreInspectOptions {
    /// 目标偏好文件路径或目录路径。
    pub path: PathBuf,
    /// 可选显式回滚日志路径。
    pub journal_path: Option<PathBuf>,
    /// 输出格式。
    pub format: I18nLocalePrefStoreOutputFormat,
    /// 可选报告原子落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreInspectReport {
    /// CLI 协议版本号。
    pub schema_version: u32,
    /// 解析后的目标偏好文件路径。
    pub target_path: String,
    /// 目标偏好文件状态。
    pub target_status: I18nLocalePrefStoreIntegrityStatus,
    /// 目标偏好记录摘要。
    pub target_summary: Option<I18nLocalePrefRecordSummary>,
    /// 目标偏好解析错误（若损坏）。
    pub target_error: Option<String>,
    /// 解析后的回滚日志路径。
    pub journal_path: String,
    /// 回滚日志状态。
    pub journal_status: I18nLocalePrefStoreIntegrityStatus,
    /// 回滚日志摘要。
    pub journal_summary: Option<I18nLocalePrefJournalSummary>,
    /// 回滚日志解析错误（若损坏）。
    pub journal_error: Option<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreVerifyOptions {
    /// 目标偏好文件路径或目录路径。
    pub path: PathBuf,
    /// 可选显式回滚日志路径。
    pub journal_path: Option<PathBuf>,
    /// 可选期望的偏好记录 BLAKE3 摘要（64 位小写十六进制）。
    pub expected_digest_hex: Option<String>,
    /// 可选期望的回滚日志 BLAKE3 摘要（64 位小写十六进制）。
    pub expected_journal_digest_hex: Option<String>,
    /// 严格模式：校验磁盘规范 LF 字节完全匹配。
    pub strict: bool,
    /// 是否允许处于 `Prepared` 状态的未提交回滚日志。
    pub allow_pending_journal: bool,
    /// 输出格式。
    pub format: I18nLocalePrefStoreOutputFormat,
    /// 可选报告原子落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreVerifyReport {
    /// CLI 协议版本号。
    pub schema_version: u32,
    /// 是否通过全部校验。
    pub ok: bool,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 目标偏好文件路径。
    pub target_path: String,
    /// 目标偏好文件状态。
    pub target_status: I18nLocalePrefStoreIntegrityStatus,
    /// 目标偏好计算摘要（解析成功时存在）。
    pub target_digest_hex: Option<String>,
    /// 目标偏好修订号（解析成功时存在）。
    pub target_revision: Option<u64>,
    /// 目标偏好字节是否符合规范 LF 格式。
    pub target_canonical_lf: bool,
    /// 回滚日志路径。
    pub journal_path: String,
    /// 回滚日志状态。
    pub journal_status: I18nLocalePrefStoreIntegrityStatus,
    /// 回滚日志计算摘要（解析成功时存在）。
    pub journal_digest_hex: Option<String>,
    /// 回滚日志状态机值（解析成功时存在）。
    pub journal_state: Option<I18nLocalePrefJournalState>,
    /// 校验失败列表（按确定性顺序）。
    pub failures: Vec<String>,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreDiffOptions {
    /// 左侧偏好快照路径。
    pub left_path: PathBuf,
    /// 右侧偏好快照路径。
    pub right_path: PathBuf,
    /// 若存在任何差异则返回审计违规退出码（148）。
    pub fail_on_change: bool,
    /// 若主语言发生变化则返回审计违规退出码（148）。
    pub fail_on_primary_locale_change: bool,
    /// 若排版配置发生变化则返回审计违规退出码（148）。
    pub fail_on_typography_change: bool,
    /// 输出格式。
    pub format: I18nLocalePrefStoreOutputFormat,
    /// 可选报告原子落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreDiffReport {
    /// CLI 协议版本号。
    pub schema_version: u32,
    /// 左侧文件路径。
    pub left_path: String,
    /// 右侧文件路径。
    pub right_path: String,
    /// 是否存在字段级差异。
    pub changed: bool,
    /// 摘要是否变化。
    pub digest_changed: bool,
    /// 策略门禁是否通过。
    pub policy_ok: bool,
    /// 左侧记录摘要。
    pub left_summary: I18nLocalePrefRecordSummary,
    /// 右侧记录摘要。
    pub right_summary: I18nLocalePrefRecordSummary,
    /// 确定性有序字段级差异条目。
    pub entries: Vec<I18nLocalePrefDiffEntry>,
    /// 策略违规说明列表。
    pub policy_violations: Vec<String>,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreAuditOptions {
    /// 目标偏好文件路径或目录路径。
    pub path: PathBuf,
    /// 可选显式回滚日志路径。
    pub journal_path: Option<PathBuf>,
    /// 允许的语言白名单（为空则不限制）。
    pub allowed_locales: BTreeSet<String>,
    /// 必须包含的回退语言集合（检查是否位于完整生效语言链中）。
    pub required_fallbacks: BTreeSet<String>,
    /// 自定义回退链最大允许长度（可选）。
    pub max_fallback_len: Option<usize>,
    /// 字体缩放下限阈值（可选）。
    pub min_font_scale_percent: Option<u16>,
    /// 字体缩放上限阈值（可选）。
    pub max_font_scale_percent: Option<u16>,
    /// 行高下限阈值（可选）。
    pub min_line_height_percent: Option<u16>,
    /// 行高上限阈值（可选）。
    pub max_line_height_percent: Option<u16>,
    /// 字距下限阈值（可选）。
    pub min_letter_spacing_milli_em: Option<i16>,
    /// 字距上限阈值（可选）。
    pub max_letter_spacing_milli_em: Option<i16>,
    /// 是否要求启用多脚本回退字体链路。
    pub require_script_fallback: bool,
    /// 是否禁止强制 RTL 排版方向。
    pub disallow_rtl: bool,
    /// 是否要求存在 `updated_by` 写入来源标识。
    pub require_updated_by: bool,
    /// 是否禁止存在未清理的异常/待恢复回滚日志（默认 `true`）。
    pub forbid_pending_journal: bool,
    /// 是否禁止存在任何残留回滚日志（包括 `Committed`/`RolledBack`）。
    pub forbid_any_journal: bool,
    /// 严格模式（等价于同时开启 `forbid_any_journal` 与 `require_script_fallback`）。
    pub strict: bool,
    /// 输出格式。
    pub format: I18nLocalePrefStoreOutputFormat,
    /// 可选报告原子落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `audit` 单项违规记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nLocalePrefAuditViolation {
    /// 稳定机器可读违规码。
    pub code: String,
    /// 涉及字段或目标。
    pub field: String,
    /// 人类可读违规说明。
    pub message: String,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreAuditReport {
    /// CLI 协议版本号。
    pub schema_version: u32,
    /// 是否完全合规。
    pub ok: bool,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 目标偏好文件路径。
    pub target_path: String,
    /// 回滚日志路径。
    pub journal_path: String,
    /// 回滚日志状态。
    pub journal_status: I18nLocalePrefStoreIntegrityStatus,
    /// 目标偏好摘要。
    pub summary: I18nLocalePrefRecordSummary,
    /// 合规违规总数。
    pub violation_count: usize,
    /// 确定性有序违规列表。
    pub violations: Vec<I18nLocalePrefAuditViolation>,
}

/// `recover` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreRecoverOptions {
    /// 目标偏好文件路径或目录路径。
    pub path: PathBuf,
    /// 可选显式回滚日志路径。
    pub journal_path: Option<PathBuf>,
    /// 仅预演不写盘。
    pub dry_run: bool,
    /// 恢复校验通过后清理回滚日志（`dry_run == false` 时生效）。
    pub cleanup_journal: bool,
    /// 输出格式。
    pub format: I18nLocalePrefStoreOutputFormat,
    /// 可选报告原子落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `recover` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePrefStoreRecoverReport {
    /// CLI 协议版本号。
    pub schema_version: u32,
    /// 是否为预演模式。
    pub dry_run: bool,
    /// 恢复结果分类。
    pub outcome: I18nLocalePrefRecoveryOutcome,
    /// 目标偏好文件路径。
    pub target_path: String,
    /// 回滚日志路径。
    pub journal_path: String,
    /// 恢复前日志状态（若存在）。
    pub previous_journal_state: Option<I18nLocalePrefJournalState>,
    /// 恢复后核验通过的目标修订号（空状态为 `None`）。
    pub verified_revision: Option<u64>,
    /// 恢复后核验通过的目标域隔离 BLAKE3 指纹（空状态为 `None`）。
    pub verified_digest_hex: Option<String>,
    /// 是否已清理回滚日志。
    pub journal_cleaned: bool,
}

// ============================================================================
// 核心算法与校验工具（与 Persist `i18n_locale_pref_store.rs` 逐字节对齐）
// ============================================================================

/// 根据目标偏好文件路径推导同目录默认回滚日志路径。
#[must_use]
pub fn i18n_locale_pref_journal_path_for(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(I18N_LOCALE_PREF_JOURNAL_EXTENSION);
    PathBuf::from(os)
}

/// 计算域隔离 BLAKE3 摘要（`domain || (len as u64).to_le_bytes() || canonical_bytes`）。
#[must_use]
pub fn compute_i18n_locale_pref_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

/// 计算偏好记录规范化后的域隔离 64 字符小写十六进制 BLAKE3 摘要。
pub fn compute_i18n_locale_pref_digest_hex(
    record: &I18nLocalePreferenceRecord,
) -> Result<String, String> {
    let canonical = serialize_i18n_locale_pref_to_canonical_ron(record)?;
    Ok(compute_i18n_locale_pref_domain_digest_hex(
        I18N_LOCALE_PREF_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// 计算回滚日志规范化后的域隔离 64 字符小写十六进制 BLAKE3 摘要。
pub fn compute_i18n_locale_pref_journal_digest_hex(
    journal: &I18nLocalePrefRollbackJournal,
) -> Result<String, String> {
    let canonical = serialize_i18n_locale_pref_journal_to_canonical_ron(journal)?;
    Ok(compute_i18n_locale_pref_domain_digest_hex(
        I18N_LOCALE_PREF_JOURNAL_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// 校验并规范化 BCP-47 语言标签（与 Persist `i18n_ron_bundle::validate_bcp47_locale` 逐分支对齐）。
pub fn validate_bcp47_locale(tag: &str, field: &str) -> Result<String, String> {
    if tag.is_empty() {
        return Err(format!(
            "invalid BCP-47 locale in {field}: must not be empty"
        ));
    }
    if tag.len() > MAX_LOCALE_TAG_LEN {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): exceeds maximum length of {MAX_LOCALE_TAG_LEN} bytes"
        ));
    }
    if !tag.is_ascii() {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): must contain only ASCII characters"
        ));
    }

    let subtags: Vec<&str> = tag.split('-').collect();
    if subtags.iter().any(|s| s.is_empty()) {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): must not contain empty subtags or leading/trailing '-'"
        ));
    }

    let primary = subtags[0];
    let primary_valid = ((2..=3).contains(&primary.len()) || (5..=8).contains(&primary.len()))
        && primary.bytes().all(|b| b.is_ascii_alphabetic());
    if !primary_valid {
        return Err(format!(
            "invalid BCP-47 locale in {field} ({tag:?}): primary language subtag {primary:?} must be 2-3 or 5-8 ASCII letters"
        ));
    }

    let mut normalized = Vec::with_capacity(subtags.len());
    normalized.push(primary.to_ascii_lowercase());

    let mut idx = 1usize;

    if idx < subtags.len()
        && subtags[idx].len() == 4
        && subtags[idx].bytes().all(|b| b.is_ascii_alphabetic())
    {
        let script = subtags[idx];
        let mut formatted = String::with_capacity(4);
        let mut chars = script.chars();
        if let Some(first) = chars.next() {
            formatted.push(first.to_ascii_uppercase());
            for ch in chars {
                formatted.push(ch.to_ascii_lowercase());
            }
        }
        normalized.push(formatted);
        idx += 1;
    }

    if idx < subtags.len() {
        let candidate = subtags[idx];
        let is_alpha_region =
            candidate.len() == 2 && candidate.bytes().all(|b| b.is_ascii_alphabetic());
        let is_numeric_region =
            candidate.len() == 3 && candidate.bytes().all(|b| b.is_ascii_digit());
        if is_alpha_region {
            normalized.push(candidate.to_ascii_uppercase());
            idx += 1;
        } else if is_numeric_region {
            normalized.push(candidate.to_owned());
            idx += 1;
        }
    }

    while idx < subtags.len() {
        let sub = subtags[idx];
        if is_valid_bcp47_variant(sub) {
            normalized.push(sub.to_ascii_lowercase());
            idx += 1;
        } else {
            break;
        }
    }

    let mut seen_extensions = BTreeSet::new();
    while idx < subtags.len() {
        let singleton = subtags[idx];
        if singleton.len() != 1 || !singleton.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): invalid subtag {singleton:?} at position {idx}"
            ));
        }
        let singleton_lower = singleton.to_ascii_lowercase();
        if singleton_lower == "x" {
            normalized.push(singleton_lower);
            idx += 1;
            if idx >= subtags.len() {
                return Err(format!(
                    "invalid BCP-47 locale in {field} ({tag:?}): private-use '-x' subtag requires at least one following subtag"
                ));
            }
            while idx < subtags.len() {
                let priv_sub = subtags[idx];
                if !(1..=8).contains(&priv_sub.len())
                    || !priv_sub.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(format!(
                        "invalid BCP-47 locale in {field} ({tag:?}): invalid private-use subtag {priv_sub:?}"
                    ));
                }
                normalized.push(priv_sub.to_ascii_lowercase());
                idx += 1;
            }
            break;
        }

        if !seen_extensions.insert(singleton_lower.clone()) {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): duplicate extension singleton {singleton_lower:?}"
            ));
        }
        normalized.push(singleton_lower);
        idx += 1;

        let mut ext_count = 0usize;
        while idx < subtags.len() {
            let ext_sub = subtags[idx];
            if ext_sub.len() == 1 {
                break;
            }
            if !(2..=8).contains(&ext_sub.len())
                || !ext_sub.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(format!(
                    "invalid BCP-47 locale in {field} ({tag:?}): invalid extension subtag {ext_sub:?}"
                ));
            }
            normalized.push(ext_sub.to_ascii_lowercase());
            ext_count += 1;
            idx += 1;
        }
        if ext_count == 0 {
            return Err(format!(
                "invalid BCP-47 locale in {field} ({tag:?}): extension singleton {singleton:?} requires at least one subtag"
            ));
        }
    }

    Ok(normalized.join("-"))
}

fn is_valid_bcp47_variant(sub: &str) -> bool {
    let bytes = sub.as_bytes();
    if (5..=8).contains(&bytes.len()) {
        return bytes.iter().all(u8::is_ascii_alphanumeric);
    }
    if bytes.len() == 4 {
        return bytes[0].is_ascii_digit() && bytes[1..].iter().all(u8::is_ascii_alphanumeric);
    }
    false
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid {DIGEST_HEX_LEN}-char lowercase BLAKE3 hex digest in {field} ({value:?})"
        ))
    }
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds maximum allowed {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() {
            return Err(String::from("tag must not be empty"));
        }
        if tag.len() > MAX_TAG_LEN {
            return Err(format!(
                "tag {tag:?} exceeds maximum length of {MAX_TAG_LEN} bytes"
            ));
        }
        if tag.trim() != tag {
            return Err(format!(
                "tag {tag:?} must not have leading or trailing whitespace"
            ));
        }
        let valid_chars = tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
        if !valid_chars {
            return Err(format!(
                "tag {tag:?} must contain only ASCII alphanumeric characters or '.', '_', '-', '/', ':'"
            ));
        }
    }
    Ok(())
}

fn validate_updated_by(updated_by: &str) -> Result<(), String> {
    if updated_by.is_empty() {
        return Err(String::from("updated_by must not be empty"));
    }
    if updated_by.len() > MAX_UPDATED_BY_LEN {
        return Err(format!(
            "updated_by exceeds maximum length of {MAX_UPDATED_BY_LEN} bytes"
        ));
    }
    if updated_by.trim() != updated_by {
        return Err(String::from(
            "updated_by must not have leading or trailing whitespace",
        ));
    }
    if updated_by.chars().any(char::is_control) {
        return Err(String::from(
            "updated_by must not contain control characters",
        ));
    }
    Ok(())
}

// ============================================================================
// 规范 LF RON / JSON 序列化（与 Persist `i18n_locale_pref_store.rs` 逐字节对齐）
// ============================================================================

/// 将 [`I18nLocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 RON 文本。
pub fn serialize_i18n_locale_pref_to_canonical_ron(
    record: &I18nLocalePreferenceRecord,
) -> Result<String, String> {
    let normalized = record.normalize()?;
    let mut out = String::with_capacity(512);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", normalized.schema_version);
    let _ = writeln!(out, "    revision: {},", normalized.revision);
    let _ = writeln!(
        out,
        "    primary_locale: {},",
        escape_ron_str(&normalized.primary_locale)
    );
    write_ron_string_slice_field(&mut out, 1, "fallback_chain", &normalized.fallback_chain);
    write_ron_typography_field(&mut out, 1, &normalized.typography);
    write_ron_string_set_field(&mut out, 1, "tags", &normalized.tags);
    write_ron_opt_str_field(&mut out, 1, "updated_by", normalized.updated_by.as_deref());
    out.push_str(")\n");
    Ok(out)
}

/// 将 [`I18nLocalePreferenceRecord`] 规范化并序列化为统一 LF 换行的 JSON 文本。
pub fn serialize_i18n_locale_pref_to_canonical_json(
    record: &I18nLocalePreferenceRecord,
) -> Result<String, String> {
    let normalized = record.normalize()?;
    let mut out = String::with_capacity(512);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", normalized.schema_version);
    let _ = writeln!(out, "  \"revision\": {},", normalized.revision);
    let _ = writeln!(
        out,
        "  \"primary_locale\": {},",
        escape_json(&normalized.primary_locale)
    );
    out.push_str("  \"fallback_chain\": ");
    write_pretty_json_string_slice(&mut out, &normalized.fallback_chain, 2);
    out.push_str(",\n");
    out.push_str("  \"typography\": ");
    write_pretty_json_typography(&mut out, &normalized.typography, 2);
    out.push_str(",\n");
    out.push_str("  \"tags\": ");
    write_pretty_json_string_set(&mut out, &normalized.tags, 2);
    out.push_str(",\n");
    out.push_str("  \"updated_by\": ");
    match &normalized.updated_by {
        Some(updated_by) => out.push_str(&escape_json(updated_by)),
        None => out.push_str("null"),
    }
    out.push_str("\n}\n");
    Ok(out)
}

/// 将 [`I18nLocalePrefRollbackJournal`] 序列化为统一 LF 换行的规范 RON 文本。
pub fn serialize_i18n_locale_pref_journal_to_canonical_ron(
    journal: &I18nLocalePrefRollbackJournal,
) -> Result<String, String> {
    journal.validate()?;
    let mut out = String::with_capacity(512);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", journal.schema_version);
    let _ = writeln!(out, "    state: {},", journal.state.as_ron_ident());
    let _ = writeln!(
        out,
        "    target_path: {},",
        escape_ron_str(&journal.target_path)
    );
    let _ = writeln!(out, "    had_previous_file: {},", journal.had_previous_file);
    write_ron_opt_u64_field(&mut out, 1, "previous_revision", journal.previous_revision);
    write_ron_opt_str_field(
        &mut out,
        1,
        "previous_digest_hex",
        journal.previous_digest_hex.as_deref(),
    );
    let _ = writeln!(out, "    target_revision: {},", journal.target_revision);
    let _ = writeln!(
        out,
        "    target_digest_hex: {},",
        escape_ron_str(&journal.target_digest_hex)
    );
    write_ron_opt_str_field(
        &mut out,
        1,
        "backup_content",
        journal.backup_content.as_deref(),
    );
    write_ron_opt_str_field(
        &mut out,
        1,
        "failure_reason",
        journal.failure_reason.as_deref(),
    );
    out.push_str(")\n");
    Ok(out)
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn push_spaces(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_ron_opt_str_field(out: &mut String, indent: usize, field: &str, value: Option<&str>) {
    push_indent(out, indent);
    match value {
        Some(v) => {
            let _ = writeln!(out, "{field}: Some({}),", escape_ron_str(v));
        }
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
    }
}

fn write_ron_opt_u64_field(out: &mut String, indent: usize, field: &str, value: Option<u64>) {
    push_indent(out, indent);
    match value {
        Some(v) => {
            let _ = writeln!(out, "{field}: Some({v}),");
        }
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
    }
}

fn write_ron_string_slice_field(out: &mut String, indent: usize, field: &str, items: &[String]) {
    push_indent(out, indent);
    if items.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in items {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{},", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn write_ron_string_set_field(
    out: &mut String,
    indent: usize,
    field: &str,
    items: &BTreeSet<String>,
) {
    push_indent(out, indent);
    if items.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in items {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "{},", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn write_ron_typography_field(
    out: &mut String,
    indent: usize,
    typography: &I18nLocaleTypographyPreferences,
) {
    push_indent(out, indent);
    out.push_str("typography: (\n");
    write_ron_opt_str_field(
        out,
        indent + 1,
        "preferred_font_family",
        typography.preferred_font_family.as_deref(),
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "font_scale_percent: {},",
        typography.font_scale_percent
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "line_height_percent: {},",
        typography.line_height_percent
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "letter_spacing_milli_em: {},",
        typography.letter_spacing_milli_em
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "layout_direction: {},",
        typography.layout_direction.as_ron_ident()
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "font_weight: {},",
        typography.font_weight.as_ron_ident()
    );
    push_indent(out, indent + 1);
    let _ = writeln!(out, "tabular_numerals: {},", typography.tabular_numerals);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "enable_ligatures: {},", typography.enable_ligatures);
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "enable_script_fallback: {},",
        typography.enable_script_fallback
    );
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_pretty_json_string_slice(out: &mut String, values: &[String], indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        push_spaces(out, indent + 2);
        out.push_str(&escape_json(item));
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    push_spaces(out, indent);
    out.push(']');
}

fn write_pretty_json_string_set(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        push_spaces(out, indent + 2);
        out.push_str(&escape_json(item));
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    push_spaces(out, indent);
    out.push(']');
}

fn write_pretty_json_typography(
    out: &mut String,
    typography: &I18nLocaleTypographyPreferences,
    indent: usize,
) {
    out.push_str("{\n");
    push_spaces(out, indent + 2);
    out.push_str("\"preferred_font_family\": ");
    match &typography.preferred_font_family {
        Some(family) => out.push_str(&escape_json(family)),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"font_scale_percent\": {},",
        typography.font_scale_percent
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"line_height_percent\": {},",
        typography.line_height_percent
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"letter_spacing_milli_em\": {},",
        typography.letter_spacing_milli_em
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"layout_direction\": {},",
        escape_json(typography.layout_direction.as_str())
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"font_weight\": {},",
        escape_json(typography.font_weight.as_str())
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"tabular_numerals\": {},",
        typography.tabular_numerals
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"enable_ligatures\": {},",
        typography.enable_ligatures
    );

    push_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"enable_script_fallback\": {}",
        typography.enable_script_fallback
    );

    push_spaces(out, indent);
    out.push('}');
}

fn escape_ron_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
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
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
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
    out
}

// ============================================================================
// 严格离线 RON 解析器（零新依赖，支持有符号整数与嵌套上限防护）
// ============================================================================

enum RonVal {
    Bool(bool),
    Uint(u64),
    Int(i64),
    Str(String),
    Ident(String),
    None,
    Some(Box<Self>),
    Seq(Vec<Self>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(String::from("unterminated RON block comment"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn enter_nesting(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded max {MAX_RON_NESTING_DEPTH}"
            ));
        }
        Ok(())
    }

    fn exit_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        let b = self
            .peek()
            .ok_or_else(|| String::from("unexpected EOF in RON"))?;
        match b {
            b'"' => self.parse_string().map(RonVal::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_seq(),
            b'-' => self.parse_signed_int().map(RonVal::Int),
            b'0'..=b'9' => self.parse_uint().map(RonVal::Uint),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonVal::Bool(true)),
                    "false" => Ok(RonVal::Bool(false)),
                    "None" => Ok(RonVal::None),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(String::from("expected '(' after Some"));
                        }
                        self.pos += 1;
                        self.enter_nesting()?;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() != Some(b')') {
                            return Err(String::from("expected ')' after Some(...)"));
                        }
                        self.pos += 1;
                        self.exit_nesting();
                        Ok(RonVal::Some(Box::new(inner)))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonVal::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} at RON offset {}",
                self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at RON offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| String::from("unterminated RON string escape"))?;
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
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|_| String::from("invalid utf-8 in \\u escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid hex {hex:?} in \\u escape"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                        out.push(ch);
                    }
                    other => return Err(format!("unsupported RON escape \\{}", other as char)),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid utf-8 in RON string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in RON integer"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|err| format!("invalid RON u64 {raw:?}: {err}"))
    }

    fn parse_signed_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!(
                "expected digit after '-' at RON offset {}",
                self.pos
            ));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in RON signed integer"))?
            .replace('_', "");
        raw.parse::<i64>()
            .map_err(|err| format!("invalid RON i64 {raw:?}: {err}"))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in RON identifier"))?;
        Ok(s.to_owned())
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'(') {
            return Err(format!("expected '(' at RON offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_nesting()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after field {key:?}"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field {key:?}"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Struct(fields));
            }
            return Err(format!(
                "expected ',' or ')' in RON struct at offset {}",
                self.pos
            ));
        }
    }

    fn parse_seq(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'[') {
            return Err(format!("expected '[' at RON offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_nesting()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                continue;
            }
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.exit_nesting();
                return Ok(RonVal::Seq(items));
            }
            return Err(format!(
                "expected ',' or ']' in RON seq at offset {}",
                self.pos
            ));
        }
    }
}

/// 从 RON 文本严格解析并校验 [`I18nLocalePreferenceRecord`]。
pub fn parse_i18n_locale_pref_ron_str(input: &str) -> Result<I18nLocalePreferenceRecord, String> {
    if input.len() > I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload size {} exceeds max {I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing RON tokens at offset {}",
            parser.pos
        ));
    }
    let record = decode_record_from_ron(&root)?;
    record.validate()?;
    Ok(record)
}

/// 从 RON 文本严格解析并校验 [`I18nLocalePrefRollbackJournal`]。
pub fn parse_i18n_locale_pref_journal_ron_str(
    input: &str,
) -> Result<I18nLocalePrefRollbackJournal, String> {
    if input.len() > I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "journal RON payload size {} exceeds max {I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing RON tokens in journal at offset {}",
            parser.pos
        ));
    }
    let journal = decode_journal_from_ron(&root)?;
    journal.validate()?;
    Ok(journal)
}

/// 从 JSON 文本严格解析并校验 [`I18nLocalePreferenceRecord`]。
pub fn parse_i18n_locale_pref_json_str(input: &str) -> Result<I18nLocalePreferenceRecord, String> {
    if input.len() > I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload size {} exceeds max {I18N_LOCALE_PREF_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let root = ParsedJson::parse(input).map_err(|err| format!("parse JSON failed: {err}"))?;
    let obj = root
        .as_object()
        .map_err(|_| String::from("locale pref JSON root must be an object"))?;
    json_reject_unknown_fields(
        obj,
        &[
            "schema_version",
            "revision",
            "primary_locale",
            "fallback_chain",
            "typography",
            "tags",
            "updated_by",
        ],
        "LocalePreferenceRecord",
    )?;
    let typography = match obj.get("typography") {
        Some(v) => decode_typography_from_json(v)?,
        None => I18nLocaleTypographyPreferences::default(),
    };
    let record = I18nLocalePreferenceRecord {
        schema_version: json_u32(obj, "schema_version", "LocalePreferenceRecord")?,
        revision: json_u64(obj, "revision", "LocalePreferenceRecord")?,
        primary_locale: json_str(obj, "primary_locale", "LocalePreferenceRecord")?.to_owned(),
        fallback_chain: json_opt_string_vec(obj, "fallback_chain", "LocalePreferenceRecord")?,
        typography,
        tags: json_opt_string_set(obj, "tags", "LocalePreferenceRecord")?,
        updated_by: json_opt_str(obj, "updated_by", "LocalePreferenceRecord")?,
    };
    record.validate()?;
    Ok(record)
}

/// 根据内容自动按 JSON 或 RON 严格解析偏好记录。
pub fn parse_i18n_locale_pref_auto_str(input: &str) -> Result<I18nLocalePreferenceRecord, String> {
    if input.trim_start().starts_with('{') {
        parse_i18n_locale_pref_json_str(input)
    } else {
        parse_i18n_locale_pref_ron_str(input)
    }
}

/// 将已校验偏好记录以规范 LF RON 原子写入磁盘。
pub fn save_i18n_locale_pref_record(
    target_path: &Path,
    record: &I18nLocalePreferenceRecord,
) -> Result<(), String> {
    let encoded = serialize_i18n_locale_pref_to_canonical_ron(record)?;
    atomic_write_text(target_path, &encoded)
}

/// 将已校验回滚日志以规范 LF RON 原子写入磁盘。
pub fn save_i18n_locale_pref_journal(
    journal_path: &Path,
    journal: &I18nLocalePrefRollbackJournal,
) -> Result<(), String> {
    let encoded = serialize_i18n_locale_pref_journal_to_canonical_ron(journal)?;
    atomic_write_text(journal_path, &encoded)
}

fn ron_expect_struct<'a>(
    val: &'a RonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonVal>, String> {
    match val {
        RonVal::Struct(map) => Ok(map),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_reject_unknown_fields(
    map: &BTreeMap<String, RonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown RON field {k:?}"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonVal>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonVal, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required RON field {field:?}"))
}

fn ron_as_str<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON string")),
    }
}

fn ron_as_ident<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON enum variant ident")),
    }
}

fn ron_as_u64(val: &RonVal, ctx: &str) -> Result<u64, String> {
    match val {
        RonVal::Uint(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected RON unsigned integer")),
    }
}

fn ron_as_u32(val: &RonVal, ctx: &str) -> Result<u32, String> {
    let n = ron_as_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows u32"))
}

fn ron_as_u16(val: &RonVal, ctx: &str) -> Result<u16, String> {
    let n = ron_as_u64(val, ctx)?;
    u16::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows u16"))
}

fn ron_as_i16(val: &RonVal, ctx: &str) -> Result<i16, String> {
    match val {
        RonVal::Uint(n) => {
            i16::try_from(*n).map_err(|_| format!("{ctx}: integer {n} overflows i16"))
        }
        RonVal::Int(n) => {
            i16::try_from(*n).map_err(|_| format!("{ctx}: integer {n} overflows i16"))
        }
        _ => Err(format!("{ctx}: expected RON signed integer")),
    }
}

fn ron_as_bool(val: &RonVal, ctx: &str) -> Result<bool, String> {
    match val {
        RonVal::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected RON bool")),
    }
}

fn ron_as_opt_str(val: &RonVal, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_as_str(inner, ctx)?.to_owned())),
        _ => Err(format!("{ctx}: expected RON Option<String>")),
    }
}

fn ron_as_opt_u64(val: &RonVal, ctx: &str) -> Result<Option<u64>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_as_u64(inner, ctx)?)),
        _ => Err(format!("{ctx}: expected RON Option<u64>")),
    }
}

fn ron_as_string_vec(val: &RonVal, ctx: &str) -> Result<Vec<String>, String> {
    let RonVal::Seq(items) = val else {
        return Err(format!("{ctx}: expected RON sequence"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(ron_as_str(item, ctx)?.to_owned());
    }
    Ok(out)
}

fn ron_as_string_set(val: &RonVal, ctx: &str) -> Result<BTreeSet<String>, String> {
    let vec = ron_as_string_vec(val, ctx)?;
    Ok(vec.into_iter().collect())
}

fn decode_typography_from_ron(val: &RonVal) -> Result<I18nLocaleTypographyPreferences, String> {
    let m = ron_expect_struct(val, "typography")?;
    ron_reject_unknown_fields(
        m,
        &[
            "preferred_font_family",
            "font_scale_percent",
            "line_height_percent",
            "letter_spacing_milli_em",
            "layout_direction",
            "font_weight",
            "tabular_numerals",
            "enable_ligatures",
            "enable_script_fallback",
        ],
        "typography",
    )?;
    let preferred_font_family = match m.get("preferred_font_family") {
        Some(v) => ron_as_opt_str(v, "typography.preferred_font_family")?,
        None => None,
    };
    let layout_direction = match m.get("layout_direction") {
        Some(v) => I18nLocaleLayoutDirectionPreference::parse_ron(ron_as_ident(
            v,
            "typography.layout_direction",
        )?)?,
        None => I18nLocaleLayoutDirectionPreference::default(),
    };
    let font_weight = match m.get("font_weight") {
        Some(v) => {
            I18nLocaleFontWeightPreference::parse_ron(ron_as_ident(v, "typography.font_weight")?)?
        }
        None => I18nLocaleFontWeightPreference::default(),
    };
    let tabular_numerals = match m.get("tabular_numerals") {
        Some(v) => ron_as_bool(v, "typography.tabular_numerals")?,
        None => false,
    };
    let enable_ligatures = match m.get("enable_ligatures") {
        Some(v) => ron_as_bool(v, "typography.enable_ligatures")?,
        None => true,
    };
    let enable_script_fallback = match m.get("enable_script_fallback") {
        Some(v) => ron_as_bool(v, "typography.enable_script_fallback")?,
        None => true,
    };

    Ok(I18nLocaleTypographyPreferences {
        preferred_font_family,
        font_scale_percent: ron_as_u16(
            ron_req(m, "font_scale_percent", "typography")?,
            "typography.font_scale_percent",
        )?,
        line_height_percent: ron_as_u16(
            ron_req(m, "line_height_percent", "typography")?,
            "typography.line_height_percent",
        )?,
        letter_spacing_milli_em: ron_as_i16(
            ron_req(m, "letter_spacing_milli_em", "typography")?,
            "typography.letter_spacing_milli_em",
        )?,
        layout_direction,
        font_weight,
        tabular_numerals,
        enable_ligatures,
        enable_script_fallback,
    })
}

fn decode_record_from_ron(root: &RonVal) -> Result<I18nLocalePreferenceRecord, String> {
    let m = ron_expect_struct(root, "LocalePreferenceRecord")?;
    ron_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "revision",
            "primary_locale",
            "fallback_chain",
            "typography",
            "tags",
            "updated_by",
        ],
        "LocalePreferenceRecord",
    )?;
    let fallback_chain = match m.get("fallback_chain") {
        Some(v) => ron_as_string_vec(v, "LocalePreferenceRecord.fallback_chain")?,
        None => Vec::new(),
    };
    let typography = match m.get("typography") {
        Some(v) => decode_typography_from_ron(v)?,
        None => I18nLocaleTypographyPreferences::default(),
    };
    let tags = match m.get("tags") {
        Some(v) => ron_as_string_set(v, "LocalePreferenceRecord.tags")?,
        None => BTreeSet::new(),
    };
    let updated_by = match m.get("updated_by") {
        Some(v) => ron_as_opt_str(v, "LocalePreferenceRecord.updated_by")?,
        None => None,
    };

    Ok(I18nLocalePreferenceRecord {
        schema_version: ron_as_u32(
            ron_req(m, "schema_version", "LocalePreferenceRecord")?,
            "LocalePreferenceRecord.schema_version",
        )?,
        revision: ron_as_u64(
            ron_req(m, "revision", "LocalePreferenceRecord")?,
            "LocalePreferenceRecord.revision",
        )?,
        primary_locale: ron_as_str(
            ron_req(m, "primary_locale", "LocalePreferenceRecord")?,
            "LocalePreferenceRecord.primary_locale",
        )?
        .to_owned(),
        fallback_chain,
        typography,
        tags,
        updated_by,
    })
}

fn decode_journal_from_ron(root: &RonVal) -> Result<I18nLocalePrefRollbackJournal, String> {
    let m = ron_expect_struct(root, "LocalePrefRollbackJournal")?;
    ron_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "state",
            "target_path",
            "had_previous_file",
            "previous_revision",
            "previous_digest_hex",
            "target_revision",
            "target_digest_hex",
            "backup_content",
            "failure_reason",
        ],
        "LocalePrefRollbackJournal",
    )?;
    let previous_revision = match m.get("previous_revision") {
        Some(v) => ron_as_opt_u64(v, "LocalePrefRollbackJournal.previous_revision")?,
        None => None,
    };
    let previous_digest_hex = match m.get("previous_digest_hex") {
        Some(v) => ron_as_opt_str(v, "LocalePrefRollbackJournal.previous_digest_hex")?,
        None => None,
    };
    let backup_content = match m.get("backup_content") {
        Some(v) => ron_as_opt_str(v, "LocalePrefRollbackJournal.backup_content")?,
        None => None,
    };
    let failure_reason = match m.get("failure_reason") {
        Some(v) => ron_as_opt_str(v, "LocalePrefRollbackJournal.failure_reason")?,
        None => None,
    };

    Ok(I18nLocalePrefRollbackJournal {
        schema_version: ron_as_u32(
            ron_req(m, "schema_version", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.schema_version",
        )?,
        state: I18nLocalePrefJournalState::parse_ron(ron_as_ident(
            ron_req(m, "state", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.state",
        )?)?,
        target_path: ron_as_str(
            ron_req(m, "target_path", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.target_path",
        )?
        .to_owned(),
        had_previous_file: ron_as_bool(
            ron_req(m, "had_previous_file", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.had_previous_file",
        )?,
        previous_revision,
        previous_digest_hex,
        target_revision: ron_as_u64(
            ron_req(m, "target_revision", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.target_revision",
        )?,
        target_digest_hex: ron_as_str(
            ron_req(m, "target_digest_hex", "LocalePrefRollbackJournal")?,
            "LocalePrefRollbackJournal.target_digest_hex",
        )?
        .to_owned(),
        backup_content,
        failure_reason,
    })
}

fn json_reject_unknown_fields(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown JSON field {k:?}"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(field)
        .ok_or_else(|| format!("{ctx}: missing required JSON field {field:?}"))
}

fn json_u64(obj: &BTreeMap<String, ParsedJson>, field: &str, ctx: &str) -> Result<u64, String> {
    json_req(obj, field, ctx)?
        .as_u64()
        .map_err(|_| format!("{ctx}.{field}: expected unsigned integer"))
}

fn json_u32(obj: &BTreeMap<String, ParsedJson>, field: &str, ctx: &str) -> Result<u32, String> {
    let raw = json_u64(obj, field, ctx)?;
    u32::try_from(raw).map_err(|_| format!("{ctx}.{field}: integer {raw} overflows u32"))
}

fn json_u16(obj: &BTreeMap<String, ParsedJson>, field: &str, ctx: &str) -> Result<u16, String> {
    let raw = json_u64(obj, field, ctx)?;
    u16::try_from(raw).map_err(|_| format!("{ctx}.{field}: integer {raw} overflows u16"))
}

fn json_i16(obj: &BTreeMap<String, ParsedJson>, field: &str, ctx: &str) -> Result<i16, String> {
    let val = json_req(obj, field, ctx)?;
    if let Ok(v) = val.as_i64() {
        i16::try_from(v).map_err(|_| format!("{ctx}.{field}: integer {v} overflows i16"))
    } else if let Ok(v) = val.as_u64() {
        i16::try_from(v).map_err(|_| format!("{ctx}.{field}: integer {v} overflows i16"))
    } else {
        Err(format!("{ctx}.{field}: expected integer"))
    }
}

fn json_bool(obj: &BTreeMap<String, ParsedJson>, field: &str, ctx: &str) -> Result<bool, String> {
    json_req(obj, field, ctx)?
        .as_bool()
        .map_err(|_| format!("{ctx}.{field}: expected boolean"))
}

fn json_str<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    json_req(obj, field, ctx)?
        .as_str()
        .map_err(|_| format!("{ctx}.{field}: expected string"))
}

fn json_opt_str(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<Option<String>, String> {
    match obj.get(field) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| format!("{ctx}.{field}: expected string or null")),
    }
}

fn json_opt_string_vec(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<Vec<String>, String> {
    let Some(val) = obj.get(field) else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .map_err(|_| format!("{ctx}.{field}: expected array of strings"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map_err(|_| format!("{ctx}.{field}: expected string item"))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn json_opt_string_set(
    obj: &BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<BTreeSet<String>, String> {
    Ok(json_opt_string_vec(obj, field, ctx)?.into_iter().collect())
}

fn decode_typography_from_json(
    value: &ParsedJson,
) -> Result<I18nLocaleTypographyPreferences, String> {
    let obj = value
        .as_object()
        .map_err(|_| String::from("typography must be a JSON object"))?;
    json_reject_unknown_fields(
        obj,
        &[
            "preferred_font_family",
            "font_scale_percent",
            "line_height_percent",
            "letter_spacing_milli_em",
            "layout_direction",
            "font_weight",
            "tabular_numerals",
            "enable_ligatures",
            "enable_script_fallback",
        ],
        "LocaleTypographyPreferences",
    )?;
    let layout_direction = I18nLocaleLayoutDirectionPreference::parse_json(json_str(
        obj,
        "layout_direction",
        "LocaleTypographyPreferences",
    )?)?;
    let font_weight = I18nLocaleFontWeightPreference::parse_json(json_str(
        obj,
        "font_weight",
        "LocaleTypographyPreferences",
    )?)?;
    Ok(I18nLocaleTypographyPreferences {
        preferred_font_family: json_opt_str(
            obj,
            "preferred_font_family",
            "LocaleTypographyPreferences",
        )?,
        font_scale_percent: json_u16(obj, "font_scale_percent", "LocaleTypographyPreferences")?,
        line_height_percent: json_u16(obj, "line_height_percent", "LocaleTypographyPreferences")?,
        letter_spacing_milli_em: json_i16(
            obj,
            "letter_spacing_milli_em",
            "LocaleTypographyPreferences",
        )?,
        layout_direction,
        font_weight,
        tabular_numerals: json_bool(obj, "tabular_numerals", "LocaleTypographyPreferences")?,
        enable_ligatures: json_bool(obj, "enable_ligatures", "LocaleTypographyPreferences")?,
        enable_script_fallback: json_bool(
            obj,
            "enable_script_fallback",
            "LocaleTypographyPreferences",
        )?,
    })
}

// ============================================================================
// 路径解析、摘要构造与原子写入辅助
// ============================================================================

fn resolve_target_and_journal_paths(
    path: &Path,
    explicit_journal: Option<&Path>,
) -> (PathBuf, PathBuf) {
    let target_path = if path.is_dir() {
        path.join(I18N_LOCALE_PREF_DEFAULT_FILE_NAME)
    } else {
        path.to_path_buf()
    };
    let journal_path = match explicit_journal {
        Some(j) => j.to_path_buf(),
        None => i18n_locale_pref_journal_path_for(&target_path),
    };
    (target_path, journal_path)
}

fn summarize_record(
    record: &I18nLocalePreferenceRecord,
) -> Result<I18nLocalePrefRecordSummary, String> {
    let digest_hex = compute_i18n_locale_pref_digest_hex(record)?;
    let effective_locale_chain = record.effective_locale_chain()?;
    Ok(I18nLocalePrefRecordSummary {
        schema_version: record.schema_version,
        revision: record.revision,
        digest_hex,
        primary_locale: record.primary_locale.clone(),
        fallback_chain: record.fallback_chain.clone(),
        effective_locale_chain,
        typography: record.typography.clone(),
        tags: record.tags.clone(),
        updated_by: record.updated_by.clone(),
    })
}

fn summarize_journal(
    journal: &I18nLocalePrefRollbackJournal,
) -> Result<I18nLocalePrefJournalSummary, String> {
    let journal_digest_hex = compute_i18n_locale_pref_journal_digest_hex(journal)?;
    Ok(I18nLocalePrefJournalSummary {
        schema_version: journal.schema_version,
        state: journal.state,
        target_path: journal.target_path.clone(),
        had_previous_file: journal.had_previous_file,
        previous_revision: journal.previous_revision,
        previous_digest_hex: journal.previous_digest_hex.clone(),
        target_revision: journal.target_revision,
        target_digest_hex: journal.target_digest_hex.clone(),
        has_backup_content: journal.backup_content.is_some(),
        failure_reason: journal.failure_reason.clone(),
        journal_digest_hex,
    })
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| format!("create parent dir {} failed: {err}", parent.display()))?;

    let seq = ATOMIC_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("locale_pref");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    let mut file = fs::File::create(&tmp_path)
        .map_err(|err| format!("create temp file {} failed: {err}", tmp_path.display()))?;
    if let Err(err) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "write temp file {} failed: {err}",
            tmp_path.display()
        ));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "atomic rename {} -> {} failed: {err}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

// ============================================================================
// 5 大核心业务函数（inspect / verify / diff / audit / recover）
// ============================================================================

/// 执行离线 `inspect`：解析并展示本地化偏好存储文件及可选回滚日志摘要。
pub fn inspect_i18n_locale_pref_store_cli(
    opts: &I18nLocalePrefStoreInspectOptions,
) -> Result<I18nLocalePrefStoreInspectReport, HubError> {
    let (target_path, journal_path) =
        resolve_target_and_journal_paths(&opts.path, opts.journal_path.as_deref());

    if !target_path.exists() && !journal_path.exists() {
        return Err(io_format_error(
            "ILPS_PATH_NOT_FOUND",
            &format!(
                "neither target file ({}) nor rollback journal ({}) exists",
                target_path.display(),
                journal_path.display()
            ),
            opts.format,
        ));
    }

    let (target_status, target_summary, target_error) = match fs::read(&target_path) {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => {
                match parse_i18n_locale_pref_auto_str(text).and_then(|rec| summarize_record(&rec)) {
                    Ok(summary) => (
                        I18nLocalePrefStoreIntegrityStatus::Valid,
                        Some(summary),
                        None,
                    ),
                    Err(err) => (I18nLocalePrefStoreIntegrityStatus::Corrupt, None, Some(err)),
                }
            }
            Err(err) => (
                I18nLocalePrefStoreIntegrityStatus::Corrupt,
                None,
                Some(format!("invalid UTF-8: {err}")),
            ),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (I18nLocalePrefStoreIntegrityStatus::Missing, None, None)
        }
        Err(err) => {
            return Err(io_format_error(
                "ILPS_IO_READ_FAILED",
                &format!("failed to read {}: {err}", target_path.display()),
                opts.format,
            ));
        }
    };

    let (journal_status, journal_summary, journal_error) = match fs::read(&journal_path) {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => match parse_i18n_locale_pref_journal_ron_str(text)
                .and_then(|j| summarize_journal(&j))
            {
                Ok(summary) => (
                    I18nLocalePrefStoreIntegrityStatus::Valid,
                    Some(summary),
                    None,
                ),
                Err(err) => (I18nLocalePrefStoreIntegrityStatus::Corrupt, None, Some(err)),
            },
            Err(err) => (
                I18nLocalePrefStoreIntegrityStatus::Corrupt,
                None,
                Some(format!("invalid UTF-8 in journal: {err}")),
            ),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            (I18nLocalePrefStoreIntegrityStatus::Missing, None, None)
        }
        Err(err) => {
            return Err(io_format_error(
                "ILPS_IO_READ_FAILED",
                &format!("failed to read journal {}: {err}", journal_path.display()),
                opts.format,
            ));
        }
    };

    Ok(I18nLocalePrefStoreInspectReport {
        schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
        target_path: target_path.display().to_string(),
        target_status,
        target_summary,
        target_error,
        journal_path: journal_path.display().to_string(),
        journal_status,
        journal_summary,
        journal_error,
    })
}

/// 执行离线 `verify`：严格反序列化、schema 版本校验、规范 LF 摘要校验与回滚日志一致性校验。
pub fn verify_i18n_locale_pref_store_cli(
    opts: &I18nLocalePrefStoreVerifyOptions,
) -> Result<I18nLocalePrefStoreVerifyReport, HubError> {
    if let Some(exp) = &opts.expected_digest_hex {
        validate_digest_hex("--expected-digest", exp)
            .map_err(|msg| io_format_error("ILPS_INVALID_ARG", &msg, opts.format))?;
    }
    if let Some(exp) = &opts.expected_journal_digest_hex {
        validate_digest_hex("--expected-journal-digest", exp)
            .map_err(|msg| io_format_error("ILPS_INVALID_ARG", &msg, opts.format))?;
    }

    let (target_path, journal_path) =
        resolve_target_and_journal_paths(&opts.path, opts.journal_path.as_deref());

    if !target_path.exists() && !journal_path.exists() {
        return Err(io_format_error(
            "ILPS_PATH_NOT_FOUND",
            &format!(
                "target preference file {} does not exist",
                target_path.display()
            ),
            opts.format,
        ));
    }

    let mut failures = Vec::new();
    let mut target_digest_hex = None;
    let mut target_revision = None;
    let mut target_canonical_lf = false;

    let target_status = match fs::read(&target_path) {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => match parse_i18n_locale_pref_auto_str(text) {
                Ok(rec) => match compute_i18n_locale_pref_digest_hex(&rec) {
                    Ok(digest) => {
                        let canonical_match = if text.trim_start().starts_with('{') {
                            rec.to_canonical_json().is_ok_and(|c| c == text)
                        } else {
                            rec.to_canonical_ron().is_ok_and(|c| c == text)
                        };
                        target_canonical_lf = canonical_match && !text.contains("\r\n");
                        if opts.strict && !target_canonical_lf {
                            failures.push(String::from(
                                "target file bytes are not in canonical LF format (--strict)",
                            ));
                        }
                        if let Some(expected) = &opts.expected_digest_hex
                            && digest != *expected
                        {
                            failures.push(format!(
                                "target digest mismatch: expected {expected}, actual {digest}"
                            ));
                        }
                        target_revision = Some(rec.revision);
                        target_digest_hex = Some(digest);
                        I18nLocalePrefStoreIntegrityStatus::Valid
                    }
                    Err(err) => {
                        failures.push(format!("failed to compute target digest: {err}"));
                        I18nLocalePrefStoreIntegrityStatus::Corrupt
                    }
                },
                Err(err) => {
                    failures.push(format!("target validation failed: {err}"));
                    I18nLocalePrefStoreIntegrityStatus::Corrupt
                }
            },
            Err(err) => {
                failures.push(format!("target file contains invalid UTF-8: {err}"));
                I18nLocalePrefStoreIntegrityStatus::Corrupt
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            I18nLocalePrefStoreIntegrityStatus::Missing
        }
        Err(err) => {
            return Err(io_format_error(
                "ILPS_IO_READ_FAILED",
                &format!("failed to read {}: {err}", target_path.display()),
                opts.format,
            ));
        }
    };

    let mut journal_digest_hex = None;
    let mut journal_state = None;
    let mut parsed_journal = None;

    let journal_status = match fs::read(&journal_path) {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => match parse_i18n_locale_pref_journal_ron_str(text) {
                Ok(journal) => match compute_i18n_locale_pref_journal_digest_hex(&journal) {
                    Ok(jdigest) => {
                        if opts.strict {
                            let canonical_ok = journal
                                .to_canonical_ron()
                                .is_ok_and(|c| c == text && !text.contains("\r\n"));
                            if !canonical_ok {
                                failures.push(String::from(
                                    "journal file bytes are not in canonical LF RON format (--strict)",
                                ));
                            }
                        }
                        if let Some(expected_j) = &opts.expected_journal_digest_hex
                            && jdigest != *expected_j
                        {
                            failures.push(format!(
                                "journal digest mismatch: expected {expected_j}, actual {jdigest}"
                            ));
                        }
                        journal_state = Some(journal.state);
                        journal_digest_hex = Some(jdigest);
                        parsed_journal = Some(journal);
                        I18nLocalePrefStoreIntegrityStatus::Valid
                    }
                    Err(err) => {
                        failures.push(format!("failed to compute journal digest: {err}"));
                        I18nLocalePrefStoreIntegrityStatus::Corrupt
                    }
                },
                Err(err) => {
                    failures.push(format!("journal validation failed: {err}"));
                    I18nLocalePrefStoreIntegrityStatus::Corrupt
                }
            },
            Err(err) => {
                failures.push(format!("journal file contains invalid UTF-8: {err}"));
                I18nLocalePrefStoreIntegrityStatus::Corrupt
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if opts.journal_path.is_some() || opts.expected_journal_digest_hex.is_some() {
                failures.push(format!(
                    "expected rollback journal {} does not exist",
                    journal_path.display()
                ));
            }
            I18nLocalePrefStoreIntegrityStatus::Missing
        }
        Err(err) => {
            return Err(io_format_error(
                "ILPS_IO_READ_FAILED",
                &format!("failed to read journal {}: {err}", journal_path.display()),
                opts.format,
            ));
        }
    };

    if let Some(journal) = &parsed_journal {
        match journal.state {
            I18nLocalePrefJournalState::Prepared => {
                if !opts.allow_pending_journal {
                    failures.push(String::from(
                        "rollback journal is in Prepared state (uncommitted/crashed transaction requires recovery)",
                    ));
                }
            }
            I18nLocalePrefJournalState::Committed => {
                if target_status != I18nLocalePrefStoreIntegrityStatus::Valid {
                    failures.push(String::from(
                        "journal state is Committed but target file is missing or corrupt",
                    ));
                } else {
                    if target_revision != Some(journal.target_revision) {
                        failures.push(format!(
                            "committed journal target_revision ({}) != disk target revision ({:?})",
                            journal.target_revision, target_revision
                        ));
                    }
                    if target_digest_hex.as_deref() != Some(journal.target_digest_hex.as_str()) {
                        failures.push(format!(
                            "committed journal target_digest_hex ({}) != disk target digest ({:?})",
                            journal.target_digest_hex, target_digest_hex
                        ));
                    }
                }
            }
            I18nLocalePrefJournalState::RolledBack => {
                if journal.had_previous_file {
                    if target_status != I18nLocalePrefStoreIntegrityStatus::Valid {
                        failures.push(String::from(
                            "rolled-back journal expects previous target file, but disk target is missing or corrupt",
                        ));
                    } else {
                        if target_revision != journal.previous_revision {
                            failures.push(format!(
                                "rolled-back journal previous_revision ({:?}) != disk target revision ({:?})",
                                journal.previous_revision, target_revision
                            ));
                        }
                        if target_digest_hex != journal.previous_digest_hex {
                            failures.push(format!(
                                "rolled-back journal previous_digest_hex ({:?}) != disk target digest ({:?})",
                                journal.previous_digest_hex, target_digest_hex
                            ));
                        }
                    }
                } else if target_status != I18nLocalePrefStoreIntegrityStatus::Missing {
                    failures.push(String::from(
                        "rolled-back journal had no previous file, but target file still exists on disk",
                    ));
                }
            }
        }
    } else if target_status == I18nLocalePrefStoreIntegrityStatus::Missing {
        failures.push(format!(
            "target preference file {} is missing",
            target_path.display()
        ));
    }

    let ok = failures.is_empty();
    Ok(I18nLocalePrefStoreVerifyReport {
        schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
        ok,
        strict: opts.strict,
        target_path: target_path.display().to_string(),
        target_status,
        target_digest_hex,
        target_revision,
        target_canonical_lf,
        journal_path: journal_path.display().to_string(),
        journal_status,
        journal_digest_hex,
        journal_state,
        failures,
    })
}

/// 计算两份偏好记录之间的确定性字段级差异。
#[must_use]
pub fn compute_i18n_locale_pref_diff_entries(
    left: &I18nLocalePreferenceRecord,
    right: &I18nLocalePreferenceRecord,
) -> Vec<I18nLocalePrefDiffEntry> {
    let mut entries = Vec::new();

    if left.schema_version != right.schema_version {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("schema_version"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(left.schema_version.to_string()),
            right: Some(right.schema_version.to_string()),
        });
    }
    if left.revision != right.revision {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("revision"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(left.revision.to_string()),
            right: Some(right.revision.to_string()),
        });
    }
    if left.primary_locale != right.primary_locale {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("primary_locale"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(left.primary_locale.clone()),
            right: Some(right.primary_locale.clone()),
        });
    }
    if left.fallback_chain != right.fallback_chain {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("fallback_chain"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(left.fallback_chain.join(",")),
            right: Some(right.fallback_chain.join(",")),
        });
    }

    let lt = &left.typography;
    let rt = &right.typography;
    if lt.preferred_font_family != rt.preferred_font_family {
        let kind = match (&lt.preferred_font_family, &rt.preferred_font_family) {
            (None, Some(_)) => I18nLocalePrefDiffKind::Added,
            (Some(_), None) => I18nLocalePrefDiffKind::Removed,
            _ => I18nLocalePrefDiffKind::Modified,
        };
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.preferred_font_family"),
            kind,
            left: lt.preferred_font_family.clone(),
            right: rt.preferred_font_family.clone(),
        });
    }
    if lt.font_scale_percent != rt.font_scale_percent {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.font_scale_percent"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.font_scale_percent.to_string()),
            right: Some(rt.font_scale_percent.to_string()),
        });
    }
    if lt.line_height_percent != rt.line_height_percent {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.line_height_percent"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.line_height_percent.to_string()),
            right: Some(rt.line_height_percent.to_string()),
        });
    }
    if lt.letter_spacing_milli_em != rt.letter_spacing_milli_em {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.letter_spacing_milli_em"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.letter_spacing_milli_em.to_string()),
            right: Some(rt.letter_spacing_milli_em.to_string()),
        });
    }
    if lt.layout_direction != rt.layout_direction {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.layout_direction"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.layout_direction.as_str().to_owned()),
            right: Some(rt.layout_direction.as_str().to_owned()),
        });
    }
    if lt.font_weight != rt.font_weight {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.font_weight"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.font_weight.as_str().to_owned()),
            right: Some(rt.font_weight.as_str().to_owned()),
        });
    }
    if lt.tabular_numerals != rt.tabular_numerals {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.tabular_numerals"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.tabular_numerals.to_string()),
            right: Some(rt.tabular_numerals.to_string()),
        });
    }
    if lt.enable_ligatures != rt.enable_ligatures {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.enable_ligatures"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.enable_ligatures.to_string()),
            right: Some(rt.enable_ligatures.to_string()),
        });
    }
    if lt.enable_script_fallback != rt.enable_script_fallback {
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("typography.enable_script_fallback"),
            kind: I18nLocalePrefDiffKind::Modified,
            left: Some(lt.enable_script_fallback.to_string()),
            right: Some(rt.enable_script_fallback.to_string()),
        });
    }

    for tag in right.tags.difference(&left.tags) {
        entries.push(I18nLocalePrefDiffEntry {
            field: format!("tags.{tag}"),
            kind: I18nLocalePrefDiffKind::Added,
            left: None,
            right: Some(tag.clone()),
        });
    }
    for tag in left.tags.difference(&right.tags) {
        entries.push(I18nLocalePrefDiffEntry {
            field: format!("tags.{tag}"),
            kind: I18nLocalePrefDiffKind::Removed,
            left: Some(tag.clone()),
            right: None,
        });
    }

    if left.updated_by != right.updated_by {
        let kind = match (&left.updated_by, &right.updated_by) {
            (None, Some(_)) => I18nLocalePrefDiffKind::Added,
            (Some(_), None) => I18nLocalePrefDiffKind::Removed,
            _ => I18nLocalePrefDiffKind::Modified,
        };
        entries.push(I18nLocalePrefDiffEntry {
            field: String::from("updated_by"),
            kind,
            left: left.updated_by.clone(),
            right: right.updated_by.clone(),
        });
    }

    entries.sort();
    entries
}

/// 执行离线 `diff`：对比两份本地化偏好快照并输出字段级差异。
pub fn diff_i18n_locale_pref_store_cli(
    opts: &I18nLocalePrefStoreDiffOptions,
) -> Result<I18nLocalePrefStoreDiffReport, HubError> {
    let left_target = if opts.left_path.is_dir() {
        opts.left_path.join(I18N_LOCALE_PREF_DEFAULT_FILE_NAME)
    } else {
        opts.left_path.clone()
    };
    let right_target = if opts.right_path.is_dir() {
        opts.right_path.join(I18N_LOCALE_PREF_DEFAULT_FILE_NAME)
    } else {
        opts.right_path.clone()
    };

    let left_rec = load_and_parse_record(&left_target, opts.format)?;
    let right_rec = load_and_parse_record(&right_target, opts.format)?;
    let left_summary = summarize_record(&left_rec)
        .map_err(|msg| io_format_error("ILPS_SUMMARIZE_FAILED", &msg, opts.format))?;
    let right_summary = summarize_record(&right_rec)
        .map_err(|msg| io_format_error("ILPS_SUMMARIZE_FAILED", &msg, opts.format))?;

    let entries = compute_i18n_locale_pref_diff_entries(&left_rec, &right_rec);
    let changed = !entries.is_empty();
    let digest_changed = left_summary.digest_hex != right_summary.digest_hex;

    let mut policy_violations = Vec::new();
    if opts.fail_on_change && changed {
        policy_violations.push(format!(
            "snapshots differ across {} field(s) (--fail-on-change)",
            entries.len()
        ));
    }
    if opts.fail_on_primary_locale_change && left_rec.primary_locale != right_rec.primary_locale {
        policy_violations.push(format!(
            "primary_locale changed from {:?} to {:?} (--fail-on-primary-locale-change)",
            left_rec.primary_locale, right_rec.primary_locale
        ));
    }
    if opts.fail_on_typography_change && left_rec.typography != right_rec.typography {
        policy_violations.push(String::from(
            "typography preferences changed (--fail-on-typography-change)",
        ));
    }

    Ok(I18nLocalePrefStoreDiffReport {
        schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
        left_path: left_target.display().to_string(),
        right_path: right_target.display().to_string(),
        changed,
        digest_changed,
        policy_ok: policy_violations.is_empty(),
        left_summary,
        right_summary,
        entries,
        policy_violations,
    })
}

/// 执行离线 `audit`：按可配置语言白名单、必需回退语言、排版边界与回滚日志规则审计。
pub fn audit_i18n_locale_pref_store_cli(
    opts: &I18nLocalePrefStoreAuditOptions,
) -> Result<I18nLocalePrefStoreAuditReport, HubError> {
    let mut canonical_allowed = BTreeSet::new();
    for raw in &opts.allowed_locales {
        let canon = validate_bcp47_locale(raw, "--allowed-locale")
            .map_err(|msg| io_format_error("ILPS_INVALID_ARG", &msg, opts.format))?;
        canonical_allowed.insert(canon);
    }
    let mut canonical_required = BTreeSet::new();
    for raw in &opts.required_fallbacks {
        let canon = validate_bcp47_locale(raw, "--required-fallback")
            .map_err(|msg| io_format_error("ILPS_INVALID_ARG", &msg, opts.format))?;
        canonical_required.insert(canon);
    }
    if let (Some(min_s), Some(max_s)) = (opts.min_font_scale_percent, opts.max_font_scale_percent)
        && min_s > max_s
    {
        return Err(io_format_error(
            "ILPS_INVALID_ARG",
            &format!("--min-font-scale ({min_s}) must be <= --max-font-scale ({max_s})"),
            opts.format,
        ));
    }
    if let (Some(min_lh), Some(max_lh)) =
        (opts.min_line_height_percent, opts.max_line_height_percent)
        && min_lh > max_lh
    {
        return Err(io_format_error(
            "ILPS_INVALID_ARG",
            &format!("--min-line-height ({min_lh}) must be <= --max-line-height ({max_lh})"),
            opts.format,
        ));
    }
    if let (Some(min_ls), Some(max_ls)) = (
        opts.min_letter_spacing_milli_em,
        opts.max_letter_spacing_milli_em,
    ) && min_ls > max_ls
    {
        return Err(io_format_error(
            "ILPS_INVALID_ARG",
            &format!("--min-letter-spacing ({min_ls}) must be <= --max-letter-spacing ({max_ls})"),
            opts.format,
        ));
    }

    let (target_path, journal_path) =
        resolve_target_and_journal_paths(&opts.path, opts.journal_path.as_deref());
    let record = load_and_parse_record(&target_path, opts.format)?;
    let summary = summarize_record(&record)
        .map_err(|msg| io_format_error("ILPS_SUMMARIZE_FAILED", &msg, opts.format))?;

    let mut violations = Vec::new();

    if !canonical_allowed.is_empty() {
        if !canonical_allowed.contains(&record.primary_locale) {
            violations.push(I18nLocalePrefAuditViolation {
                code: String::from("LOCALE_NOT_ALLOWED"),
                field: String::from("primary_locale"),
                message: format!(
                    "primary_locale {:?} is not in allowed_locales",
                    record.primary_locale
                ),
            });
        }
        for (idx, fb) in record.fallback_chain.iter().enumerate() {
            if !canonical_allowed.contains(fb) {
                violations.push(I18nLocalePrefAuditViolation {
                    code: String::from("LOCALE_NOT_ALLOWED"),
                    field: format!("fallback_chain[{idx}]"),
                    message: format!("fallback locale {fb:?} is not in allowed_locales"),
                });
            }
        }
    }

    let effective_set: BTreeSet<&str> = summary
        .effective_locale_chain
        .iter()
        .map(String::as_str)
        .collect();
    for req in &canonical_required {
        if !effective_set.contains(req.as_str()) {
            violations.push(I18nLocalePrefAuditViolation {
                code: String::from("REQUIRED_FALLBACK_MISSING"),
                field: String::from("fallback_chain"),
                message: format!(
                    "required fallback locale {req:?} is missing from effective locale chain"
                ),
            });
        }
    }

    if let Some(max_fb) = opts.max_fallback_len
        && record.fallback_chain.len() > max_fb
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("FALLBACK_CHAIN_TOO_LONG"),
            field: String::from("fallback_chain"),
            message: format!(
                "fallback_chain length {} exceeds policy max {max_fb}",
                record.fallback_chain.len()
            ),
        });
    }

    if let Some(min_s) = opts.min_font_scale_percent
        && record.typography.font_scale_percent < min_s
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("FONT_SCALE_BELOW_MIN"),
            field: String::from("typography.font_scale_percent"),
            message: format!(
                "font_scale_percent {} is below policy min {min_s}",
                record.typography.font_scale_percent
            ),
        });
    }
    if let Some(max_s) = opts.max_font_scale_percent
        && record.typography.font_scale_percent > max_s
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("FONT_SCALE_ABOVE_MAX"),
            field: String::from("typography.font_scale_percent"),
            message: format!(
                "font_scale_percent {} exceeds policy max {max_s}",
                record.typography.font_scale_percent
            ),
        });
    }

    if let Some(min_lh) = opts.min_line_height_percent
        && record.typography.line_height_percent < min_lh
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("LINE_HEIGHT_BELOW_MIN"),
            field: String::from("typography.line_height_percent"),
            message: format!(
                "line_height_percent {} is below policy min {min_lh}",
                record.typography.line_height_percent
            ),
        });
    }
    if let Some(max_lh) = opts.max_line_height_percent
        && record.typography.line_height_percent > max_lh
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("LINE_HEIGHT_ABOVE_MAX"),
            field: String::from("typography.line_height_percent"),
            message: format!(
                "line_height_percent {} exceeds policy max {max_lh}",
                record.typography.line_height_percent
            ),
        });
    }

    if let Some(min_ls) = opts.min_letter_spacing_milli_em
        && record.typography.letter_spacing_milli_em < min_ls
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("LETTER_SPACING_BELOW_MIN"),
            field: String::from("typography.letter_spacing_milli_em"),
            message: format!(
                "letter_spacing_milli_em {} is below policy min {min_ls}",
                record.typography.letter_spacing_milli_em
            ),
        });
    }
    if let Some(max_ls) = opts.max_letter_spacing_milli_em
        && record.typography.letter_spacing_milli_em > max_ls
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("LETTER_SPACING_ABOVE_MAX"),
            field: String::from("typography.letter_spacing_milli_em"),
            message: format!(
                "letter_spacing_milli_em {} exceeds policy max {max_ls}",
                record.typography.letter_spacing_milli_em
            ),
        });
    }

    if (opts.require_script_fallback || opts.strict) && !record.typography.enable_script_fallback {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("SCRIPT_FALLBACK_DISABLED"),
            field: String::from("typography.enable_script_fallback"),
            message: String::from("enable_script_fallback must be true"),
        });
    }

    if opts.disallow_rtl
        && record.typography.layout_direction == I18nLocaleLayoutDirectionPreference::RightToLeft
    {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("FORCED_RTL_DISALLOWED"),
            field: String::from("typography.layout_direction"),
            message: String::from("forced right_to_left layout_direction is disallowed by policy"),
        });
    }

    if opts.require_updated_by && record.updated_by.is_none() {
        violations.push(I18nLocalePrefAuditViolation {
            code: String::from("UPDATED_BY_MISSING"),
            field: String::from("updated_by"),
            message: String::from("updated_by metadata is required by policy"),
        });
    }

    let journal_status = match fs::read(&journal_path) {
        Ok(bytes) => {
            let parsed = std::str::from_utf8(&bytes)
                .map_err(|err| format!("invalid UTF-8: {err}"))
                .and_then(parse_i18n_locale_pref_journal_ron_str);
            match parsed {
                Ok(journal) => {
                    if opts.forbid_any_journal || opts.strict {
                        violations.push(I18nLocalePrefAuditViolation {
                            code: String::from("RESIDUAL_JOURNAL_PRESENT"),
                            field: String::from("journal"),
                            message: format!(
                                "residual rollback journal present (state={})",
                                journal.state.as_str()
                            ),
                        });
                    } else if opts.forbid_pending_journal
                        && journal.state == I18nLocalePrefJournalState::Prepared
                    {
                        violations.push(I18nLocalePrefAuditViolation {
                            code: String::from("PENDING_JOURNAL_PRESENT"),
                            field: String::from("journal"),
                            message: String::from(
                                "uncleaned Prepared rollback journal detected (crash recovery needed)",
                            ),
                        });
                    }
                    I18nLocalePrefStoreIntegrityStatus::Valid
                }
                Err(err) => {
                    if opts.forbid_pending_journal || opts.forbid_any_journal || opts.strict {
                        violations.push(I18nLocalePrefAuditViolation {
                            code: String::from("CORRUPT_JOURNAL_PRESENT"),
                            field: String::from("journal"),
                            message: format!("corrupt rollback journal detected: {err}"),
                        });
                    }
                    I18nLocalePrefStoreIntegrityStatus::Corrupt
                }
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            I18nLocalePrefStoreIntegrityStatus::Missing
        }
        Err(err) => {
            return Err(io_format_error(
                "ILPS_IO_READ_FAILED",
                &format!("failed to read journal {}: {err}", journal_path.display()),
                opts.format,
            ));
        }
    };

    violations.sort();
    let violation_count = violations.len();
    Ok(I18nLocalePrefStoreAuditReport {
        schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
        ok: violation_count == 0,
        strict: opts.strict,
        target_path: target_path.display().to_string(),
        journal_path: journal_path.display().to_string(),
        journal_status,
        summary,
        violation_count,
        violations,
    })
}

/// 执行离线 `recover`：支持 `--dry-run` 预演与实际从回滚日志原子恢复/校验并可选清理日志。
pub fn recover_i18n_locale_pref_store_cli(
    opts: &I18nLocalePrefStoreRecoverOptions,
) -> Result<I18nLocalePrefStoreRecoverReport, HubError> {
    let (target_path, journal_path) =
        resolve_target_and_journal_paths(&opts.path, opts.journal_path.as_deref());

    if !journal_path.exists() {
        if !target_path.exists() {
            return Err(io_format_error(
                "ILPS_PATH_NOT_FOUND",
                &format!(
                    "neither target file ({}) nor rollback journal ({}) exists",
                    target_path.display(),
                    journal_path.display()
                ),
                opts.format,
            ));
        }
        let rec = load_and_parse_record(&target_path, opts.format)?;
        let digest = compute_i18n_locale_pref_digest_hex(&rec)
            .map_err(|msg| verify_failed_error("ILPS_DIGEST_FAILED", &msg, opts.format))?;
        return Ok(I18nLocalePrefStoreRecoverReport {
            schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
            dry_run: opts.dry_run,
            outcome: I18nLocalePrefRecoveryOutcome::NoPendingJournal,
            target_path: target_path.display().to_string(),
            journal_path: journal_path.display().to_string(),
            previous_journal_state: None,
            verified_revision: Some(rec.revision),
            verified_digest_hex: Some(digest),
            journal_cleaned: false,
        });
    }

    let raw_journal = fs::read(&journal_path).map_err(|err| {
        io_format_error(
            "ILPS_IO_READ_FAILED",
            &format!("failed to read journal {}: {err}", journal_path.display()),
            opts.format,
        )
    })?;
    let journal_text = std::str::from_utf8(&raw_journal).map_err(|err| {
        verify_failed_error(
            "ILPS_JOURNAL_CORRUPT",
            &format!(
                "journal {} is not valid UTF-8: {err}",
                journal_path.display()
            ),
            opts.format,
        )
    })?;
    let mut journal = parse_i18n_locale_pref_journal_ron_str(journal_text).map_err(|err| {
        verify_failed_error(
            "ILPS_JOURNAL_CORRUPT",
            &format!(
                "journal {} validation failed: {err}",
                journal_path.display()
            ),
            opts.format,
        )
    })?;

    let previous_journal_state = Some(journal.state);
    let effective_target = if opts.journal_path.is_some() && opts.path == journal_path {
        PathBuf::from(&journal.target_path)
    } else {
        target_path
    };

    if journal.state == I18nLocalePrefJournalState::Committed {
        verify_disk_target_matches(
            &effective_target,
            journal.target_revision,
            &journal.target_digest_hex,
        )
        .map_err(|reason| {
            verify_failed_error("ILPS_RECOVERY_VERIFY_FAILED", &reason, opts.format)
        })?;

        let mut journal_cleaned = false;
        if opts.cleanup_journal && !opts.dry_run {
            fs::remove_file(&journal_path).map_err(|err| {
                io_format_error(
                    "ILPS_IO_REMOVE_FAILED",
                    &format!("failed to remove journal {}: {err}", journal_path.display()),
                    opts.format,
                )
            })?;
            journal_cleaned = true;
        }

        return Ok(I18nLocalePrefStoreRecoverReport {
            schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
            dry_run: opts.dry_run,
            outcome: I18nLocalePrefRecoveryOutcome::AlreadyCommitted,
            target_path: effective_target.display().to_string(),
            journal_path: journal_path.display().to_string(),
            previous_journal_state,
            verified_revision: Some(journal.target_revision),
            verified_digest_hex: Some(journal.target_digest_hex),
            journal_cleaned,
        });
    }

    let (outcome, verified_revision, verified_digest_hex) = if journal.had_previous_file {
        let Some(backup_text) = journal.backup_content.clone() else {
            return Err(verify_failed_error(
                "ILPS_JOURNAL_CORRUPT",
                "missing backup_content in rollback journal",
                opts.format,
            ));
        };
        let Some(prev_rev) = journal.previous_revision else {
            return Err(verify_failed_error(
                "ILPS_JOURNAL_CORRUPT",
                "missing previous_revision in rollback journal",
                opts.format,
            ));
        };
        let Some(prev_digest) = journal.previous_digest_hex.clone() else {
            return Err(verify_failed_error(
                "ILPS_JOURNAL_CORRUPT",
                "missing previous_digest_hex in rollback journal",
                opts.format,
            ));
        };

        if !opts.dry_run {
            atomic_write_text(&effective_target, &backup_text)
                .map_err(|err| io_format_error("ILPS_IO_WRITE_FAILED", &err, opts.format))?;
            verify_disk_target_matches(&effective_target, prev_rev, &prev_digest).map_err(
                |reason| verify_failed_error("ILPS_RECOVERY_VERIFY_FAILED", &reason, opts.format),
            )?;
        }

        (
            I18nLocalePrefRecoveryOutcome::RestoredPrevious,
            Some(prev_rev),
            Some(prev_digest),
        )
    } else {
        if !opts.dry_run && effective_target.exists() {
            fs::remove_file(&effective_target).map_err(|err| {
                io_format_error(
                    "ILPS_IO_REMOVE_FAILED",
                    &format!(
                        "failed to remove incomplete target {}: {err}",
                        effective_target.display()
                    ),
                    opts.format,
                )
            })?;
        }
        (
            I18nLocalePrefRecoveryOutcome::RemovedIncompleteTarget,
            None,
            None,
        )
    };

    let mut journal_cleaned = false;
    if !opts.dry_run {
        if opts.cleanup_journal {
            fs::remove_file(&journal_path).map_err(|err| {
                io_format_error(
                    "ILPS_IO_REMOVE_FAILED",
                    &format!("failed to remove journal {}: {err}", journal_path.display()),
                    opts.format,
                )
            })?;
            journal_cleaned = true;
        } else {
            journal.state = I18nLocalePrefJournalState::RolledBack;
            if journal.failure_reason.is_none() {
                journal.failure_reason =
                    Some(String::from("recovered from prepared rollback journal"));
            }
            save_i18n_locale_pref_journal(&journal_path, &journal)
                .map_err(|err| io_format_error("ILPS_IO_WRITE_FAILED", &err, opts.format))?;
        }
    }

    Ok(I18nLocalePrefStoreRecoverReport {
        schema_version: I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION,
        dry_run: opts.dry_run,
        outcome,
        target_path: effective_target.display().to_string(),
        journal_path: journal_path.display().to_string(),
        previous_journal_state,
        verified_revision,
        verified_digest_hex,
        journal_cleaned,
    })
}

fn load_and_parse_record(
    path: &Path,
    format: I18nLocalePrefStoreOutputFormat,
) -> Result<I18nLocalePreferenceRecord, HubError> {
    let bytes = fs::read(path).map_err(|err| {
        io_format_error(
            "ILPS_IO_READ_FAILED",
            &format!("failed to read {}: {err}", path.display()),
            format,
        )
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        io_format_error(
            "ILPS_FORMAT_ERROR",
            &format!("invalid UTF-8 in {}: {err}", path.display()),
            format,
        )
    })?;
    parse_i18n_locale_pref_auto_str(text).map_err(|err| {
        io_format_error(
            "ILPS_FORMAT_ERROR",
            &format!("failed to parse {}: {err}", path.display()),
            format,
        )
    })
}

fn verify_disk_target_matches(
    path: &Path,
    expected_revision: u64,
    expected_digest_hex: &str,
) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("invalid UTF-8 in {}: {err}", path.display()))?;
    let parsed = parse_i18n_locale_pref_ron_str(text)
        .map_err(|err| format!("failed to parse {}: {err}", path.display()))?;
    if parsed.revision != expected_revision {
        return Err(format!(
            "disk revision mismatch for {}: expected {expected_revision}, got {}",
            path.display(),
            parsed.revision
        ));
    }
    let actual_digest = compute_i18n_locale_pref_digest_hex(&parsed)?;
    if actual_digest != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for {}: expected {expected_digest_hex}, got {actual_digest}",
            path.display()
        ));
    }
    Ok(())
}

// ============================================================================
// CLI 参数解析与子命令分发
// ============================================================================

/// 返回 `i18n-locale-pref-store` 子命令帮助文本。
#[must_use]
pub fn i18n_locale_pref_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub i18n-locale-pref-store inspect (<path> | --file <path> | --store <path>) [--journal <path>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub i18n-locale-pref-store verify (<path> | --file <path> | --store <path>) [--journal <path>] [--expected-digest <hex>] [--expected-journal-digest <hex>] [--strict] [--allow-pending-journal] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub i18n-locale-pref-store diff --left <path> --right <path> [--fail-on-change] [--fail-on-primary-locale-change] [--fail-on-typography-change] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub i18n-locale-pref-store audit (<path> | --file <path> | --store <path>) [--journal <path>] [--allowed-locale <bcp47>] [--required-fallback <bcp47>] [--max-fallback-len <n>] [--min-font-scale <u16>] [--max-font-scale <u16>] [--min-line-height <u16>] [--max-line-height <u16>] [--min-letter-spacing <i16>] [--max-letter-spacing <i16>] [--require-script-fallback] [--disallow-rtl] [--require-updated-by] [--allow-pending-journal] [--forbid-any-journal] [--strict] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub i18n-locale-pref-store recover (<path> | --file <path> | --store <path>) [--journal <path>] [--dry-run | --apply] [--cleanup-journal] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
    )
}

/// 分发并执行 `i18n-locale-pref-store` 子命令。
pub fn run_i18n_locale_pref_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let Some((action, rest)) = args.split_first() else {
        return Err(io_format_error(
            "ILPS_MISSING_ACTION",
            "missing action (expected inspect|verify|diff|audit|recover)",
            fallback_fmt,
        ));
    };

    match action.as_str() {
        "-h" | "--help" | "help" => Ok(i18n_locale_pref_store_usage_text().to_owned()),
        "inspect" => {
            let opts = parse_inspect_args(rest)?;
            let report = inspect_i18n_locale_pref_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest)?;
            let report = verify_i18n_locale_pref_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.ok {
                Ok(rendered)
            } else {
                Err(HubError::I18nLocalePrefStoreVerifyFailed {
                    code: "ILPS_VERIFY_FAILED",
                    report: rendered,
                })
            }
        }
        "diff" => {
            let opts = parse_diff_args(rest)?;
            let report = diff_i18n_locale_pref_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.policy_ok {
                Ok(rendered)
            } else {
                Err(HubError::I18nLocalePrefStoreAuditViolation {
                    code: "ILPS_DIFF_POLICY_VIOLATION",
                    report: rendered,
                })
            }
        }
        "audit" => {
            let opts = parse_audit_args(rest)?;
            let report = audit_i18n_locale_pref_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.ok {
                Ok(rendered)
            } else {
                Err(HubError::I18nLocalePrefStoreAuditViolation {
                    code: "ILPS_AUDIT_VIOLATION",
                    report: rendered,
                })
            }
        }
        "recover" => {
            let opts = parse_recover_args(rest)?;
            let report = recover_i18n_locale_pref_store_cli(&opts)?;
            let rendered = render_recover_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        other => Err(io_format_error(
            "ILPS_UNKNOWN_ACTION",
            &format!("unknown action {other:?} (expected inspect|verify|diff|audit|recover)"),
            fallback_fmt,
        )),
    }
}

fn detect_requested_format(args: &[String]) -> I18nLocalePrefStoreOutputFormat {
    let mut i = 0usize;
    let mut fmt = I18nLocalePrefStoreOutputFormat::Text;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => fmt = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => fmt = I18nLocalePrefStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(i + 1) {
                    if val == "json" {
                        fmt = I18nLocalePrefStoreOutputFormat::Json;
                    } else if val == "ron" {
                        fmt = I18nLocalePrefStoreOutputFormat::Ron;
                    } else if val == "text" {
                        fmt = I18nLocalePrefStoreOutputFormat::Text;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    fmt
}

fn parse_format_value(
    raw: &str,
    fallback: I18nLocalePrefStoreOutputFormat,
) -> Result<I18nLocalePrefStoreOutputFormat, HubError> {
    match raw {
        "text" => Ok(I18nLocalePrefStoreOutputFormat::Text),
        "json" => Ok(I18nLocalePrefStoreOutputFormat::Json),
        "ron" => Ok(I18nLocalePrefStoreOutputFormat::Ron),
        other => Err(io_format_error(
            "ILPS_INVALID_FORMAT",
            &format!("invalid --format {other:?} (expected text|json|ron)"),
            fallback,
        )),
    }
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fallback: I18nLocalePrefStoreOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1) else {
        return Err(io_format_error(
            "ILPS_MISSING_ARG_VALUE",
            &format!("missing value for {flag}"),
            fallback,
        ));
    };
    *idx += 1;
    Ok(val.as_str())
}

fn parse_inspect_args(args: &[String]) -> Result<I18nLocalePrefStoreInspectOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut path: Option<PathBuf> = None;
    let mut journal_path: Option<PathBuf> = None;
    let mut format = I18nLocalePrefStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "--store" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                path = Some(PathBuf::from(v));
            }
            "--journal" => {
                let v = next_arg_value(args, &mut i, "--journal", fallback)?;
                journal_path = Some(PathBuf::from(v));
            }
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", fallback)?;
                format = parse_format_value(v, fallback)?;
            }
            "--json" => format = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => format = I18nLocalePrefStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(args, &mut i, "--out", fallback)?;
                out_path = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
            }
            other => {
                return Err(io_format_error(
                    "ILPS_UNKNOWN_ARG",
                    &format!("unexpected argument {other:?} for inspect"),
                    fallback,
                ));
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        return Err(io_format_error(
            "ILPS_MISSING_PATH",
            "missing target file or store directory path for inspect",
            fallback,
        ));
    };

    Ok(I18nLocalePrefStoreInspectOptions {
        path,
        journal_path,
        format,
        out_path,
    })
}

fn parse_verify_args(args: &[String]) -> Result<I18nLocalePrefStoreVerifyOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut path: Option<PathBuf> = None;
    let mut journal_path: Option<PathBuf> = None;
    let mut expected_digest_hex: Option<String> = None;
    let mut expected_journal_digest_hex: Option<String> = None;
    let mut strict = false;
    let mut allow_pending_journal = false;
    let mut format = I18nLocalePrefStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "--store" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                path = Some(PathBuf::from(v));
            }
            "--journal" => {
                let v = next_arg_value(args, &mut i, "--journal", fallback)?;
                journal_path = Some(PathBuf::from(v));
            }
            "--expected-digest" => {
                let v = next_arg_value(args, &mut i, "--expected-digest", fallback)?;
                expected_digest_hex = Some(v.to_owned());
            }
            "--expected-journal-digest" => {
                let v = next_arg_value(args, &mut i, "--expected-journal-digest", fallback)?;
                expected_journal_digest_hex = Some(v.to_owned());
            }
            "--strict" => strict = true,
            "--allow-pending-journal" => allow_pending_journal = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", fallback)?;
                format = parse_format_value(v, fallback)?;
            }
            "--json" => format = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => format = I18nLocalePrefStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(args, &mut i, "--out", fallback)?;
                out_path = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
            }
            other => {
                return Err(io_format_error(
                    "ILPS_UNKNOWN_ARG",
                    &format!("unexpected argument {other:?} for verify"),
                    fallback,
                ));
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        return Err(io_format_error(
            "ILPS_MISSING_PATH",
            "missing target file or store directory path for verify",
            fallback,
        ));
    };

    Ok(I18nLocalePrefStoreVerifyOptions {
        path,
        journal_path,
        expected_digest_hex,
        expected_journal_digest_hex,
        strict,
        allow_pending_journal,
        format,
        out_path,
    })
}

fn parse_diff_args(args: &[String]) -> Result<I18nLocalePrefStoreDiffOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut left_path: Option<PathBuf> = None;
    let mut right_path: Option<PathBuf> = None;
    let mut fail_on_change = false;
    let mut fail_on_primary_locale_change = false;
    let mut fail_on_typography_change = false;
    let mut format = I18nLocalePrefStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--left" | "--from" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                left_path = Some(PathBuf::from(v));
            }
            "--right" | "--to" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                right_path = Some(PathBuf::from(v));
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-primary-locale-change" => fail_on_primary_locale_change = true,
            "--fail-on-typography-change" => fail_on_typography_change = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", fallback)?;
                format = parse_format_value(v, fallback)?;
            }
            "--json" => format = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => format = I18nLocalePrefStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(args, &mut i, "--out", fallback)?;
                out_path = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && left_path.is_none() => {
                left_path = Some(PathBuf::from(other));
            }
            other if !other.starts_with('-') && right_path.is_none() => {
                right_path = Some(PathBuf::from(other));
            }
            other => {
                return Err(io_format_error(
                    "ILPS_UNKNOWN_ARG",
                    &format!("unexpected argument {other:?} for diff"),
                    fallback,
                ));
            }
        }
        i += 1;
    }

    let (Some(left_path), Some(right_path)) = (left_path, right_path) else {
        return Err(io_format_error(
            "ILPS_MISSING_DIFF_INPUTS",
            "diff requires both --left <path> and --right <path>",
            fallback,
        ));
    };

    Ok(I18nLocalePrefStoreDiffOptions {
        left_path,
        right_path,
        fail_on_change,
        fail_on_primary_locale_change,
        fail_on_typography_change,
        format,
        out_path,
    })
}

fn parse_audit_args(args: &[String]) -> Result<I18nLocalePrefStoreAuditOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut path: Option<PathBuf> = None;
    let mut journal_path: Option<PathBuf> = None;
    let mut allowed_locales = BTreeSet::new();
    let mut required_fallbacks = BTreeSet::new();
    let mut max_fallback_len: Option<usize> = None;
    let mut min_font_scale_percent: Option<u16> = None;
    let mut max_font_scale_percent: Option<u16> = None;
    let mut min_line_height_percent: Option<u16> = None;
    let mut max_line_height_percent: Option<u16> = None;
    let mut min_letter_spacing_milli_em: Option<i16> = None;
    let mut max_letter_spacing_milli_em: Option<i16> = None;
    let mut require_script_fallback = false;
    let mut disallow_rtl = false;
    let mut require_updated_by = false;
    let mut forbid_pending_journal = true;
    let mut forbid_any_journal = false;
    let mut strict = false;
    let mut format = I18nLocalePrefStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "--store" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                path = Some(PathBuf::from(v));
            }
            "--journal" => {
                let v = next_arg_value(args, &mut i, "--journal", fallback)?;
                journal_path = Some(PathBuf::from(v));
            }
            "--allowed-locale" | "--allowed-locales" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    allowed_locales.insert(item.to_owned());
                }
            }
            "--required-fallback" | "--required-fallbacks" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    required_fallbacks.insert(item.to_owned());
                }
            }
            "--max-fallback-len" => {
                let v = next_arg_value(args, &mut i, "--max-fallback-len", fallback)?;
                let parsed = v.parse::<usize>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --max-fallback-len value {v:?}"),
                        fallback,
                    )
                })?;
                max_fallback_len = Some(parsed);
            }
            "--min-font-scale" => {
                let v = next_arg_value(args, &mut i, "--min-font-scale", fallback)?;
                let parsed = v.parse::<u16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --min-font-scale value {v:?}"),
                        fallback,
                    )
                })?;
                min_font_scale_percent = Some(parsed);
            }
            "--max-font-scale" => {
                let v = next_arg_value(args, &mut i, "--max-font-scale", fallback)?;
                let parsed = v.parse::<u16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --max-font-scale value {v:?}"),
                        fallback,
                    )
                })?;
                max_font_scale_percent = Some(parsed);
            }
            "--min-line-height" => {
                let v = next_arg_value(args, &mut i, "--min-line-height", fallback)?;
                let parsed = v.parse::<u16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --min-line-height value {v:?}"),
                        fallback,
                    )
                })?;
                min_line_height_percent = Some(parsed);
            }
            "--max-line-height" => {
                let v = next_arg_value(args, &mut i, "--max-line-height", fallback)?;
                let parsed = v.parse::<u16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --max-line-height value {v:?}"),
                        fallback,
                    )
                })?;
                max_line_height_percent = Some(parsed);
            }
            "--min-letter-spacing" => {
                let v = next_arg_value(args, &mut i, "--min-letter-spacing", fallback)?;
                let parsed = v.parse::<i16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --min-letter-spacing value {v:?}"),
                        fallback,
                    )
                })?;
                min_letter_spacing_milli_em = Some(parsed);
            }
            "--max-letter-spacing" => {
                let v = next_arg_value(args, &mut i, "--max-letter-spacing", fallback)?;
                let parsed = v.parse::<i16>().map_err(|_| {
                    io_format_error(
                        "ILPS_INVALID_ARG",
                        &format!("invalid --max-letter-spacing value {v:?}"),
                        fallback,
                    )
                })?;
                max_letter_spacing_milli_em = Some(parsed);
            }
            "--require-script-fallback" => require_script_fallback = true,
            "--disallow-rtl" => disallow_rtl = true,
            "--require-updated-by" => require_updated_by = true,
            "--forbid-pending-journal" => forbid_pending_journal = true,
            "--allow-pending-journal" => forbid_pending_journal = false,
            "--forbid-any-journal" => forbid_any_journal = true,
            "--strict" => strict = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", fallback)?;
                format = parse_format_value(v, fallback)?;
            }
            "--json" => format = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => format = I18nLocalePrefStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(args, &mut i, "--out", fallback)?;
                out_path = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
            }
            other => {
                return Err(io_format_error(
                    "ILPS_UNKNOWN_ARG",
                    &format!("unexpected argument {other:?} for audit"),
                    fallback,
                ));
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        return Err(io_format_error(
            "ILPS_MISSING_PATH",
            "missing target file or store directory path for audit",
            fallback,
        ));
    };

    Ok(I18nLocalePrefStoreAuditOptions {
        path,
        journal_path,
        allowed_locales,
        required_fallbacks,
        max_fallback_len,
        min_font_scale_percent,
        max_font_scale_percent,
        min_line_height_percent,
        max_line_height_percent,
        min_letter_spacing_milli_em,
        max_letter_spacing_milli_em,
        require_script_fallback,
        disallow_rtl,
        require_updated_by,
        forbid_pending_journal,
        forbid_any_journal,
        strict,
        format,
        out_path,
    })
}

fn parse_recover_args(args: &[String]) -> Result<I18nLocalePrefStoreRecoverOptions, HubError> {
    let fallback = detect_requested_format(args);
    let mut path: Option<PathBuf> = None;
    let mut journal_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut cleanup_journal = false;
    let mut format = I18nLocalePrefStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" | "--store" => {
                let flag = args[i].as_str();
                let v = next_arg_value(args, &mut i, flag, fallback)?;
                path = Some(PathBuf::from(v));
            }
            "--journal" => {
                let v = next_arg_value(args, &mut i, "--journal", fallback)?;
                journal_path = Some(PathBuf::from(v));
            }
            "--dry-run" => dry_run = true,
            "--apply" => dry_run = false,
            "--cleanup-journal" => cleanup_journal = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", fallback)?;
                format = parse_format_value(v, fallback)?;
            }
            "--json" => format = I18nLocalePrefStoreOutputFormat::Json,
            "--ron" => format = I18nLocalePrefStoreOutputFormat::Ron,
            "--out" => {
                let v = next_arg_value(args, &mut i, "--out", fallback)?;
                out_path = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
            }
            other => {
                return Err(io_format_error(
                    "ILPS_UNKNOWN_ARG",
                    &format!("unexpected argument {other:?} for recover"),
                    fallback,
                ));
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        return Err(io_format_error(
            "ILPS_MISSING_PATH",
            "missing target file or store directory path for recover",
            fallback,
        ));
    };

    Ok(I18nLocalePrefStoreRecoverOptions {
        path,
        journal_path,
        dry_run,
        cleanup_journal,
        format,
        out_path,
    })
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: I18nLocalePrefStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        atomic_write_text(path, rendered)
            .map_err(|msg| io_format_error("ILPS_OUT_WRITE_FAILED", &msg, format))?;
    }
    Ok(())
}

fn format_error_payload(
    code: &str,
    message: &str,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => format!(
            "{{\"schema_version\":{I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION},\"ok\":false,\"code\":{},\"message\":{}}}",
            escape_json(code),
            escape_json(message),
        ),
        I18nLocalePrefStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {I18N_LOCALE_PREF_STORE_CLI_JSON_SCHEMA_VERSION},\n    ok: false,\n    code: {},\n    message: {},\n)\n",
            escape_ron_str(code),
            escape_ron_str(message),
        ),
        I18nLocalePrefStoreOutputFormat::Text => format!("error[{code}]: {message}"),
    }
}

fn io_format_error(
    code: &'static str,
    message: &str,
    format: I18nLocalePrefStoreOutputFormat,
) -> HubError {
    HubError::I18nLocalePrefStoreIoOrFormatError {
        code,
        report: format_error_payload(code, message, format),
    }
}

fn verify_failed_error(
    code: &'static str,
    message: &str,
    format: I18nLocalePrefStoreOutputFormat,
) -> HubError {
    HubError::I18nLocalePrefStoreVerifyFailed {
        code,
        report: format_error_payload(code, message, format),
    }
}

// ============================================================================
// 确定性报告渲染（text / json / ron）
// ============================================================================

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => out.push_str(&escape_json(v)),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_string_list<'a, I: IntoIterator<Item = &'a String>>(out: &mut String, items: I) {
    out.push('[');
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_json(item));
    }
    out.push(']');
}

fn render_record_summary_json(out: &mut String, s: &I18nLocalePrefRecordSummary) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"revision\":{},\"digest_hex\":{},\"primary_locale\":{},\"fallback_chain\":",
        s.schema_version,
        s.revision,
        escape_json(&s.digest_hex),
        escape_json(&s.primary_locale),
    );
    write_json_string_list(out, &s.fallback_chain);
    out.push_str(",\"effective_locale_chain\":");
    write_json_string_list(out, &s.effective_locale_chain);
    out.push_str(",\"typography\":{\"preferred_font_family\":");
    write_json_opt_str(out, s.typography.preferred_font_family.as_deref());
    let _ = write!(
        out,
        ",\"font_scale_percent\":{},\"line_height_percent\":{},\"letter_spacing_milli_em\":{},\"layout_direction\":{},\"font_weight\":{},\"tabular_numerals\":{},\"enable_ligatures\":{},\"enable_script_fallback\":{}}},\"tags\":",
        s.typography.font_scale_percent,
        s.typography.line_height_percent,
        s.typography.letter_spacing_milli_em,
        escape_json(s.typography.layout_direction.as_str()),
        escape_json(s.typography.font_weight.as_str()),
        s.typography.tabular_numerals,
        s.typography.enable_ligatures,
        s.typography.enable_script_fallback,
    );
    write_json_string_list(out, &s.tags);
    out.push_str(",\"updated_by\":");
    write_json_opt_str(out, s.updated_by.as_deref());
    out.push('}');
}

fn render_record_summary_ron(out: &mut String, indent: usize, s: &I18nLocalePrefRecordSummary) {
    push_indent(out, indent);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, indent);
    let _ = writeln!(out, "revision: {},", s.revision);
    push_indent(out, indent);
    let _ = writeln!(out, "digest_hex: {},", escape_ron_str(&s.digest_hex));
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "primary_locale: {},",
        escape_ron_str(&s.primary_locale)
    );
    write_ron_string_slice_field(out, indent, "fallback_chain", &s.fallback_chain);
    write_ron_string_slice_field(
        out,
        indent,
        "effective_locale_chain",
        &s.effective_locale_chain,
    );
    write_ron_typography_field(out, indent, &s.typography);
    write_ron_string_set_field(out, indent, "tags", &s.tags);
    write_ron_opt_str_field(out, indent, "updated_by", s.updated_by.as_deref());
}

fn render_journal_summary_json(out: &mut String, j: &I18nLocalePrefJournalSummary) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"state\":{},\"target_path\":{},\"had_previous_file\":{},\"previous_revision\":",
        j.schema_version,
        escape_json(j.state.as_str()),
        escape_json(&j.target_path),
        j.had_previous_file,
    );
    write_json_opt_u64(out, j.previous_revision);
    out.push_str(",\"previous_digest_hex\":");
    write_json_opt_str(out, j.previous_digest_hex.as_deref());
    let _ = write!(
        out,
        ",\"target_revision\":{},\"target_digest_hex\":{},\"has_backup_content\":{},\"failure_reason\":",
        j.target_revision,
        escape_json(&j.target_digest_hex),
        j.has_backup_content,
    );
    write_json_opt_str(out, j.failure_reason.as_deref());
    let _ = write!(
        out,
        ",\"journal_digest_hex\":{}}}",
        escape_json(&j.journal_digest_hex)
    );
}

fn render_journal_summary_ron(out: &mut String, indent: usize, j: &I18nLocalePrefJournalSummary) {
    push_indent(out, indent);
    let _ = writeln!(out, "schema_version: {},", j.schema_version);
    push_indent(out, indent);
    let _ = writeln!(out, "state: {},", j.state.as_ron_ident());
    push_indent(out, indent);
    let _ = writeln!(out, "target_path: {},", escape_ron_str(&j.target_path));
    push_indent(out, indent);
    let _ = writeln!(out, "had_previous_file: {},", j.had_previous_file);
    write_ron_opt_u64_field(out, indent, "previous_revision", j.previous_revision);
    write_ron_opt_str_field(
        out,
        indent,
        "previous_digest_hex",
        j.previous_digest_hex.as_deref(),
    );
    push_indent(out, indent);
    let _ = writeln!(out, "target_revision: {},", j.target_revision);
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "target_digest_hex: {},",
        escape_ron_str(&j.target_digest_hex)
    );
    push_indent(out, indent);
    let _ = writeln!(out, "has_backup_content: {},", j.has_backup_content);
    write_ron_opt_str_field(out, indent, "failure_reason", j.failure_reason.as_deref());
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "journal_digest_hex: {},",
        escape_ron_str(&j.journal_digest_hex)
    );
}

fn render_inspect_report(
    report: &I18nLocalePrefStoreInspectReport,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"inspect\",\"target_path\":{},\"target_status\":{},\"target_summary\":",
                report.schema_version,
                escape_json(&report.target_path),
                escape_json(report.target_status.as_str()),
            );
            match &report.target_summary {
                Some(s) => render_record_summary_json(&mut out, s),
                None => out.push_str("null"),
            }
            out.push_str(",\"target_error\":");
            write_json_opt_str(&mut out, report.target_error.as_deref());
            let _ = write!(
                out,
                ",\"journal_path\":{},\"journal_status\":{},\"journal_summary\":",
                escape_json(&report.journal_path),
                escape_json(report.journal_status.as_str()),
            );
            match &report.journal_summary {
                Some(j) => render_journal_summary_json(&mut out, j),
                None => out.push_str("null"),
            }
            out.push_str(",\"journal_error\":");
            write_json_opt_str(&mut out, report.journal_error.as_deref());
            out.push('}');
            out
        }
        I18nLocalePrefStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"inspect\",\n");
            let _ = writeln!(
                out,
                "    target_path: {},",
                escape_ron_str(&report.target_path)
            );
            let _ = writeln!(
                out,
                "    target_status: {},",
                escape_ron_str(report.target_status.as_str())
            );
            match &report.target_summary {
                Some(s) => {
                    out.push_str("    target_summary: Some((\n");
                    render_record_summary_ron(&mut out, 2, s);
                    out.push_str("    )),\n");
                }
                None => out.push_str("    target_summary: None,\n"),
            }
            write_ron_opt_str_field(&mut out, 1, "target_error", report.target_error.as_deref());
            let _ = writeln!(
                out,
                "    journal_path: {},",
                escape_ron_str(&report.journal_path)
            );
            let _ = writeln!(
                out,
                "    journal_status: {},",
                escape_ron_str(report.journal_status.as_str())
            );
            match &report.journal_summary {
                Some(j) => {
                    out.push_str("    journal_summary: Some((\n");
                    render_journal_summary_ron(&mut out, 2, j);
                    out.push_str("    )),\n");
                }
                None => out.push_str("    journal_summary: None,\n"),
            }
            write_ron_opt_str_field(
                &mut out,
                1,
                "journal_error",
                report.journal_error.as_deref(),
            );
            out.push_str(")\n");
            out
        }
        I18nLocalePrefStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-locale-pref-store inspect");
            let _ = writeln!(out, "target_path: {}", report.target_path);
            let _ = writeln!(out, "target_status: {}", report.target_status.as_str());
            if let Some(s) = &report.target_summary {
                let _ = writeln!(out, "schema_version: {}", s.schema_version);
                let _ = writeln!(out, "revision: {}", s.revision);
                let _ = writeln!(out, "digest_hex: {}", s.digest_hex);
                let _ = writeln!(out, "primary_locale: {}", s.primary_locale);
                let _ = writeln!(out, "fallback_chain: [{}]", s.fallback_chain.join(", "));
                let _ = writeln!(
                    out,
                    "typography: font_scale={}%, line_height={}%, letter_spacing={}m_em, dir={}, weight={}, script_fallback={}",
                    s.typography.font_scale_percent,
                    s.typography.line_height_percent,
                    s.typography.letter_spacing_milli_em,
                    s.typography.layout_direction.as_str(),
                    s.typography.font_weight.as_str(),
                    s.typography.enable_script_fallback
                );
                if let Some(family) = &s.typography.preferred_font_family {
                    let _ = writeln!(out, "preferred_font_family: {family}");
                }
                if let Some(updated_by) = &s.updated_by {
                    let _ = writeln!(out, "updated_by: {updated_by}");
                }
            }
            if let Some(err) = &report.target_error {
                let _ = writeln!(out, "target_error: {err}");
            }
            let _ = writeln!(out, "journal_path: {}", report.journal_path);
            let _ = writeln!(out, "journal_status: {}", report.journal_status.as_str());
            if let Some(j) = &report.journal_summary {
                let _ = writeln!(
                    out,
                    "journal: state={}, target_rev={}, digest={}",
                    j.state.as_str(),
                    j.target_revision,
                    j.journal_digest_hex
                );
            }
            if let Some(err) = &report.journal_error {
                let _ = writeln!(out, "journal_error: {err}");
            }
            out
        }
    }
}

fn render_verify_report(
    report: &I18nLocalePrefStoreVerifyReport,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"verify\",\"ok\":{},\"strict\":{},\"target_path\":{},\"target_status\":{},\"target_digest_hex\":",
                report.schema_version,
                report.ok,
                report.strict,
                escape_json(&report.target_path),
                escape_json(report.target_status.as_str()),
            );
            write_json_opt_str(&mut out, report.target_digest_hex.as_deref());
            out.push_str(",\"target_revision\":");
            write_json_opt_u64(&mut out, report.target_revision);
            let _ = write!(
                out,
                ",\"target_canonical_lf\":{},\"journal_path\":{},\"journal_status\":{},\"journal_digest_hex\":",
                report.target_canonical_lf,
                escape_json(&report.journal_path),
                escape_json(report.journal_status.as_str()),
            );
            write_json_opt_str(&mut out, report.journal_digest_hex.as_deref());
            out.push_str(",\"journal_state\":");
            write_json_opt_str(&mut out, report.journal_state.map(|s| s.as_str()));
            out.push_str(",\"failures\":");
            write_json_string_list(&mut out, &report.failures);
            out.push('}');
            out
        }
        I18nLocalePrefStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"verify\",\n");
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(
                out,
                "    target_path: {},",
                escape_ron_str(&report.target_path)
            );
            let _ = writeln!(
                out,
                "    target_status: {},",
                escape_ron_str(report.target_status.as_str())
            );
            write_ron_opt_str_field(
                &mut out,
                1,
                "target_digest_hex",
                report.target_digest_hex.as_deref(),
            );
            write_ron_opt_u64_field(&mut out, 1, "target_revision", report.target_revision);
            let _ = writeln!(
                out,
                "    target_canonical_lf: {},",
                report.target_canonical_lf
            );
            let _ = writeln!(
                out,
                "    journal_path: {},",
                escape_ron_str(&report.journal_path)
            );
            let _ = writeln!(
                out,
                "    journal_status: {},",
                escape_ron_str(report.journal_status.as_str())
            );
            write_ron_opt_str_field(
                &mut out,
                1,
                "journal_digest_hex",
                report.journal_digest_hex.as_deref(),
            );
            write_ron_opt_str_field(
                &mut out,
                1,
                "journal_state",
                report.journal_state.map(|s| s.as_str()),
            );
            write_ron_string_slice_field(&mut out, 1, "failures", &report.failures);
            out.push_str(")\n");
            out
        }
        I18nLocalePrefStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-locale-pref-store verify: ok={} strict={}",
                report.ok, report.strict
            );
            let _ = writeln!(
                out,
                "target: status={} canonical_lf={} path={}",
                report.target_status.as_str(),
                report.target_canonical_lf,
                report.target_path
            );
            if let Some(d) = &report.target_digest_hex {
                let _ = writeln!(out, "target_digest_hex: {d}");
            }
            let _ = writeln!(
                out,
                "journal: status={} path={}",
                report.journal_status.as_str(),
                report.journal_path
            );
            for failure in &report.failures {
                let _ = writeln!(out, "failure: {failure}");
            }
            out
        }
    }
}

fn render_diff_report(
    report: &I18nLocalePrefStoreDiffReport,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"diff\",\"left_path\":{},\"right_path\":{},\"changed\":{},\"digest_changed\":{},\"policy_ok\":{},\"left_summary\":",
                report.schema_version,
                escape_json(&report.left_path),
                escape_json(&report.right_path),
                report.changed,
                report.digest_changed,
                report.policy_ok,
            );
            render_record_summary_json(&mut out, &report.left_summary);
            out.push_str(",\"right_summary\":");
            render_record_summary_json(&mut out, &report.right_summary);
            out.push_str(",\"entries\":[");
            for (idx, entry) in report.entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"field\":{},\"kind\":{},\"left\":",
                    escape_json(&entry.field),
                    escape_json(entry.kind.as_str()),
                );
                write_json_opt_str(&mut out, entry.left.as_deref());
                out.push_str(",\"right\":");
                write_json_opt_str(&mut out, entry.right.as_deref());
                out.push('}');
            }
            out.push_str("],\"policy_violations\":");
            write_json_string_list(&mut out, &report.policy_violations);
            out.push('}');
            out
        }
        I18nLocalePrefStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"diff\",\n");
            let _ = writeln!(out, "    left_path: {},", escape_ron_str(&report.left_path));
            let _ = writeln!(
                out,
                "    right_path: {},",
                escape_ron_str(&report.right_path)
            );
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    digest_changed: {},", report.digest_changed);
            let _ = writeln!(out, "    policy_ok: {},", report.policy_ok);
            out.push_str("    left_summary: (\n");
            render_record_summary_ron(&mut out, 2, &report.left_summary);
            out.push_str("    ),\n");
            out.push_str("    right_summary: (\n");
            render_record_summary_ron(&mut out, 2, &report.right_summary);
            out.push_str("    ),\n");
            if report.entries.is_empty() {
                out.push_str("    entries: [],\n");
            } else {
                out.push_str("    entries: [\n");
                for entry in &report.entries {
                    out.push_str("        (\n");
                    let _ = writeln!(out, "            field: {},", escape_ron_str(&entry.field));
                    let _ = writeln!(
                        out,
                        "            kind: {},",
                        escape_ron_str(entry.kind.as_str())
                    );
                    write_ron_opt_str_field(&mut out, 3, "left", entry.left.as_deref());
                    write_ron_opt_str_field(&mut out, 3, "right", entry.right.as_deref());
                    out.push_str("        ),\n");
                }
                out.push_str("    ],\n");
            }
            write_ron_string_slice_field(
                &mut out,
                1,
                "policy_violations",
                &report.policy_violations,
            );
            out.push_str(")\n");
            out
        }
        I18nLocalePrefStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-locale-pref-store diff: changed={} digest_changed={} policy_ok={}",
                report.changed, report.digest_changed, report.policy_ok
            );
            let _ = writeln!(
                out,
                "left: rev={} digest={} path={}",
                report.left_summary.revision, report.left_summary.digest_hex, report.left_path
            );
            let _ = writeln!(
                out,
                "right: rev={} digest={} path={}",
                report.right_summary.revision, report.right_summary.digest_hex, report.right_path
            );
            let _ = writeln!(out, "diff_count: {}", report.entries.len());
            for entry in &report.entries {
                let _ = writeln!(
                    out,
                    "  [{}] {}: {:?} -> {:?}",
                    entry.kind.as_str(),
                    entry.field,
                    entry.left,
                    entry.right
                );
            }
            for violation in &report.policy_violations {
                let _ = writeln!(out, "policy_violation: {violation}");
            }
            out
        }
    }
}

fn render_audit_report(
    report: &I18nLocalePrefStoreAuditReport,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"audit\",\"ok\":{},\"strict\":{},\"target_path\":{},\"journal_path\":{},\"journal_status\":{},\"summary\":",
                report.schema_version,
                report.ok,
                report.strict,
                escape_json(&report.target_path),
                escape_json(&report.journal_path),
                escape_json(report.journal_status.as_str()),
            );
            render_record_summary_json(&mut out, &report.summary);
            let _ = write!(
                out,
                ",\"violation_count\":{},\"violations\":[",
                report.violation_count
            );
            for (idx, v) in report.violations.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"code\":{},\"field\":{},\"message\":{}}}",
                    escape_json(&v.code),
                    escape_json(&v.field),
                    escape_json(&v.message),
                );
            }
            out.push_str("]}");
            out
        }
        I18nLocalePrefStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"audit\",\n");
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(
                out,
                "    target_path: {},",
                escape_ron_str(&report.target_path)
            );
            let _ = writeln!(
                out,
                "    journal_path: {},",
                escape_ron_str(&report.journal_path)
            );
            let _ = writeln!(
                out,
                "    journal_status: {},",
                escape_ron_str(report.journal_status.as_str())
            );
            out.push_str("    summary: (\n");
            render_record_summary_ron(&mut out, 2, &report.summary);
            out.push_str("    ),\n");
            let _ = writeln!(out, "    violation_count: {},", report.violation_count);
            if report.violations.is_empty() {
                out.push_str("    violations: [],\n");
            } else {
                out.push_str("    violations: [\n");
                for v in &report.violations {
                    out.push_str("        (\n");
                    let _ = writeln!(out, "            code: {},", escape_ron_str(&v.code));
                    let _ = writeln!(out, "            field: {},", escape_ron_str(&v.field));
                    let _ = writeln!(out, "            message: {},", escape_ron_str(&v.message));
                    out.push_str("        ),\n");
                }
                out.push_str("    ],\n");
            }
            out.push_str(")\n");
            out
        }
        I18nLocalePrefStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-locale-pref-store audit: ok={} strict={} violations={}",
                report.ok, report.strict, report.violation_count
            );
            let _ = writeln!(
                out,
                "target: primary_locale={} rev={} path={}",
                report.summary.primary_locale, report.summary.revision, report.target_path
            );
            for v in &report.violations {
                let _ = writeln!(out, "  [{}] {}: {}", v.code, v.field, v.message);
            }
            out
        }
    }
}

fn render_recover_report(
    report: &I18nLocalePrefStoreRecoverReport,
    format: I18nLocalePrefStoreOutputFormat,
) -> String {
    match format {
        I18nLocalePrefStoreOutputFormat::Json => {
            let mut out = String::with_capacity(512);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"recover\",\"dry_run\":{},\"outcome\":{},\"target_path\":{},\"journal_path\":{},\"previous_journal_state\":",
                report.schema_version,
                report.dry_run,
                escape_json(report.outcome.as_str()),
                escape_json(&report.target_path),
                escape_json(&report.journal_path),
            );
            write_json_opt_str(&mut out, report.previous_journal_state.map(|s| s.as_str()));
            out.push_str(",\"verified_revision\":");
            write_json_opt_u64(&mut out, report.verified_revision);
            out.push_str(",\"verified_digest_hex\":");
            write_json_opt_str(&mut out, report.verified_digest_hex.as_deref());
            let _ = write!(out, ",\"journal_cleaned\":{}}}", report.journal_cleaned);
            out
        }
        I18nLocalePrefStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", report.schema_version);
            out.push_str("    action: \"recover\",\n");
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(
                out,
                "    outcome: {},",
                escape_ron_str(report.outcome.as_str())
            );
            let _ = writeln!(
                out,
                "    target_path: {},",
                escape_ron_str(&report.target_path)
            );
            let _ = writeln!(
                out,
                "    journal_path: {},",
                escape_ron_str(&report.journal_path)
            );
            write_ron_opt_str_field(
                &mut out,
                1,
                "previous_journal_state",
                report.previous_journal_state.map(|s| s.as_str()),
            );
            write_ron_opt_u64_field(&mut out, 1, "verified_revision", report.verified_revision);
            write_ron_opt_str_field(
                &mut out,
                1,
                "verified_digest_hex",
                report.verified_digest_hex.as_deref(),
            );
            let _ = writeln!(out, "    journal_cleaned: {},", report.journal_cleaned);
            out.push_str(")\n");
            out
        }
        I18nLocalePrefStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "i18n-locale-pref-store recover: outcome={} dry_run={} journal_cleaned={}",
                report.outcome.as_str(),
                report.dry_run,
                report.journal_cleaned
            );
            let _ = writeln!(out, "target_path: {}", report.target_path);
            let _ = writeln!(out, "journal_path: {}", report.journal_path);
            if let Some(rev) = report.verified_revision {
                let _ = writeln!(out, "verified_revision: {rev}");
            }
            if let Some(dig) = &report.verified_digest_hex {
                let _ = writeln!(out, "verified_digest_hex: {dig}");
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(primary: &str, rev: u64) -> I18nLocalePreferenceRecord {
        let mut rec = I18nLocalePreferenceRecord::new(primary);
        rec.revision = rev;
        rec.fallback_chain = vec![String::from("en-US"), String::from("ja-JP")];
        rec.typography = I18nLocaleTypographyPreferences {
            preferred_font_family: Some(String::from("Noto Sans CJK SC")),
            font_scale_percent: 120,
            line_height_percent: 140,
            letter_spacing_milli_em: -25,
            layout_direction: I18nLocaleLayoutDirectionPreference::LeftToRight,
            font_weight: I18nLocaleFontWeightPreference::Medium,
            tabular_numerals: true,
            enable_ligatures: false,
            enable_script_fallback: true,
        };
        rec.tags.insert(String::from("desktop"));
        rec.tags.insert(String::from("cjk"));
        rec.updated_by = Some(String::from("settings-ui"));
        rec
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_digest_determinism() {
        let rec = sample_record("zh-hans-cn", 3);
        let ron_text = rec
            .to_canonical_ron()
            .expect("canonical RON serialization should succeed");
        assert!(!ron_text.contains("\r\n"));
        assert!(ron_text.ends_with('\n'));

        let parsed_ron =
            parse_i18n_locale_pref_ron_str(&ron_text).expect("parse canonical RON should succeed");
        assert_eq!(parsed_ron.primary_locale, "zh-Hans-CN");
        assert_eq!(
            parsed_ron.fallback_chain,
            vec![String::from("en-US"), String::from("ja-JP")]
        );

        let json_text = rec
            .to_canonical_json()
            .expect("canonical JSON serialization should succeed");
        let parsed_json = parse_i18n_locale_pref_json_str(&json_text)
            .expect("parse canonical JSON should succeed");
        assert_eq!(parsed_ron, parsed_json);

        let digest_a = rec.compute_digest_hex().expect("digest a");
        let digest_b = parsed_json.compute_digest_hex().expect("digest b");
        assert_eq!(digest_a, digest_b);
        assert_eq!(digest_a.len(), 64);
    }

    #[test]
    fn diff_entries_are_zero_on_identical_and_detailed_on_changes() {
        let left = sample_record("zh-Hans-CN", 1);
        assert!(compute_i18n_locale_pref_diff_entries(&left, &left).is_empty());

        let mut right = left.clone();
        right.revision = 2;
        right.primary_locale = String::from("en-US");
        right.fallback_chain = vec![String::from("zh-Hans-CN")];
        right.typography.font_scale_percent = 150;
        right.typography.layout_direction = I18nLocaleLayoutDirectionPreference::RightToLeft;
        right.tags.insert(String::from("accessibility"));
        right.tags.remove("cjk");
        right.updated_by = None;

        let diff = compute_i18n_locale_pref_diff_entries(&left, &right);
        let fields: BTreeSet<&str> = diff.iter().map(|e| e.field.as_str()).collect();
        assert!(fields.contains("revision"));
        assert!(fields.contains("primary_locale"));
        assert!(fields.contains("fallback_chain"));
        assert!(fields.contains("typography.font_scale_percent"));
        assert!(fields.contains("typography.layout_direction"));
        assert!(fields.contains("tags.accessibility"));
        assert!(fields.contains("tags.cjk"));
        assert!(fields.contains("updated_by"));
    }

    #[test]
    fn journal_validation_catches_tampered_backup_digest() {
        let rec = sample_record("zh-Hans-CN", 1);
        let backup = rec.to_canonical_ron().expect("backup ron");
        let prev_digest = rec.compute_digest_hex().expect("prev digest");
        let target_digest: String = std::iter::repeat_n('a', 64).collect();

        let mut journal = I18nLocalePrefRollbackJournal {
            schema_version: I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
            state: I18nLocalePrefJournalState::Prepared,
            target_path: String::from("/tmp/locale_preferences.ron"),
            had_previous_file: true,
            previous_revision: Some(1),
            previous_digest_hex: Some(prev_digest),
            target_revision: 2,
            target_digest_hex: target_digest,
            backup_content: Some(backup),
            failure_reason: None,
        };
        assert!(journal.validate().is_ok());

        let journal_ron = journal.to_canonical_ron().expect("journal ron");
        let parsed = parse_i18n_locale_pref_journal_ron_str(&journal_ron).expect("parse journal");
        assert_eq!(parsed, journal);

        journal.previous_digest_hex = Some(std::iter::repeat_n('0', 64).collect());
        assert!(journal.validate().is_err());
    }
}

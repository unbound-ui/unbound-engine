//! 复数规则与占位符契约增量补丁存储（`I18nPluralRuleDeltaPatchStore`）离线运维 CLI 模块（Spec #297 · Hub 轨道）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `i18n_plural_rule_delta_patch_store.rs`（PR #604）的数据契约、域隔离 BLAKE3 摘要
//!   （`baseline` / `content` / `audit_chain` / `diff`）、受保护 `base_locale` 与 `protected_key_prefixes`
//!   门禁语义、历史文件命名（`seq_{sequence:020}.ron`）及隔离区策略逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap` / `BTreeSet` 字典序输出；
//! - 完整覆盖离线存储运维闭环：`inspect` / `verify` / `diff` / `audit` / `replay` / `rollback` / `quarantine`，
//!   支持 `text | json | ron` 三格式确定性输出与 `--out <path>` 原子 LF 写入。
//!
//! ## 专属退出码约定（独占 `153` / `154` / `155`）
//! - `0`（`EXIT_OK`）：操作成功且全部校验与门禁通过；
//! - `153`（`EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED`）：完整性、BLAKE3 摘要或审计链校验失败；
//! - `154`（`EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION`）：预检审计、受保护 `base_locale`/前缀或差异门禁阻断；
//! - `155`（`EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR`）：IO、参数、格式、目标不存在或读写错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::{
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

/// Hub 离线复数规则增量补丁存储 CLI JSON 输出协议版本。
pub const I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 复数规则增量补丁快照 Schema 版本（与 Persist PR #604 对齐）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const I18N_PLURAL_RULE_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_plural_rule_delta_patches";
/// 当前生效补丁文件名。
pub const I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_plural_rule_delta_patch.ron";
/// 历史补丁子目录名。
pub const I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const I18N_PLURAL_RULE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离损坏文件后缀。
pub const I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认历史保留数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 基线最大语种数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES: usize = 256;
/// 基线最大占位符契约数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS: usize = 4096;
/// 单次补丁最大增量变更总数。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单次补丁最大预检审计条目数。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 单分支最大谓词子句/条件数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH: usize = 16;
/// 单条件最大整数区间数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE: usize = 32;
/// 单契约最大占位符槽位数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT: usize = 32;
/// 最大受保护前缀数量。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES: usize = 128;
/// 补丁标识符最小长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 补丁标识符最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 语种标签最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN: usize = 32;
/// 消息键/前缀最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN: usize = 160;
/// 占位符名称最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN: usize = 64;
/// 操作者标识最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
/// 文本说明最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
/// 审批令牌最小长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
/// 审批令牌最大长度。
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

/// 基线快照 BLAKE3 域隔离前缀（与 Persist PR #604 对齐）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_baseline.v1\0";
/// 补丁内容载荷 BLAKE3 域隔离前缀（与 Persist PR #604 对齐）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.content.v1\0";
/// 补丁审计链 BLAKE3 域隔离前缀（与 Persist PR #604 对齐）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.audit_chain.v1\0";
/// 补丁差异 BLAKE3 域隔离前缀（与 Persist PR #604 对齐）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.diff.v1\0";
/// 创世审计链哈希（全零 64 位小写十六进制）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_FORMAT_HINT_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// CLI 输出格式与存储状态枚举
// ============================================================================

/// CLI 确定性输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchStoreOutputFormat {
    /// 人类可读确定性文本报告。
    Text,
    /// 确定性格式化 JSON 报告。
    Json,
    /// 确定性格式化 RON 报告。
    Ron,
}

impl I18nPluralRuleDeltaPatchStoreOutputFormat {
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
pub enum I18nPluralRuleDeltaPatchStoreIntegrityStatus {
    /// 存储完好无损坏且审计链连续。
    Healthy,
    /// 存储为空（无活跃与历史快照）。
    Empty,
    /// 存在损坏、摘要篡改或审计链断裂。
    Corrupted,
}

impl I18nPluralRuleDeltaPatchStoreIntegrityStatus {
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

// ============================================================================
// 领域数据契约镜像（与 Persist PR #604 逐字段对齐）
// ============================================================================

/// CLDR 复数规则分支类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralCategory {
    /// `Zero` 分支。
    Zero,
    /// `One` 分支。
    One,
    /// `Two` 分支。
    Two,
    /// `Few` 分支。
    Few,
    /// `Many` 分支。
    Many,
    /// `Other` 必选兜底分支。
    Other,
}

impl I18nPluralCategory {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "Zero",
            Self::One => "One",
            Self::Two => "Two",
            Self::Few => "Few",
            Self::Many => "Many",
            Self::Other => "Other",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Zero" | "zero" => Ok(Self::Zero),
            "One" | "one" => Ok(Self::One),
            "Two" | "two" => Ok(Self::Two),
            "Few" | "few" => Ok(Self::Few),
            "Many" | "many" => Ok(Self::Many),
            "Other" | "other" => Ok(Self::Other),
            other => Err(format!("unknown I18nPluralCategory `{other}`")),
        }
    }
}

/// 闭区间整数范围 `[min, max]`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralIntRange {
    /// 区间下界（含）。
    pub min: u64,
    /// 区间上界（含）。
    pub max: u64,
}

impl I18nPluralIntRange {
    /// 构造单值区间 `[value, value]`。
    #[must_use]
    pub const fn single(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    /// 构造闭区间 `[min, max]`。
    #[must_use]
    pub const fn inclusive(min: u64, max: u64) -> Self {
        Self { min, max }
    }

    /// 判断整数是否落入闭区间。
    #[must_use]
    pub const fn matches(self, value: u64) -> bool {
        value >= self.min && value <= self.max
    }

    /// 校验区间合法性。
    pub fn validate(self) -> Result<(), String> {
        if self.min > self.max {
            return Err(format!(
                "plural_range: range min {} exceeds max {}",
                self.min, self.max
            ));
        }
        Ok(())
    }
}

/// 复数规则取模条件。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralModuloCondition {
    /// 可选取模除数（存在时必须 `>= 2`）。
    pub divisor: Option<u64>,
    /// 匹配闭区间集合。
    pub ranges: Vec<I18nPluralIntRange>,
    /// 是否对区间匹配结果取反。
    pub negated: bool,
}

impl I18nPluralModuloCondition {
    /// 构造精确值匹配条件。
    #[must_use]
    pub fn exact(value: u64) -> Self {
        Self {
            divisor: None,
            ranges: vec![I18nPluralIntRange::single(value)],
            negated: false,
        }
    }

    /// 构造取模落入区间条件。
    #[must_use]
    pub fn mod_in(divisor: u64, ranges: Vec<I18nPluralIntRange>) -> Self {
        Self {
            divisor: Some(divisor),
            ranges,
            negated: false,
        }
    }

    /// 构造取模不落入区间条件。
    #[must_use]
    pub fn mod_not_in(divisor: u64, ranges: Vec<I18nPluralIntRange>) -> Self {
        Self {
            divisor: Some(divisor),
            ranges,
            negated: true,
        }
    }

    /// 判断数值是否满足条件。
    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        let candidate = match self.divisor {
            Some(d) if d >= 2 => n % d,
            Some(_) => return false,
            None => n,
        };
        let in_range = self.ranges.iter().any(|r| r.matches(candidate));
        if self.negated { !in_range } else { in_range }
    }

    /// 校验取模条件合法性。
    pub fn validate(&self) -> Result<(), String> {
        if let Some(d) = self.divisor
            && d < 2
        {
            return Err(format!(
                "plural_condition.divisor: modulo divisor must be >= 2, got {d}"
            ));
        }
        if self.ranges.is_empty()
            || self.ranges.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE
        {
            return Err(format!(
                "plural_condition.ranges: length {} out of bounds 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE}",
                self.ranges.len()
            ));
        }
        for r in &self.ranges {
            r.validate()?;
            if let Some(d) = self.divisor
                && r.max >= d
            {
                return Err(format!(
                    "plural_condition.ranges: range max {} must be < modulo divisor {d}",
                    r.max
                ));
            }
        }
        Ok(())
    }
}

/// 复数规则谓词合取子句（所有条件同时成立）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralPredicateClause {
    /// 合取条件列表。
    pub conditions: Vec<I18nPluralModuloCondition>,
}

impl I18nPluralPredicateClause {
    /// 构造合取子句。
    #[must_use]
    pub fn all_of(conditions: Vec<I18nPluralModuloCondition>) -> Self {
        Self { conditions }
    }

    /// 判断数值是否满足子句。
    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        !self.conditions.is_empty() && self.conditions.iter().all(|c| c.matches(n))
    }

    /// 校验子句合法性。
    pub fn validate(&self) -> Result<(), String> {
        if self.conditions.is_empty()
            || self.conditions.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH
        {
            return Err(format!(
                "plural_clause.conditions: length {} out of bounds 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH}",
                self.conditions.len()
            ));
        }
        for c in &self.conditions {
            c.validate()?;
        }
        Ok(())
    }
}

/// 单个复数规则分支（析取若干谓词子句；`Other` 不得携带子句）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralRuleBranch {
    /// 分支类别。
    pub category: I18nPluralCategory,
    /// 析取谓词子句列表。
    pub clauses: Vec<I18nPluralPredicateClause>,
}

impl I18nPluralRuleBranch {
    /// 构造 `Other` 兜底分支。
    #[must_use]
    pub fn other_fallback() -> Self {
        Self {
            category: I18nPluralCategory::Other,
            clauses: Vec::new(),
        }
    }

    /// 构造带谓词子句的复数分支。
    #[must_use]
    pub fn new(category: I18nPluralCategory, clauses: Vec<I18nPluralPredicateClause>) -> Self {
        Self { category, clauses }
    }

    /// 判断数值是否命中该分支。
    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        if self.category == I18nPluralCategory::Other {
            return true;
        }
        self.clauses.iter().any(|c| c.matches(n))
    }

    /// 校验分支合法性。
    pub fn validate(&self) -> Result<(), String> {
        if self.category == I18nPluralCategory::Other {
            if !self.clauses.is_empty() {
                return Err(String::from(
                    "plural_branch.clauses: 'Other' fallback branch must not define predicate clauses",
                ));
            }
            return Ok(());
        }
        if self.clauses.is_empty()
            || self.clauses.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH
        {
            return Err(format!(
                "plural_branch.clauses: length {} out of bounds 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH}",
                self.clauses.len()
            ));
        }
        for clause in &self.clauses {
            clause.validate()?;
        }
        Ok(())
    }
}

/// 单语种完整复数规则集。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nLocalePluralRuleSet {
    /// 规范化 BCP-47 语种标签。
    pub locale: String,
    /// 复数规则分支列表（必须包含 `Other`）。
    pub branches: Vec<I18nPluralRuleBranch>,
    /// 是否受保护语种。
    pub protected: bool,
    /// 自定义覆写键值表。
    pub custom_overrides: BTreeMap<String, String>,
    /// 可选备注说明。
    pub notes: Option<String>,
}

impl I18nLocalePluralRuleSet {
    /// 是否包含必选 `Other` 兜底分支。
    #[must_use]
    pub fn has_other_fallback(&self) -> bool {
        self.branches
            .iter()
            .any(|b| b.category == I18nPluralCategory::Other)
    }

    /// 计算给定整数对应的复数分支类别。
    #[must_use]
    pub fn classify(&self, count: u64) -> I18nPluralCategory {
        for branch in &self.branches {
            if branch.category != I18nPluralCategory::Other && branch.matches(count) {
                return branch.category;
            }
        }
        I18nPluralCategory::Other
    }

    /// 校验语种复数规则集。
    pub fn validate(&self) -> Result<(), String> {
        let canonical = validate_i18n_plural_locale_tag(&self.locale)?;
        if canonical != self.locale {
            return Err(format!(
                "locale_rule.locale: locale tag {:?} must be canonicalized as {canonical:?}",
                self.locale
            ));
        }
        if let Some(notes) = &self.notes {
            validate_optional_text("locale_rule.notes", notes, MAX_NOTES_LEN)?;
        }
        validate_metadata_map("locale_rule.custom_overrides", &self.custom_overrides)?;
        let mut seen = BTreeSet::new();
        let mut has_other = false;
        for branch in &self.branches {
            if !seen.insert(branch.category) {
                return Err(format!(
                    "locale_rule.branches: locale {:?} defines duplicate plural category {}",
                    self.locale,
                    branch.category.as_str()
                ));
            }
            if branch.category == I18nPluralCategory::Other {
                has_other = true;
            }
            branch.validate()?;
        }
        if !has_other {
            return Err(format!(
                "locale_rule.branches: locale {:?} is missing mandatory 'Other' fallback branch",
                self.locale
            ));
        }
        Ok(())
    }
}

/// 占位符值类型契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralPlaceholderValueType {
    /// 字符串。
    String,
    /// 有符号整数。
    Int,
    /// 无符号整数。
    Uint,
    /// 定点十进制（零浮点）。
    FixedDecimal,
    /// 标识符。
    Identifier,
    /// 语种标签。
    LocaleTag,
}

impl I18nPluralPlaceholderValueType {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Int => "Int",
            Self::Uint => "Uint",
            Self::FixedDecimal => "FixedDecimal",
            Self::Identifier => "Identifier",
            Self::LocaleTag => "LocaleTag",
        }
    }

    /// 是否可用于驱动复数分支选择。
    #[must_use]
    pub const fn is_plural_compatible(self) -> bool {
        matches!(self, Self::Int | Self::Uint)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "String" => Ok(Self::String),
            "Int" => Ok(Self::Int),
            "Uint" => Ok(Self::Uint),
            "FixedDecimal" => Ok(Self::FixedDecimal),
            "Identifier" => Ok(Self::Identifier),
            "LocaleTag" => Ok(Self::LocaleTag),
            other => Err(format!("unknown I18nPluralPlaceholderValueType `{other}`")),
        }
    }
}

/// 单个占位符槽位规格。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralPlaceholderSlotSpec {
    /// 槽位名。
    pub name: String,
    /// 值类型。
    pub value_type: I18nPluralPlaceholderValueType,
    /// 是否必选。
    pub required: bool,
    /// 是否驱动复数规则。
    pub plural_driver: bool,
    /// 可选格式化提示。
    pub format_hint: Option<String>,
}

impl I18nPluralPlaceholderSlotSpec {
    /// 校验槽位规格合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_plural_placeholder_name(&self.name)?;
        if self.plural_driver && !self.value_type.is_plural_compatible() {
            return Err(format!(
                "placeholder_slot.plural_driver: plural_driver slot {:?} requires Int or Uint, got {}",
                self.name,
                self.value_type.as_str()
            ));
        }
        if let Some(hint) = &self.format_hint {
            validate_optional_text("placeholder_slot.format_hint", hint, MAX_FORMAT_HINT_LEN)?;
        }
        Ok(())
    }
}

/// 单条消息键的占位符与复数驱动契约。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I18nPluralPlaceholderContract {
    /// 消息键。
    pub message_key: String,
    /// 槽位规格映射（按槽位名升序）。
    pub slots: BTreeMap<String, I18nPluralPlaceholderSlotSpec>,
    /// 是否强制要求复数驱动槽位。
    pub plural_required: bool,
    /// 是否允许额外未声明占位符。
    pub allow_extra_placeholders: bool,
    /// 是否显式受保护。
    pub protected: bool,
    /// 自定义覆写表。
    pub custom_overrides: BTreeMap<String, String>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
}

impl I18nPluralPlaceholderContract {
    /// 校验占位符契约合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_plural_contract_key(&self.message_key)?;
        if self.slots.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT {
            return Err(format!(
                "contract.slots: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT}",
                self.slots.len()
            ));
        }
        let mut plural_driver_count = 0usize;
        for (slot_key, spec) in &self.slots {
            validate_i18n_plural_placeholder_name(slot_key)?;
            if slot_key != &spec.name {
                return Err(format!(
                    "contract.slots: slot map key {slot_key:?} does not match spec.name {:?}",
                    spec.name
                ));
            }
            spec.validate()?;
            if spec.plural_driver {
                plural_driver_count += 1;
            }
        }
        if self.plural_required && plural_driver_count == 0 {
            return Err(format!(
                "contract.plural_required: plural_required contract {:?} must declare at least one plural_driver slot",
                self.message_key
            ));
        }
        validate_metadata_map("contract.custom_overrides", &self.custom_overrides)?;
        validate_tags("contract.tags", &self.tags)?;
        Ok(())
    }
}

/// 复数规则与占位符契约基线快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleBaselineSnapshot {
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线逻辑修订号（必须 `>= 1`）。
    pub revision: u64,
    /// 基线语种标签。
    pub base_locale: String,
    /// 受保护消息键前缀集合。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 语种复数规则映射。
    pub plural_rules: BTreeMap<String, I18nLocalePluralRuleSet>,
    /// 消息键占位符契约映射。
    pub placeholder_contracts: BTreeMap<String, I18nPluralPlaceholderContract>,
    /// 扩展元数据。
    pub metadata: BTreeMap<String, String>,
}

impl I18nPluralRuleBaselineSnapshot {
    /// 校验基线快照完整性。
    pub fn validate(&self) -> Result<(), String> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(String::from("revision: must be >= 1"));
        }
        let canonical_base = validate_i18n_plural_locale_tag(&self.base_locale)?;
        if canonical_base != self.base_locale {
            return Err(format!(
                "base_locale: {:?} must be canonicalized as {canonical_base:?}",
                self.base_locale
            ));
        }
        if self.protected_key_prefixes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES {
            return Err(format!(
                "protected_key_prefixes: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES}",
                self.protected_key_prefixes.len()
            ));
        }
        for prefix in &self.protected_key_prefixes {
            validate_i18n_plural_protected_prefix(prefix)?;
        }
        if self.plural_rules.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES {
            return Err(format!(
                "plural_rules: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES}",
                self.plural_rules.len()
            ));
        }
        for (locale_key, rule_set) in &self.plural_rules {
            if locale_key != &rule_set.locale {
                return Err(format!(
                    "plural_rules: map key {locale_key:?} does not match rule_set.locale {:?}",
                    rule_set.locale
                ));
            }
            rule_set.validate()?;
        }
        if !self.plural_rules.contains_key(&self.base_locale) {
            return Err(format!(
                "base_locale: missing plural rule set for base_locale {:?}",
                self.base_locale
            ));
        }
        if self.placeholder_contracts.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS {
            return Err(format!(
                "placeholder_contracts: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS}",
                self.placeholder_contracts.len()
            ));
        }
        for (msg_key, contract) in &self.placeholder_contracts {
            if msg_key != &contract.message_key {
                return Err(format!(
                    "placeholder_contracts: map key {msg_key:?} does not match contract.message_key {:?}",
                    contract.message_key
                ));
            }
            contract.validate()?;
        }
        validate_metadata_map("metadata", &self.metadata)?;
        Ok(())
    }

    /// 计算与 Persist PR #604 逐字节一致的基线 BLAKE3 摘要。
    pub fn compute_digest_hex(&self) -> Result<String, String> {
        self.validate()?;
        let mut encoded = String::new();
        write_baseline_ron(&mut encoded, self, 0);
        Ok(compute_domain_digest_hex(
            I18N_PLURAL_RULE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 判断语种是否受保护。
    #[must_use]
    pub fn is_locale_protected(&self, locale: &str) -> bool {
        locale == self.base_locale || self.plural_rules.get(locale).is_some_and(|r| r.protected)
    }

    /// 判断消息键是否受保护。
    #[must_use]
    pub fn is_key_protected(&self, message_key: &str) -> bool {
        if self
            .placeholder_contracts
            .get(message_key)
            .is_some_and(|c| c.protected)
        {
            return true;
        }
        is_key_matching_prefixes(message_key, &self.protected_key_prefixes)
    }
}

/// 增量变更操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaOpKind {
    /// 新增。
    Add,
    /// 更新。
    Update,
    /// 移除。
    Remove,
}

impl I18nPluralRuleDeltaOpKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown I18nPluralRuleDeltaOpKind `{other}`")),
        }
    }
}

/// 受保护前缀增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralProtectedPrefixOpKind {
    /// 新增受保护前缀。
    Add,
    /// 移除受保护前缀。
    Remove,
}

impl I18nPluralProtectedPrefixOpKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown I18nPluralProtectedPrefixOpKind `{other}`")),
        }
    }
}

/// 基线语种变更增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralBaseLocaleDelta {
    /// 变更前基线语种。
    pub before: String,
    /// 变更后基线语种。
    pub after: String,
}

impl I18nPluralBaseLocaleDelta {
    /// 校验基线语种变更合法性。
    pub fn validate(&self) -> Result<(), String> {
        let c_before = validate_i18n_plural_locale_tag(&self.before)?;
        let c_after = validate_i18n_plural_locale_tag(&self.after)?;
        if c_before != self.before || c_after != self.after {
            return Err(String::from(
                "base_locale_delta: before and after locale tags must be canonicalized",
            ));
        }
        if self.before == self.after {
            return Err(String::from(
                "base_locale_delta: before and after base_locale must differ",
            ));
        }
        Ok(())
    }
}

/// 受保护前缀变更增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralProtectedPrefixDelta {
    /// 前缀值。
    pub prefix: String,
    /// 操作类型。
    pub kind: I18nPluralProtectedPrefixOpKind,
}

impl I18nPluralProtectedPrefixDelta {
    /// 校验受保护前缀增量。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_plural_protected_prefix(&self.prefix)
    }
}

/// 语种复数规则集增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocalePluralRuleDelta {
    /// 语种标签。
    pub locale: String,
    /// 操作类型。
    pub kind: I18nPluralRuleDeltaOpKind,
    /// 变更前规则集。
    pub before: Option<I18nLocalePluralRuleSet>,
    /// 变更后规则集。
    pub after: Option<I18nLocalePluralRuleSet>,
}

impl I18nLocalePluralRuleDelta {
    /// 校验语种规则增量合法性。
    pub fn validate(&self) -> Result<(), String> {
        let canonical = validate_i18n_plural_locale_tag(&self.locale)?;
        if canonical != self.locale {
            return Err(format!(
                "locale_rule_delta.locale: locale tag {:?} must be canonicalized as {canonical:?}",
                self.locale
            ));
        }
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from(
                        "locale_rule_delta.before: Add locale rule delta must have before = None",
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "locale_rule_delta.after: Add locale rule delta must have after = Some",
                    ));
                };
                after.validate()?;
                if after.locale != self.locale {
                    return Err(format!(
                        "locale_rule_delta.after: after.locale {:?} does not match {:?}",
                        after.locale, self.locale
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "locale_rule_delta.before: Update locale rule delta must have before = Some",
                    ));
                };
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "locale_rule_delta.after: Update locale rule delta must have after = Some",
                    ));
                };
                before.validate()?;
                after.validate()?;
                if before.locale != self.locale || after.locale != self.locale {
                    return Err(format!(
                        "locale_rule_delta: before/after locale must match delta key {:?}",
                        self.locale
                    ));
                }
                if before == after {
                    return Err(format!(
                        "locale_rule_delta: Update locale rule delta for {:?} has identical before and after",
                        self.locale
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "locale_rule_delta.before: Remove locale rule delta must have before = Some",
                    ));
                };
                if self.after.is_some() {
                    return Err(String::from(
                        "locale_rule_delta.after: Remove locale rule delta must have after = None",
                    ));
                }
                before.validate()?;
                if before.locale != self.locale {
                    return Err(format!(
                        "locale_rule_delta.before: before.locale {:?} does not match {:?}",
                        before.locale, self.locale
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 消息键占位符契约增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralPlaceholderContractDelta {
    /// 消息键。
    pub message_key: String,
    /// 操作类型。
    pub kind: I18nPluralRuleDeltaOpKind,
    /// 变更前契约。
    pub before: Option<I18nPluralPlaceholderContract>,
    /// 变更后契约。
    pub after: Option<I18nPluralPlaceholderContract>,
}

impl I18nPluralPlaceholderContractDelta {
    /// 校验占位符契约增量合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_i18n_plural_contract_key(&self.message_key)?;
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from(
                        "contract_delta.before: Add contract delta must have before = None",
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "contract_delta.after: Add contract delta must have after = Some",
                    ));
                };
                after.validate()?;
                if after.message_key != self.message_key {
                    return Err(format!(
                        "contract_delta.after: after.message_key {:?} does not match {:?}",
                        after.message_key, self.message_key
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "contract_delta.before: Update contract delta must have before = Some",
                    ));
                };
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "contract_delta.after: Update contract delta must have after = Some",
                    ));
                };
                before.validate()?;
                after.validate()?;
                if before.message_key != self.message_key || after.message_key != self.message_key {
                    return Err(format!(
                        "contract_delta: before/after message_key must match delta key {:?}",
                        self.message_key
                    ));
                }
                if before == after {
                    return Err(format!(
                        "contract_delta: Update contract delta for {:?} has identical before and after",
                        self.message_key
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "contract_delta.before: Remove contract delta must have before = Some",
                    ));
                };
                if self.after.is_some() {
                    return Err(String::from(
                        "contract_delta.after: Remove contract delta must have after = None",
                    ));
                }
                before.validate()?;
                if before.message_key != self.message_key {
                    return Err(format!(
                        "contract_delta.before: before.message_key {:?} does not match {:?}",
                        before.message_key, self.message_key
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 基线元数据增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralMetadataDelta {
    /// 元数据键。
    pub key: String,
    /// 操作类型。
    pub kind: I18nPluralRuleDeltaOpKind,
    /// 变更前值。
    pub before: Option<String>,
    /// 变更后值。
    pub after: Option<String>,
}

impl I18nPluralMetadataDelta {
    /// 校验元数据增量合法性。
    pub fn validate(&self) -> Result<(), String> {
        if self.key.is_empty()
            || self.key.len() > MAX_KV_KEY_LEN
            || self.key.trim() != self.key
            || self.key.chars().any(char::is_control)
        {
            return Err(format!(
                "metadata_delta.key: invalid metadata key {:?}",
                self.key
            ));
        }
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() || self.after.is_none() {
                    return Err(String::from(
                        "metadata_delta: Add metadata delta requires before=None, after=Some",
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                if self.before.is_none() || self.after.is_none() || self.before == self.after {
                    return Err(String::from(
                        "metadata_delta: Update metadata delta requires distinct before=Some, after=Some",
                    ));
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                if self.before.is_none() || self.after.is_some() {
                    return Err(String::from(
                        "metadata_delta: Remove metadata delta requires before=Some, after=None",
                    ));
                }
            }
        }
        if let Some(v) = &self.before {
            validate_optional_text("metadata_delta.before", v, MAX_KV_VALUE_LEN)?;
        }
        if let Some(v) = &self.after {
            validate_optional_text("metadata_delta.after", v, MAX_KV_VALUE_LEN)?;
        }
        Ok(())
    }
}

/// 预检审计结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaPreflightVerdict {
    /// 通过。
    Approved,
    /// 含告警。
    Warning,
    /// 存在受保护区域阻断项。
    Blocked,
}

impl I18nPluralRuleDeltaPreflightVerdict {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    /// 返回严格度排名（数值越大风险越高）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown I18nPluralRuleDeltaPreflightVerdict `{other}`"
            )),
        }
    }
}

/// 预检审计条目严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaAuditSeverity {
    /// 提示。
    Info,
    /// 告警。
    Warning,
    /// 阻断。
    Blocked,
}

impl I18nPluralRuleDeltaAuditSeverity {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown I18nPluralRuleDeltaAuditSeverity `{other}`"
            )),
        }
    }
}

/// 单条预检审计发现。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nPluralRuleDeltaAuditFinding {
    /// 机器可读错误码。
    pub code: String,
    /// 严重级别。
    pub severity: I18nPluralRuleDeltaAuditSeverity,
    /// 目标标识（语种/消息键/前缀）。
    pub target: String,
    /// 人类可读详情。
    pub message: String,
}

impl I18nPluralRuleDeltaAuditFinding {
    /// 校验审计条目合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            I18N_PLURAL_RULE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            I18N_PLURAL_RULE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

/// 预检审计汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPreflightAudit {
    /// 综合结论。
    pub verdict: I18nPluralRuleDeltaPreflightVerdict,
    /// 审计条目列表。
    pub findings: Vec<I18nPluralRuleDeltaAuditFinding>,
}

impl I18nPluralRuleDeltaPreflightAudit {
    /// 校验预检审计汇总合法性。
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.findings.len()
            ));
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

/// 受保护区域审批选项（与 Persist PR #604 语义一致）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaApprovalOptions {
    /// 是否允许变更 `base_locale` 及基线语种规则。
    pub allow_base_locale_mutation: bool,
    /// 是否允许变更受保护前缀或受保护键。
    pub allow_protected_prefix_mutation: bool,
    /// 定向放行的受保护语种集合。
    pub approved_protected_locales: BTreeSet<String>,
    /// 定向放行的受保护消息键集合。
    pub approved_protected_keys: BTreeSet<String>,
    /// 显式审批令牌。
    pub approval_token: Option<String>,
    /// 期望匹配的审批令牌（存在时强制比对）。
    pub required_approval_token: Option<String>,
    /// 是否允许修订号回退。
    pub allow_revision_regression: bool,
    /// 是否允许零变更补丁。
    pub allow_noop_patch: bool,
}

impl I18nPluralRuleDeltaApprovalOptions {
    /// 构造带全局受保护审批令牌的选项。
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_base_locale_mutation = true;
        self.allow_protected_prefix_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    fn validate_token_if_present(&self) -> Result<bool, (String, String, String)> {
        let global_flag = self.allow_base_locale_mutation || self.allow_protected_prefix_mutation;
        match &self.approval_token {
            Some(token) => {
                if let Err(err) = validate_i18n_plural_rule_approval_token(token) {
                    return Err((
                        String::from("INVALID_APPROVAL_TOKEN"),
                        String::from("approval_token"),
                        err,
                    ));
                }
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err((
                        String::from("APPROVAL_TOKEN_MISMATCH"),
                        String::from("approval_token"),
                        String::from("approval_token does not match required_approval_token"),
                    ));
                }
                Ok(true)
            }
            None if global_flag => Err((
                String::from("INVALID_APPROVAL_TOKEN"),
                String::from("approval_token"),
                String::from(
                    "protected mutation requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            )),
            None => Ok(false),
        }
    }

    fn is_base_locale_approved(&self, token_valid: bool) -> bool {
        self.allow_base_locale_mutation && token_valid
    }

    fn is_locale_approved(&self, locale: &str, token_valid: bool) -> bool {
        (self.allow_base_locale_mutation && token_valid)
            || (token_valid && self.approved_protected_locales.contains(locale))
    }

    fn is_protected_prefix_approved(&self, token_valid: bool) -> bool {
        self.allow_protected_prefix_mutation && token_valid
    }

    fn is_protected_key_approved(&self, message_key: &str, token_valid: bool) -> bool {
        (self.allow_protected_prefix_mutation && token_valid)
            || (token_valid && self.approved_protected_keys.contains(message_key))
    }
}

/// 补丁统计计数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStats {
    /// 是否变更了 `base_locale`。
    pub base_locale_changed: bool,
    /// 新增语种数。
    pub locales_added: usize,
    /// 更新语种数。
    pub locales_updated: usize,
    /// 移除语种数。
    pub locales_removed: usize,
    /// 新增占位符契约数。
    pub contracts_added: usize,
    /// 更新占位符契约数。
    pub contracts_updated: usize,
    /// 移除占位符契约数。
    pub contracts_removed: usize,
    /// 新增受保护前缀数。
    pub protected_prefixes_added: usize,
    /// 移除受保护前缀数。
    pub protected_prefixes_removed: usize,
    /// 元数据变更数。
    pub metadata_changes: usize,
    /// 变更总数。
    pub total_changes: usize,
}

/// 构造补丁快照参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchBuildParams {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调递增序列号（`>= 1`）。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线语种。
    pub base_locale: String,
    /// 受保护消息键前缀集合。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱审计哈希。
    pub prev_audit_hash: Option<String>,
    /// 作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 可选基线语种增量。
    pub base_locale_delta: Option<I18nPluralBaseLocaleDelta>,
    /// 受保护前缀增量映射。
    pub protected_prefix_deltas: BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    /// 语种复数规则增量映射。
    pub locale_rule_deltas: BTreeMap<String, I18nLocalePluralRuleDelta>,
    /// 占位符契约增量映射。
    pub placeholder_contract_deltas: BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    /// 元数据增量映射。
    pub metadata_deltas: BTreeMap<String, I18nPluralMetadataDelta>,
    /// 审批备注映射。
    pub approval_notes: BTreeMap<String, String>,
}

/// 复数规则与占位符契约增量补丁快照（与 Persist PR #604 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchSnapshot {
    /// 模式版本号。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 序列号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线语种。
    pub base_locale: String,
    /// 受保护前缀集合。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱审计链哈希。
    pub prev_audit_hash: Option<String>,
    /// 作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 基线语种变更增量。
    pub base_locale_delta: Option<I18nPluralBaseLocaleDelta>,
    /// 受保护前缀增量映射。
    pub protected_prefix_deltas: BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    /// 语种复数规则增量映射。
    pub locale_rule_deltas: BTreeMap<String, I18nLocalePluralRuleDelta>,
    /// 占位符契约增量映射。
    pub placeholder_contract_deltas: BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    /// 元数据增量映射。
    pub metadata_deltas: BTreeMap<String, I18nPluralMetadataDelta>,
    /// 审批备注映射。
    pub approval_notes: BTreeMap<String, String>,
    /// 统计信息。
    pub stats: I18nPluralRuleDeltaPatchStats,
    /// 预检审计结论。
    pub preflight_audit: I18nPluralRuleDeltaPreflightAudit,
    /// 业务载荷域隔离 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 审计链域隔离 BLAKE3 摘要。
    pub audit_hash: String,
}

impl I18nPluralRuleDeltaPatchSnapshot {
    /// 从参数构建并通过完整校验与双层 BLAKE3 签名。
    pub fn build(params: I18nPluralRuleDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_stats(
            params.base_locale_delta.as_ref(),
            &params.protected_prefix_deltas,
            &params.locale_rule_deltas,
            &params.placeholder_contract_deltas,
            &params.metadata_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.base_locale,
            &params.protected_key_prefixes,
            params.base_locale_delta.as_ref(),
            &params.protected_prefix_deltas,
            &params.locale_rule_deltas,
            &params.placeholder_contract_deltas,
        );
        let mut snapshot = Self {
            schema_version: I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_locale: params.base_locale,
            protected_key_prefixes: params.protected_key_prefixes,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            prev_audit_hash: params.prev_audit_hash,
            author: params.author,
            reason: params.reason,
            base_locale_delta: params.base_locale_delta,
            protected_prefix_deltas: params.protected_prefix_deltas,
            locale_rule_deltas: params.locale_rule_deltas,
            placeholder_contract_deltas: params.placeholder_contract_deltas,
            metadata_deltas: params.metadata_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            content_blake3_hex: String::new(),
            audit_hash: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        snapshot.audit_hash = snapshot.compute_audit_hash()?;
        Ok(snapshot)
    }

    /// 由两份基线快照自动推导增量补丁快照。
    #[expect(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        prev_audit_hash: Option<String>,
        base: &I18nPluralRuleBaselineSnapshot,
        target: &I18nPluralRuleBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(format!(
                "workspace mismatch: expected {:?}, got {:?}",
                base.workspace_id, target.workspace_id
            ));
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let base_locale_delta = if base.base_locale != target.base_locale {
            Some(I18nPluralBaseLocaleDelta {
                before: base.base_locale.clone(),
                after: target.base_locale.clone(),
            })
        } else {
            None
        };

        let mut protected_prefix_deltas = BTreeMap::new();
        for prefix in target
            .protected_key_prefixes
            .difference(&base.protected_key_prefixes)
        {
            protected_prefix_deltas.insert(
                prefix.clone(),
                I18nPluralProtectedPrefixDelta {
                    prefix: prefix.clone(),
                    kind: I18nPluralProtectedPrefixOpKind::Add,
                },
            );
        }
        for prefix in base
            .protected_key_prefixes
            .difference(&target.protected_key_prefixes)
        {
            protected_prefix_deltas.insert(
                prefix.clone(),
                I18nPluralProtectedPrefixDelta {
                    prefix: prefix.clone(),
                    kind: I18nPluralProtectedPrefixOpKind::Remove,
                },
            );
        }

        let mut locale_rule_deltas = BTreeMap::new();
        let mut all_locales = BTreeSet::new();
        for loc in base.plural_rules.keys() {
            all_locales.insert(loc.clone());
        }
        for loc in target.plural_rules.keys() {
            all_locales.insert(loc.clone());
        }
        for locale in all_locales {
            match (
                base.plural_rules.get(&locale),
                target.plural_rules.get(&locale),
            ) {
                (None, Some(after)) => {
                    locale_rule_deltas.insert(
                        locale.clone(),
                        I18nLocalePluralRuleDelta {
                            locale,
                            kind: I18nPluralRuleDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    locale_rule_deltas.insert(
                        locale.clone(),
                        I18nLocalePluralRuleDelta {
                            locale,
                            kind: I18nPluralRuleDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    locale_rule_deltas.insert(
                        locale.clone(),
                        I18nLocalePluralRuleDelta {
                            locale,
                            kind: I18nPluralRuleDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut placeholder_contract_deltas = BTreeMap::new();
        let mut all_keys = BTreeSet::new();
        for k in base.placeholder_contracts.keys() {
            all_keys.insert(k.clone());
        }
        for k in target.placeholder_contracts.keys() {
            all_keys.insert(k.clone());
        }
        for key in all_keys {
            match (
                base.placeholder_contracts.get(&key),
                target.placeholder_contracts.get(&key),
            ) {
                (None, Some(after)) => {
                    placeholder_contract_deltas.insert(
                        key.clone(),
                        I18nPluralPlaceholderContractDelta {
                            message_key: key,
                            kind: I18nPluralRuleDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    placeholder_contract_deltas.insert(
                        key.clone(),
                        I18nPluralPlaceholderContractDelta {
                            message_key: key,
                            kind: I18nPluralRuleDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    placeholder_contract_deltas.insert(
                        key.clone(),
                        I18nPluralPlaceholderContractDelta {
                            message_key: key,
                            kind: I18nPluralRuleDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut metadata_deltas = BTreeMap::new();
        let mut all_meta_keys = BTreeSet::new();
        for k in base.metadata.keys() {
            all_meta_keys.insert(k.clone());
        }
        for k in target.metadata.keys() {
            all_meta_keys.insert(k.clone());
        }
        for key in all_meta_keys {
            match (base.metadata.get(&key), target.metadata.get(&key)) {
                (None, Some(after)) => {
                    metadata_deltas.insert(
                        key.clone(),
                        I18nPluralMetadataDelta {
                            key,
                            kind: I18nPluralRuleDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    metadata_deltas.insert(
                        key.clone(),
                        I18nPluralMetadataDelta {
                            key,
                            kind: I18nPluralRuleDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    metadata_deltas.insert(
                        key.clone(),
                        I18nPluralMetadataDelta {
                            key,
                            kind: I18nPluralRuleDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        Self::build(I18nPluralRuleDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_locale: base.base_locale.clone(),
            protected_key_prefixes: base.protected_key_prefixes.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            prev_audit_hash,
            author: author.into(),
            reason: reason.into(),
            base_locale_delta,
            protected_prefix_deltas,
            locale_rule_deltas,
            placeholder_contract_deltas,
            metadata_deltas,
            approval_notes,
        })
    }

    /// 计算内容载荷 BLAKE3 摘要（与 Persist PR #604 逐字节对齐）。
    pub fn compute_content_blake3_hex(&self) -> Result<String, String> {
        self.validate_fields()?;
        let mut encoded = String::new();
        write_content_digest_view_ron(&mut encoded, self);
        Ok(compute_domain_digest_hex(
            I18N_PLURAL_RULE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 计算审计链 BLAKE3 摘要（与 Persist PR #604 逐字节对齐）。
    pub fn compute_audit_hash(&self) -> Result<String, String> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev_ref = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
        let mut encoded = String::new();
        write_audit_chain_digest_view_ron(&mut encoded, self, prev_ref);
        Ok(compute_domain_digest_hex(
            I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 全量校验字段、统计一致性与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_digest_hex("audit_hash", &self.audit_hash)?;

        let expected_stats = compute_stats(
            self.base_locale_delta.as_ref(),
            &self.protected_prefix_deltas,
            &self.locale_rule_deltas,
            &self.placeholder_contract_deltas,
            &self.metadata_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "integrity mismatch: patch {:?} stats consistency expected {:?}, actual {:?}",
                self.patch_id, expected_stats, self.stats
            ));
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(format!(
                "integrity mismatch: patch {:?} content_blake3_hex expected {}, actual {actual_content}",
                self.patch_id, self.content_blake3_hex
            ));
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(format!(
                "integrity mismatch: patch {:?} audit_hash expected {}, actual {actual_audit}",
                self.patch_id, self.audit_hash
            ));
        }
        Ok(())
    }

    /// 校验受保护区域审批门禁（返回阻断条目列表，空列表代表放行）。
    pub fn evaluate_protected_approval(
        &self,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Vec<I18nPluralRuleDeltaAuditFinding> {
        let mut violations = Vec::new();
        let token_valid = match options.validate_token_if_present() {
            Ok(valid) => valid,
            Err((code, target, message)) => {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code,
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target,
                    message,
                });
                return violations;
            }
        };

        if let Some(delta) = &self.base_locale_delta
            && !options.is_base_locale_approved(token_valid)
        {
            violations.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("PROTECTED_BASE_LOCALE_CHANGE_BLOCKED"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: String::from("base_locale"),
                message: format!(
                    "changing base_locale {:?} -> {:?} requires allow_base_locale_mutation and valid approval_token",
                    delta.before, delta.after
                ),
            });
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            if delta.kind == I18nPluralProtectedPrefixOpKind::Remove
                && !options.is_protected_prefix_approved(token_valid)
            {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code: String::from("PROTECTED_PREFIX_REMOVAL_BLOCKED"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: prefix.clone(),
                    message: format!(
                        "removing protected_key_prefixes entry {prefix:?} requires allow_protected_prefix_mutation and valid approval_token"
                    ),
                });
            }
        }

        for (locale, delta) in &self.locale_rule_deltas {
            let is_base = locale == &self.base_locale;
            let is_protected = is_base || delta.before.as_ref().is_some_and(|r| r.protected);
            if matches!(
                delta.kind,
                I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
            ) && is_protected
                && !options.is_locale_approved(locale, token_valid)
            {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code: if is_base {
                        String::from("PROTECTED_BASE_LOCALE_RULE_BLOCKED")
                    } else {
                        String::from("PROTECTED_LOCALE_RULE_BLOCKED")
                    },
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: locale.clone(),
                    message: format!(
                        "{} on protected locale {locale:?} requires explicit approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
        }

        for (key, delta) in &self.placeholder_contract_deltas {
            let matches_prefix = is_key_matching_prefixes(key, &self.protected_key_prefixes);
            let is_protected = matches_prefix || delta.before.as_ref().is_some_and(|c| c.protected);
            if matches!(
                delta.kind,
                I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
            ) && is_protected
                && !options.is_protected_key_approved(key, token_valid)
            {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code: String::from("PROTECTED_KEY_PREFIX_MUTATION_BLOCKED"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: key.clone(),
                    message: format!(
                        "{} on protected message_key {key:?} requires allow_protected_prefix_mutation (or scoped approval) and valid approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
        }

        violations.sort();
        violations
    }

    /// 试演将当前补丁应用到基线快照（纯内存、零副作用）。
    pub fn apply_to_baseline(
        &self,
        base: &I18nPluralRuleBaselineSnapshot,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleBaselineSnapshot, ApplyBaselineError> {
        self.validate().map_err(ApplyBaselineError::Integrity)?;
        base.validate().map_err(ApplyBaselineError::Integrity)?;

        if self.workspace_id != base.workspace_id {
            return Err(ApplyBaselineError::Integrity(format!(
                "workspace mismatch: patch {:?} expects {:?}, baseline has {:?}",
                self.patch_id, self.workspace_id, base.workspace_id
            )));
        }
        if self.base_revision != base.revision {
            return Err(ApplyBaselineError::Integrity(format!(
                "baseline revision mismatch: patch {:?} expects {}, baseline has {}",
                self.patch_id, self.base_revision, base.revision
            )));
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(ApplyBaselineError::ApprovalBlocked(vec![
                I18nPluralRuleDeltaAuditFinding {
                    code: String::from("REVISION_REGRESSION_BLOCKED"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: self.patch_id.clone(),
                    message: format!(
                        "target_revision {} is not greater than base_revision {}",
                        self.target_revision, self.base_revision
                    ),
                },
            ]));
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ApplyBaselineError::ApprovalBlocked(vec![
                I18nPluralRuleDeltaAuditFinding {
                    code: String::from("NOOP_PATCH_BLOCKED"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: self.patch_id.clone(),
                    message: String::from("patch contains zero delta operations"),
                },
            ]));
        }
        let actual_base_digest = base
            .compute_digest_hex()
            .map_err(ApplyBaselineError::Integrity)?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(ApplyBaselineError::Integrity(format!(
                "baseline digest mismatch: expected {}, actual {actual_base_digest}",
                self.base_snapshot_blake3_hex
            )));
        }

        let violations = self.evaluate_protected_approval(options);
        if !violations.is_empty() {
            return Err(ApplyBaselineError::ApprovalBlocked(violations));
        }

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(delta) = &self.base_locale_delta {
            if next.base_locale != delta.before {
                return Err(ApplyBaselineError::Integrity(format!(
                    "apply conflict on base_locale: expected {:?}, found {:?}",
                    delta.before, next.base_locale
                )));
            }
            next.base_locale = delta.after.clone();
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            match delta.kind {
                I18nPluralProtectedPrefixOpKind::Add => {
                    if !next.protected_key_prefixes.insert(prefix.clone()) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on prefix {prefix:?}: already exists"
                        )));
                    }
                }
                I18nPluralProtectedPrefixOpKind::Remove => {
                    if !next.protected_key_prefixes.remove(prefix) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on prefix {prefix:?}: not found"
                        )));
                    }
                }
            }
        }

        for (locale, delta) in &self.locale_rule_deltas {
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.plural_rules.contains_key(locale) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: already exists"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: missing after record"
                        )));
                    };
                    next.plural_rules.insert(locale.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    let Some(existing) = next.plural_rules.get(locale) else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: not found for Update"
                        )));
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: existing rule mismatches before"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: missing after record"
                        )));
                    };
                    next.plural_rules.insert(locale.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    let Some(existing) = next.plural_rules.get(locale) else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: not found for Remove"
                        )));
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on locale {locale:?}: existing rule mismatches before"
                        )));
                    }
                    next.plural_rules.remove(locale);
                }
            }
        }

        for (key, delta) in &self.placeholder_contract_deltas {
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.placeholder_contracts.contains_key(key) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: already exists"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: missing after record"
                        )));
                    };
                    next.placeholder_contracts
                        .insert(key.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    let Some(existing) = next.placeholder_contracts.get(key) else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: not found for Update"
                        )));
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: existing contract mismatches before"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: missing after record"
                        )));
                    };
                    next.placeholder_contracts
                        .insert(key.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    let Some(existing) = next.placeholder_contracts.get(key) else {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: not found for Remove"
                        )));
                    };
                    if delta.before.as_ref() != Some(existing) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on contract {key:?}: existing contract mismatches before"
                        )));
                    }
                    next.placeholder_contracts.remove(key);
                }
            }
        }

        for (key, delta) in &self.metadata_deltas {
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.metadata.contains_key(key) {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on metadata.{key}: already exists"
                        )));
                    }
                    if let Some(after) = &delta.after {
                        next.metadata.insert(key.clone(), after.clone());
                    }
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    if next.metadata.get(key) != delta.before.as_ref() {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on metadata.{key}: before value mismatch"
                        )));
                    }
                    if let Some(after) = &delta.after {
                        next.metadata.insert(key.clone(), after.clone());
                    }
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    if next.metadata.get(key) != delta.before.as_ref() {
                        return Err(ApplyBaselineError::Integrity(format!(
                            "apply conflict on metadata.{key}: before value mismatch"
                        )));
                    }
                    next.metadata.remove(key);
                }
            }
        }

        next.validate().map_err(ApplyBaselineError::Integrity)?;
        let actual_target_digest = next
            .compute_digest_hex()
            .map_err(ApplyBaselineError::Integrity)?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ApplyBaselineError::Integrity(format!(
                "apply patch {:?} target_snapshot_blake3_hex mismatch: expected {}, actual {actual_target_digest}",
                self.patch_id, self.target_snapshot_blake3_hex
            )));
        }
        Ok(next)
    }

    /// 返回补丁摘要视图。
    #[must_use]
    pub fn summary(&self) -> I18nPluralRuleDeltaPatchSummary {
        I18nPluralRuleDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_locale: self.base_locale.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            total_changes: self.stats.total_changes,
            verdict: self.preflight_audit.verdict,
            content_blake3_hex: self.content_blake3_hex.clone(),
            audit_hash: self.audit_hash.clone(),
        }
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version: found {}, expected {I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION}",
                self.schema_version
            ));
        }
        validate_i18n_plural_rule_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence: must be >= 1"));
        }
        validate_workspace_id(&self.workspace_id)?;
        let canonical_base = validate_i18n_plural_locale_tag(&self.base_locale)?;
        if canonical_base != self.base_locale {
            return Err(format!(
                "base_locale: {:?} must be canonicalized as {canonical_base:?}",
                self.base_locale
            ));
        }
        if self.protected_key_prefixes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES {
            return Err(format!(
                "protected_key_prefixes: length {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES}",
                self.protected_key_prefixes.len()
            ));
        }
        for prefix in &self.protected_key_prefixes {
            validate_i18n_plural_protected_prefix(prefix)?;
        }
        if self.base_revision == 0 {
            return Err(String::from("base_revision: must be >= 1"));
        }
        if self.target_revision == 0 {
            return Err(String::from("target_revision: must be >= 1"));
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.prev_audit_hash {
            validate_digest_hex("prev_audit_hash", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            I18N_PLURAL_RULE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            I18N_PLURAL_RULE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if let Some(delta) = &self.base_locale_delta {
            delta.validate()?;
        }
        let total_deltas = usize::from(self.base_locale_delta.is_some())
            + self.protected_prefix_deltas.len()
            + self.locale_rule_deltas.len()
            + self.placeholder_contract_deltas.len()
            + self.metadata_deltas.len();
        if total_deltas > I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total_deltas: length {total_deltas} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        for (k, d) in &self.protected_prefix_deltas {
            if k != &d.prefix {
                return Err(format!(
                    "protected_prefix_deltas: map key {k:?} does not match delta.prefix {:?}",
                    d.prefix
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.locale_rule_deltas {
            if k != &d.locale {
                return Err(format!(
                    "locale_rule_deltas: map key {k:?} does not match delta.locale {:?}",
                    d.locale
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.placeholder_contract_deltas {
            if k != &d.message_key {
                return Err(format!(
                    "placeholder_contract_deltas: map key {k:?} does not match delta.message_key {:?}",
                    d.message_key
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.metadata_deltas {
            if k != &d.key {
                return Err(format!(
                    "metadata_deltas: map key {k:?} does not match delta.key {:?}",
                    d.key
                ));
            }
            d.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }
}

/// 补丁试演应用错误分类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyBaselineError {
    /// 完整性、摘要或基线冲突错误（对应退出码 `153`）。
    Integrity(String),
    /// 受保护策略审批阻断（对应退出码 `154`）。
    ApprovalBlocked(Vec<I18nPluralRuleDeltaAuditFinding>),
}

/// 补丁快照轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchSummary {
    /// 补丁标识。
    pub patch_id: String,
    /// 序列号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线语种。
    pub base_locale: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 变更总数。
    pub total_changes: usize,
    /// 预检审计结论。
    pub verdict: I18nPluralRuleDeltaPreflightVerdict,
    /// 内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 审计链 BLAKE3 摘要。
    pub audit_hash: String,
}

// ============================================================================
// CLI 选项与结构化报告类型
// ============================================================================

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreInspectReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 整体完整性状态。
    pub integrity_status: I18nPluralRuleDeltaPatchStoreIntegrityStatus,
    /// 活跃文件是否存在。
    pub active_present: bool,
    /// 活跃文件是否校验通过。
    pub active_valid: bool,
    /// 备份文件是否存在。
    pub backup_present: bool,
    /// 有效历史文件数。
    pub valid_history_count: usize,
    /// 损坏历史文件数。
    pub corrupted_history_count: usize,
    /// 隔离区文件数。
    pub quarantine_file_count: usize,
    /// 残留临时文件数。
    pub residual_tmp_count: usize,
    /// 审计链是否完整连续。
    pub audit_chain_valid: bool,
    /// 当前活跃补丁摘要。
    pub active_summary: Option<I18nPluralRuleDeltaPatchSummary>,
    /// 历史有效补丁摘要（按序列号升序）。
    pub history_summaries: Vec<I18nPluralRuleDeltaPatchSummary>,
    /// 发现的问题详情列表。
    pub issues: Vec<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 是否启用严格模式（残留 `.tmp` / 隔离区坏文件 / 损坏 `.bak` 均判失败）。
    pub strict: bool,
    /// 可选仅校验指定序列号。
    pub target_seq: Option<u64>,
    /// 是否校验全量历史审计链连续性。
    pub check_audit_chain: bool,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// 单文件校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreFileCheck {
    /// 相对或规范化文件路径。
    pub path: String,
    /// 文件角色（`active` / `backup` / `history` / `temp` / `quarantine`）。
    pub role: String,
    /// 是否校验通过。
    pub ok: bool,
    /// 序列号（若解析成功）。
    pub sequence: Option<u64>,
    /// 补丁标识（若解析成功）。
    pub patch_id: Option<String>,
    /// 详情或错误信息。
    pub detail: String,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreVerifyReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 整体是否验证通过。
    pub verified: bool,
    /// 审计链是否完整连续。
    pub audit_chain_valid: bool,
    /// 通过校验的文件数。
    pub valid_file_count: usize,
    /// 校验失败的文件数。
    pub failed_file_count: usize,
    /// 逐文件校验记录。
    pub file_checks: Vec<I18nPluralRuleDeltaPatchStoreFileCheck>,
    /// 审计链与完整性错误列表。
    pub errors: Vec<String>,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 起始序列号。
    pub from_seq: u64,
    /// 目标序列号。
    pub to_seq: u64,
    /// 任意差异即阻断。
    pub fail_on_change: bool,
    /// 存在移除类变更即阻断。
    pub fail_on_removed: bool,
    /// 存在受保护区域变更即阻断。
    pub fail_on_protected_change: bool,
    /// 存在基线语种变更即阻断。
    pub fail_on_base_locale_change: bool,
    /// 存在审计级别退化即阻断。
    pub fail_on_audit_regression: bool,
    /// 目标补丁存在 `Blocked` 审计项即阻断。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// 差异条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nPluralRuleDeltaPatchDiffKind {
    /// 新增。
    Added,
    /// 移除。
    Removed,
    /// 修改。
    Modified,
}

impl I18nPluralRuleDeltaPatchDiffKind {
    /// 返回稳定小写名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// 单条补丁差异记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nPluralRuleDeltaPatchDiffEntry {
    /// 差异作用域（`base_locale` / `protected_prefix` / `locale_rule` / `placeholder_contract` / `metadata`）。
    pub scope: String,
    /// 目标键。
    pub key: String,
    /// 差异类型。
    pub kind: I18nPluralRuleDeltaPatchDiffKind,
    /// 变更摘要说明。
    pub detail: String,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreDiffReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 起始序列号。
    pub from_seq: u64,
    /// 目标序列号。
    pub to_seq: u64,
    /// 起始补丁标识。
    pub from_patch_id: String,
    /// 目标补丁标识。
    pub to_patch_id: String,
    /// 是否存在差异。
    pub changed: bool,
    /// 移除类差异数量。
    pub removed_change_count: usize,
    /// 受保护区域差异数量。
    pub protected_change_count: usize,
    /// 基线语种是否发生变化。
    pub base_locale_changed: bool,
    /// 审计结论是否退化。
    pub audit_regressed: bool,
    /// 目标补丁预检结论。
    pub to_verdict: I18nPluralRuleDeltaPreflightVerdict,
    /// 门禁是否全部通过。
    pub gate_passed: bool,
    /// 门禁阻断原因列表。
    pub gate_violations: Vec<String>,
    /// 结构化差异条目列表。
    pub entries: Vec<I18nPluralRuleDeltaPatchDiffEntry>,
    /// 差异确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 可选仅审计指定序列号（默认审计活跃快照，若无则审计最新历史快照）。
    pub target_seq: Option<u64>,
    /// 要求存储处于完全干净状态（无损坏/残留/隔离文件且审计链完整）。
    pub require_clean: bool,
    /// 存在 `Blocked` 预检审计项即阻断。
    pub fail_on_blocked: bool,
    /// 存在 `Warning` 预检审计项即阻断。
    pub fail_on_warnings: bool,
    /// 禁止变更 `base_locale`。
    pub disallow_base_locale_change: bool,
    /// 禁止移除受保护前缀。
    pub disallow_protected_prefix_removal: bool,
    /// 禁止修改/移除受保护语种规则。
    pub disallow_protected_locale_change: bool,
    /// 禁止修改/移除受保护占位符契约。
    pub disallow_protected_key_change: bool,
    /// 受保护审批选项。
    pub approval: I18nPluralRuleDeltaApprovalOptions,
    /// 允许的最大预检发现条目数。
    pub max_findings: Option<usize>,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreAuditReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 被审计补丁序列号。
    pub target_seq: u64,
    /// 被审计补丁标识。
    pub patch_id: String,
    /// 预检审计结论。
    pub preflight_verdict: I18nPluralRuleDeltaPreflightVerdict,
    /// 预检审计发现数量。
    pub preflight_finding_count: usize,
    /// 审计链是否完整。
    pub audit_chain_valid: bool,
    /// 门禁是否全部通过。
    pub gate_passed: bool,
    /// 门禁阻断条目列表。
    pub violations: Vec<I18nPluralRuleDeltaAuditFinding>,
    /// 补丁内嵌预检发现列表。
    pub preflight_findings: Vec<I18nPluralRuleDeltaAuditFinding>,
}

/// `replay` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreReplayOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 可选基线快照文件路径（RON 或 JSON；提供时执行逐补丁试演应用与目标摘要核验）。
    pub baseline_path: Option<PathBuf>,
    /// 可选起始序列号（含）。
    pub from_seq: Option<u64>,
    /// 可选终止序列号（含）。
    pub to_seq: Option<u64>,
    /// 受保护审批选项。
    pub approval: I18nPluralRuleDeltaApprovalOptions,
    /// 试演模式（始终不落盘修改存储）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `replay` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreReplayReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 是否试演模式。
    pub dry_run: bool,
    /// 重放的补丁数量。
    pub replayed_count: usize,
    /// 重放的序列号列表。
    pub replayed_sequences: Vec<u64>,
    /// 起始基线摘要（若提供基线或取首补丁 `base_snapshot_blake3_hex`）。
    pub initial_baseline_blake3_hex: Option<String>,
    /// 最终基线摘要。
    pub final_baseline_blake3_hex: Option<String>,
    /// 最终修订号。
    pub final_revision: Option<u64>,
    /// 最终基线语种。
    pub final_base_locale: Option<String>,
    /// 审计链是否完整连续。
    pub audit_chain_valid: bool,
    /// 是否全部重放通过。
    pub passed: bool,
}

/// `rollback` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreRollbackOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 目标序列号（与 `target_patch_id` 二选一）。
    pub target_seq: Option<u64>,
    /// 目标补丁标识（与 `target_seq` 二选一）。
    pub target_patch_id: Option<String>,
    /// 演练模式（不实际写入磁盘）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `rollback` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreRollbackReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 是否演练模式。
    pub dry_run: bool,
    /// 回滚前活跃序列号。
    pub previous_active_seq: Option<u64>,
    /// 回滚目标序列号。
    pub target_seq: u64,
    /// 回滚目标补丁标识。
    pub target_patch_id: String,
    /// 目标内容 BLAKE3 摘要。
    pub target_content_blake3_hex: String,
    /// 目标审计链哈希。
    pub target_audit_hash: String,
    /// 是否已创建备份文件。
    pub backup_written: bool,
}

/// `quarantine` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreQuarantineOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 是否执行自动隔离损坏文件与安全恢复。
    pub recover: bool,
    /// 是否执行历史/隔离区超限修剪。
    pub prune: bool,
    /// 历史保留上限。
    pub max_history: usize,
    /// 隔离区保留上限。
    pub max_quarantine: usize,
    /// 是否清理残留 `.tmp` 文件。
    pub clean_tmp: bool,
    /// 演练模式（不实际修改磁盘）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: I18nPluralRuleDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `quarantine` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreQuarantineReport {
    /// 存储目录规范化显示路径。
    pub store_dir: String,
    /// 是否演练模式。
    pub dry_run: bool,
    /// 恢复来源（`active` / `backup` / `history` / `none`）。
    pub restored_from: String,
    /// 受保护的当前活跃序列号。
    pub protected_active_seq: Option<u64>,
    /// 本次隔离的损坏文件名列表。
    pub quarantined_files: Vec<String>,
    /// 本次清理的残留 `.tmp` 文件名列表。
    pub cleaned_tmp_files: Vec<String>,
    /// 本次修剪的历史文件名列表。
    pub pruned_history_files: Vec<String>,
    /// 本次修剪的隔离区文件名列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 当前隔离区文件列表（字典序）。
    pub remaining_quarantine_files: Vec<String>,
    /// 剩余历史文件数。
    pub retained_history_count: usize,
}

// ============================================================================
// 命名、校验与持久化辅助函数
// ============================================================================

/// 生成标准历史补丁文件名：`seq_{sequence:020}.ron`。
#[must_use]
pub fn i18n_plural_rule_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史补丁文件名解析序列号。
#[must_use]
pub fn parse_i18n_plural_rule_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let suffix = format!(".{I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION}");
    let body = file_name.strip_prefix("seq_")?.strip_suffix(&suffix)?;
    if body.len() != 20 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    body.parse::<u64>().ok().filter(|seq| *seq > 0)
}

/// 校验补丁标识符。
pub fn validate_i18n_plural_rule_delta_patch_id(patch_id: &str) -> Result<(), String> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "patch_id: length {} must be within {I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN}..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN}",
            bytes.len()
        ));
    }
    if patch_id.contains("..")
        || patch_id.contains('/')
        || patch_id.contains('\\')
        || patch_id.contains('\0')
    {
        return Err(String::from(
            "patch_id: must not contain path separators or '..'",
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(String::from(
            "patch_id: must start with lowercase ASCII alphanumeric",
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(String::from("patch_id: allowed characters are [a-z0-9._-]"));
    }
    Ok(())
}

/// 校验审批令牌。
pub fn validate_i18n_plural_rule_approval_token(token: &str) -> Result<(), String> {
    if token.len() < I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(format!(
            "approval_token: must be {I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
        ));
    }
    Ok(())
}

/// 校验并规范化 BCP-47 语种标签（与 Persist PR #604 一致）。
pub fn validate_i18n_plural_locale_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN {
        return Err(format!(
            "locale: {raw:?} length must be within 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN}"
        ));
    }
    let normalized_sep = trimmed.replace('_', "-");
    let parts: Vec<&str> = normalized_sep.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!(
            "locale: {raw:?} must contain 1..=4 hyphen-separated subtags"
        ));
    }
    let lang = parts[0];
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(format!(
            "locale: primary language subtag in {raw:?} must be 2..=3 ASCII letters"
        ));
    }
    let mut out = String::with_capacity(normalized_sep.len());
    out.push_str(&lang.to_ascii_lowercase());
    for subtag in &parts[1..] {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(format!("locale: invalid subtag {subtag:?} in {raw:?}"));
        }
        out.push('-');
        if subtag.len() == 4 && subtag.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = subtag.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                for ch in chars {
                    out.push(ch.to_ascii_lowercase());
                }
            }
        } else if (subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
            || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit()))
        {
            out.push_str(&subtag.to_ascii_uppercase());
        } else {
            out.push_str(&subtag.to_ascii_lowercase());
        }
    }
    Ok(out)
}

/// 校验占位符名称。
pub fn validate_i18n_plural_placeholder_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN {
        return Err(format!(
            "placeholder_name: length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN}, got {}",
            name.len()
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(format!(
            "placeholder_name: {name:?} must start with an ASCII lowercase letter"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(format!(
            "placeholder_name: {name:?} must contain only ASCII lowercase letters, digits, or '_'"
        ));
    }
    Ok(())
}

/// 校验消息契约键。
pub fn validate_i18n_plural_contract_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN {
        return Err(format!(
            "message_key: length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN}, got {}",
            key.len()
        ));
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(format!(
            "message_key: {key:?} must not start/end with '.' or contain empty segments"
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "message_key: {key:?} must contain only ASCII lowercase letters, digits, '.', '_', or '-'"
        ));
    }
    Ok(())
}

/// 校验受保护消息键前缀。
pub fn validate_i18n_plural_protected_prefix(prefix: &str) -> Result<(), String> {
    if prefix.is_empty() || prefix.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN {
        return Err(format!(
            "protected_key_prefix: length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN}, got {}",
            prefix.len()
        ));
    }
    if prefix.starts_with('.') || prefix.contains("..") {
        return Err(String::from(
            "protected_key_prefix: must not start with '.' or contain '..'",
        ));
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(String::from(
            "protected_key_prefix: must contain only ASCII lowercase letters, digits, '.', '_', or '-'",
        ));
    }
    Ok(())
}

fn is_key_matching_prefixes(key: &str, prefixes: &BTreeSet<String>) -> bool {
    prefixes
        .iter()
        .any(|prefix| key.starts_with(prefix.as_str()))
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), String> {
    if workspace_id.is_empty()
        || workspace_id.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(format!(
            "workspace_id: length {} must be within 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}",
            workspace_id.len()
        ));
    }
    if workspace_id.starts_with('.')
        || workspace_id.ends_with('.')
        || workspace_id.contains("..")
        || workspace_id.contains('/')
        || workspace_id.contains('\\')
        || workspace_id.contains('\0')
    {
        return Err(String::from(
            "workspace_id: must not start/end with '.', contain '..', or path separators",
        ));
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(String::from(
            "workspace_id: allowed characters are ASCII alphanumeric, '.', '_', '-', ':'",
        ));
    }
    Ok(())
}

fn validate_required_text(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field}: must not be empty"));
    }
    if value.len() > max_len {
        return Err(format!(
            "{field}: length {} exceeds max {max_len}",
            value.len()
        ));
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(format!(
            "{field}: must not have leading/trailing whitespace or control chars"
        ));
    }
    Ok(())
}

fn validate_optional_text(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.len() > max_len {
        return Err(format!(
            "{field}: length {} exceeds max {max_len}",
            value.len()
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field}: must not contain control characters"));
    }
    Ok(())
}

fn validate_tags(field: &str, tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field}: length {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(format!("{field}: invalid tag {tag:?}"));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!(
                "{field}: tag {tag:?} contains unsupported character"
            ));
        }
    }
    Ok(())
}

fn validate_metadata_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field}: length {} exceeds max {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(format!("{field}: invalid map key {key:?}"));
        }
        if value.len() > MAX_KV_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(format!("{field}: invalid map value for key {key:?}"));
        }
    }
    Ok(())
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
            "{field}: invalid 64-char lowercase hex digest {value:?}"
        ))
    }
}

fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

fn compute_stats(
    base_locale_delta: Option<&I18nPluralBaseLocaleDelta>,
    protected_prefix_deltas: &BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    locale_rule_deltas: &BTreeMap<String, I18nLocalePluralRuleDelta>,
    placeholder_contract_deltas: &BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    metadata_deltas: &BTreeMap<String, I18nPluralMetadataDelta>,
) -> I18nPluralRuleDeltaPatchStats {
    let base_locale_changed = base_locale_delta.is_some();
    let mut locales_added = 0usize;
    let mut locales_updated = 0usize;
    let mut locales_removed = 0usize;
    for d in locale_rule_deltas.values() {
        match d.kind {
            I18nPluralRuleDeltaOpKind::Add => locales_added += 1,
            I18nPluralRuleDeltaOpKind::Update => locales_updated += 1,
            I18nPluralRuleDeltaOpKind::Remove => locales_removed += 1,
        }
    }
    let mut contracts_added = 0usize;
    let mut contracts_updated = 0usize;
    let mut contracts_removed = 0usize;
    for d in placeholder_contract_deltas.values() {
        match d.kind {
            I18nPluralRuleDeltaOpKind::Add => contracts_added += 1,
            I18nPluralRuleDeltaOpKind::Update => contracts_updated += 1,
            I18nPluralRuleDeltaOpKind::Remove => contracts_removed += 1,
        }
    }
    let mut protected_prefixes_added = 0usize;
    let mut protected_prefixes_removed = 0usize;
    for d in protected_prefix_deltas.values() {
        match d.kind {
            I18nPluralProtectedPrefixOpKind::Add => protected_prefixes_added += 1,
            I18nPluralProtectedPrefixOpKind::Remove => protected_prefixes_removed += 1,
        }
    }
    let metadata_changes = metadata_deltas.len();
    let total_changes = usize::from(base_locale_changed)
        + locales_added
        + locales_updated
        + locales_removed
        + contracts_added
        + contracts_updated
        + contracts_removed
        + protected_prefixes_added
        + protected_prefixes_removed
        + metadata_changes;

    I18nPluralRuleDeltaPatchStats {
        base_locale_changed,
        locales_added,
        locales_updated,
        locales_removed,
        contracts_added,
        contracts_updated,
        contracts_removed,
        protected_prefixes_added,
        protected_prefixes_removed,
        metadata_changes,
        total_changes,
    }
}

fn compute_preflight_audit(
    base_locale: &str,
    protected_key_prefixes: &BTreeSet<String>,
    base_locale_delta: Option<&I18nPluralBaseLocaleDelta>,
    protected_prefix_deltas: &BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    locale_rule_deltas: &BTreeMap<String, I18nLocalePluralRuleDelta>,
    placeholder_contract_deltas: &BTreeMap<String, I18nPluralPlaceholderContractDelta>,
) -> I18nPluralRuleDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if let Some(d) = base_locale_delta {
        has_blocked = true;
        findings.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("PROTECTED_BASE_LOCALE_CHANGE"),
            severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
            target: String::from("base_locale"),
            message: format!("base_locale changed from {:?} to {:?}", d.before, d.after),
        });
    }

    for (prefix, d) in protected_prefix_deltas {
        if d.kind == I18nPluralProtectedPrefixOpKind::Remove {
            has_blocked = true;
            findings.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("PROTECTED_PREFIX_REMOVAL"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: prefix.clone(),
                message: format!("Remove protected_key_prefixes entry {prefix:?}"),
            });
        }
    }

    for (locale, d) in locale_rule_deltas {
        let is_base = locale == base_locale;
        let is_protected = is_base || d.before.as_ref().is_some_and(|r| r.protected);
        if matches!(
            d.kind,
            I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
        ) && is_protected
        {
            has_blocked = true;
            findings.push(I18nPluralRuleDeltaAuditFinding {
                code: if is_base {
                    String::from("PROTECTED_BASE_LOCALE_RULE_MUTATION")
                } else {
                    String::from("PROTECTED_LOCALE_RULE_MUTATION")
                },
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: locale.clone(),
                message: format!("{} targets protected locale {locale:?}", d.kind.as_str()),
            });
        } else if d.kind == I18nPluralRuleDeltaOpKind::Remove {
            has_warning = true;
            findings.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("LOCALE_RULE_REMOVED"),
                severity: I18nPluralRuleDeltaAuditSeverity::Warning,
                target: locale.clone(),
                message: format!("Removed plural rule set for locale {locale:?}"),
            });
        }
    }

    for (key, d) in placeholder_contract_deltas {
        let matches_prefix = is_key_matching_prefixes(key, protected_key_prefixes);
        let is_protected = matches_prefix || d.before.as_ref().is_some_and(|c| c.protected);
        if matches!(
            d.kind,
            I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
        ) && is_protected
        {
            has_blocked = true;
            findings.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("PROTECTED_KEY_PREFIX_MUTATION"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: key.clone(),
                message: format!(
                    "{} targets protected placeholder contract {key:?}",
                    d.kind.as_str()
                ),
            });
        }
    }

    findings.sort();
    findings.truncate(I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        I18nPluralRuleDeltaPreflightVerdict::Blocked
    } else if has_warning {
        I18nPluralRuleDeltaPreflightVerdict::Warning
    } else {
        I18nPluralRuleDeltaPreflightVerdict::Approved
    };
    I18nPluralRuleDeltaPreflightAudit { verdict, findings }
}

/// 原子 LF 写入文件（同目录临时文件 + `sync_all` + `rename`）。
pub fn write_i18n_plural_rule_delta_patch_atomic_lf(
    path: &Path,
    content: &str,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let normalized = if content.contains("\r\n") {
        content.replace("\r\n", "\n")
    } else {
        content.to_owned()
    };
    let final_content = if normalized.ends_with('\n') {
        normalized
    } else {
        format!("{normalized}\n")
    };
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(
        ".{file_name}.{}.{seq}{I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX}",
        std::process::id()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    {
        let mut file = fs::File::create(&tmp_path)
            .map_err(|err| format!("failed to create temp file `{}`: {err}", tmp_path.display()))?;
        file.write_all(final_content.as_bytes())
            .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp file `{}`: {err}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// 将补丁快照按 Persist 目录契约写入存储目录（写 `history/seq_{seq:020}.ron` + 备份 + 原子更新 `active`）。
pub fn save_i18n_plural_rule_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let encoded = serialize_i18n_plural_rule_snapshot_to_canonical_ron(snapshot)?;
    let history_dir = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|err| {
        format!(
            "failed to create history dir `{}`: {err}",
            history_dir.display()
        )
    })?;
    let hist_path = history_dir.join(i18n_plural_rule_delta_patch_history_file_name(
        snapshot.sequence,
    ));
    write_i18n_plural_rule_delta_patch_atomic_lf(&hist_path, &encoded)?;

    let active_path = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let bak_path = backup_path_for(&active_path);
        let prev = fs::read_to_string(&active_path).map_err(|err| {
            format!(
                "failed to read active snapshot `{}`: {err}",
                active_path.display()
            )
        })?;
        write_i18n_plural_rule_delta_patch_atomic_lf(&bak_path, &prev)?;
    }
    write_i18n_plural_rule_delta_patch_atomic_lf(&active_path, &encoded)?;
    Ok(())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_PLURAL_RULE_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

// ============================================================================
// 规范 RON 序列化（与 `ron::ser::to_string_pretty` + `canonical_pretty_config` 逐字节对齐）
// ============================================================================

/// 将复数规则增量补丁快照序列化为规范 LF RON 文本。
pub fn serialize_i18n_plural_rule_snapshot_to_canonical_ron(
    snap: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::new();
    write_snapshot_ron(&mut out, snap, 0);
    out.push('\n');
    Ok(out)
}

/// 将基线快照序列化为规范 LF RON 文本。
pub fn serialize_i18n_plural_rule_baseline_to_canonical_ron(
    base: &I18nPluralRuleBaselineSnapshot,
) -> Result<String, String> {
    base.validate()?;
    let mut out = String::new();
    write_baseline_ron(&mut out, base, 0);
    out.push('\n');
    Ok(out)
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("    ");
    }
}

fn ron_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}

fn write_string_set_ron(out: &mut String, set: &BTreeSet<String>, depth: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in set {
        push_indent(out, depth + 1);
        out.push_str(&ron_escape_str(item));
        out.push_str(",\n");
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_string_map_ron(out: &mut String, map: &BTreeMap<String, String>, depth: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        push_indent(out, depth + 1);
        out.push_str(&ron_escape_str(k));
        out.push_str(": ");
        out.push_str(&ron_escape_str(v));
        out.push_str(",\n");
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_opt_string_ron(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => {
            out.push_str("Some(");
            out.push_str(&ron_escape_str(s));
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_int_range_ron(out: &mut String, r: I18nPluralIntRange, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "min: {},", r.min);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "max: {},", r.max);
    push_indent(out, depth);
    out.push(')');
}

fn write_modulo_condition_ron(out: &mut String, c: &I18nPluralModuloCondition, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    match c.divisor {
        Some(d) => {
            let _ = writeln!(out, "divisor: Some({d}),");
        }
        None => out.push_str("divisor: None,\n"),
    }
    push_indent(out, depth + 1);
    out.push_str("ranges: ");
    if c.ranges.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for r in &c.ranges {
            push_indent(out, depth + 2);
            write_int_range_ron(out, *r, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth + 1);
    let _ = writeln!(out, "negated: {},", c.negated);
    push_indent(out, depth);
    out.push(')');
}

fn write_predicate_clause_ron(out: &mut String, cl: &I18nPluralPredicateClause, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    out.push_str("conditions: ");
    if cl.conditions.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for c in &cl.conditions {
            push_indent(out, depth + 2);
            write_modulo_condition_ron(out, c, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_rule_branch_ron(out: &mut String, b: &I18nPluralRuleBranch, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "category: {},", b.category.as_str());
    push_indent(out, depth + 1);
    out.push_str("clauses: ");
    if b.clauses.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for cl in &b.clauses {
            push_indent(out, depth + 2);
            write_predicate_clause_ron(out, cl, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_locale_rule_set_ron(out: &mut String, rs: &I18nLocalePluralRuleSet, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locale: {},", ron_escape_str(&rs.locale));
    push_indent(out, depth + 1);
    out.push_str("branches: ");
    if rs.branches.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for b in &rs.branches {
            push_indent(out, depth + 2);
            write_rule_branch_ron(out, b, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected: {},", rs.protected);
    push_indent(out, depth + 1);
    out.push_str("custom_overrides: ");
    write_string_map_ron(out, &rs.custom_overrides, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("notes: ");
    write_opt_string_ron(out, rs.notes.as_deref());
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_slot_spec_ron(out: &mut String, s: &I18nPluralPlaceholderSlotSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "name: {},", ron_escape_str(&s.name));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "value_type: {},", s.value_type.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "required: {},", s.required);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plural_driver: {},", s.plural_driver);
    push_indent(out, depth + 1);
    out.push_str("format_hint: ");
    write_opt_string_ron(out, s.format_hint.as_deref());
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_contract_ron(out: &mut String, c: &I18nPluralPlaceholderContract, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "message_key: {},", ron_escape_str(&c.message_key));
    push_indent(out, depth + 1);
    out.push_str("slots: ");
    if c.slots.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in &c.slots {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_slot_spec_ron(out, v, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plural_required: {},", c.plural_required);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "allow_extra_placeholders: {},",
        c.allow_extra_placeholders
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected: {},", c.protected);
    push_indent(out, depth + 1);
    out.push_str("custom_overrides: ");
    write_string_map_ron(out, &c.custom_overrides, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("tags: ");
    write_string_set_ron(out, &c.tags, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_baseline_ron(out: &mut String, b: &I18nPluralRuleBaselineSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&b.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "revision: {},", b.revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_locale: {},", ron_escape_str(&b.base_locale));
    push_indent(out, depth + 1);
    out.push_str("protected_key_prefixes: ");
    write_string_set_ron(out, &b.protected_key_prefixes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("plural_rules: ");
    if b.plural_rules.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in &b.plural_rules {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_locale_rule_set_ron(out, v, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    out.push_str("placeholder_contracts: ");
    if b.placeholder_contracts.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in &b.placeholder_contracts {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_contract_ron(out, v, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    out.push_str("metadata: ");
    write_string_map_ron(out, &b.metadata, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_base_locale_delta_ron(out: &mut String, d: &I18nPluralBaseLocaleDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "before: {},", ron_escape_str(&d.before));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "after: {},", ron_escape_str(&d.after));
    push_indent(out, depth);
    out.push(')');
}

fn write_protected_prefix_delta_ron(
    out: &mut String,
    d: &I18nPluralProtectedPrefixDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "prefix: {},", ron_escape_str(&d.prefix));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_locale_rule_delta_ron(out: &mut String, d: &I18nLocalePluralRuleDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locale: {},", ron_escape_str(&d.locale));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    match &d.before {
        Some(rs) => {
            out.push_str("Some(");
            write_locale_rule_set_ron(out, rs, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    match &d.after {
        Some(rs) => {
            out.push_str("Some(");
            write_locale_rule_set_ron(out, rs, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_contract_delta_ron(
    out: &mut String,
    d: &I18nPluralPlaceholderContractDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "message_key: {},", ron_escape_str(&d.message_key));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    match &d.before {
        Some(c) => {
            out.push_str("Some(");
            write_contract_ron(out, c, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    match &d.after {
        Some(c) => {
            out.push_str("Some(");
            write_contract_ron(out, c, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_metadata_delta_ron(out: &mut String, d: &I18nPluralMetadataDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "key: {},", ron_escape_str(&d.key));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    write_opt_string_ron(out, d.before.as_deref());
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    write_opt_string_ron(out, d.after.as_deref());
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_stats_ron(out: &mut String, s: &I18nPluralRuleDeltaPatchStats, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_locale_changed: {},", s.base_locale_changed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locales_added: {},", s.locales_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locales_updated: {},", s.locales_updated);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "locales_removed: {},", s.locales_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "contracts_added: {},", s.contracts_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "contracts_updated: {},", s.contracts_updated);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "contracts_removed: {},", s.contracts_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_prefixes_added: {},",
        s.protected_prefixes_added
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_prefixes_removed: {},",
        s.protected_prefixes_removed
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "metadata_changes: {},", s.metadata_changes);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "total_changes: {},", s.total_changes);
    push_indent(out, depth);
    out.push(')');
}

fn write_audit_finding_ron(out: &mut String, f: &I18nPluralRuleDeltaAuditFinding, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "code: {},", ron_escape_str(&f.code));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "severity: {},", f.severity.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target: {},", ron_escape_str(&f.target));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "message: {},", ron_escape_str(&f.message));
    push_indent(out, depth);
    out.push(')');
}

fn write_preflight_audit_ron(
    out: &mut String,
    a: &I18nPluralRuleDeltaPreflightAudit,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "verdict: {},", a.verdict.as_str());
    push_indent(out, depth + 1);
    out.push_str("findings: ");
    if a.findings.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for f in &a.findings {
            push_indent(out, depth + 2);
            write_audit_finding_ron(out, f, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_delta_maps_ron(
    out: &mut String,
    base_locale_delta: Option<&I18nPluralBaseLocaleDelta>,
    protected_prefix_deltas: &BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    locale_rule_deltas: &BTreeMap<String, I18nLocalePluralRuleDelta>,
    placeholder_contract_deltas: &BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    metadata_deltas: &BTreeMap<String, I18nPluralMetadataDelta>,
    depth: usize,
) {
    push_indent(out, depth);
    out.push_str("base_locale_delta: ");
    match base_locale_delta {
        Some(d) => {
            out.push_str("Some(");
            write_base_locale_delta_ron(out, d, depth);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");

    push_indent(out, depth);
    out.push_str("protected_prefix_deltas: ");
    if protected_prefix_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in protected_prefix_deltas {
            push_indent(out, depth + 1);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_protected_prefix_delta_ron(out, v, depth + 1);
            out.push_str(",\n");
        }
        push_indent(out, depth);
        out.push_str("},\n");
    }

    push_indent(out, depth);
    out.push_str("locale_rule_deltas: ");
    if locale_rule_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in locale_rule_deltas {
            push_indent(out, depth + 1);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_locale_rule_delta_ron(out, v, depth + 1);
            out.push_str(",\n");
        }
        push_indent(out, depth);
        out.push_str("},\n");
    }

    push_indent(out, depth);
    out.push_str("placeholder_contract_deltas: ");
    if placeholder_contract_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in placeholder_contract_deltas {
            push_indent(out, depth + 1);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_contract_delta_ron(out, v, depth + 1);
            out.push_str(",\n");
        }
        push_indent(out, depth);
        out.push_str("},\n");
    }

    push_indent(out, depth);
    out.push_str("metadata_deltas: ");
    if metadata_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, v) in metadata_deltas {
            push_indent(out, depth + 1);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_metadata_delta_ron(out, v, depth + 1);
            out.push_str(",\n");
        }
        push_indent(out, depth);
        out.push_str("},\n");
    }
}

fn write_content_digest_view_ron(out: &mut String, snap: &I18nPluralRuleDeltaPatchSnapshot) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(
        out,
        "    workspace_id: {},",
        ron_escape_str(&snap.workspace_id)
    );
    let _ = writeln!(
        out,
        "    base_locale: {},",
        ron_escape_str(&snap.base_locale)
    );
    out.push_str("    protected_key_prefixes: ");
    write_string_set_ron(out, &snap.protected_key_prefixes, 1);
    out.push_str(",\n");
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: {},",
        ron_escape_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: {},",
        ron_escape_str(&snap.target_snapshot_blake3_hex)
    );
    write_delta_maps_ron(
        out,
        snap.base_locale_delta.as_ref(),
        &snap.protected_prefix_deltas,
        &snap.locale_rule_deltas,
        &snap.placeholder_contract_deltas,
        &snap.metadata_deltas,
        1,
    );
    out.push(')');
}

fn write_audit_chain_digest_view_ron(
    out: &mut String,
    snap: &I18nPluralRuleDeltaPatchSnapshot,
    prev_ref: &str,
) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: {},", ron_escape_str(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(
        out,
        "    workspace_id: {},",
        ron_escape_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(out, "    prev_audit_hash: {},", ron_escape_str(prev_ref));
    let _ = writeln!(out, "    author: {},", ron_escape_str(&snap.author));
    let _ = writeln!(out, "    reason: {},", ron_escape_str(&snap.reason));
    out.push_str("    approval_notes: ");
    write_string_map_ron(out, &snap.approval_notes, 1);
    out.push_str(",\n");
    out.push_str("    stats: ");
    write_stats_ron(out, &snap.stats, 1);
    out.push_str(",\n");
    out.push_str("    preflight_audit: ");
    write_preflight_audit_ron(out, &snap.preflight_audit, 1);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "    content_blake3_hex: {},",
        ron_escape_str(&snap.content_blake3_hex)
    );
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, snap: &I18nPluralRuleDeltaPatchSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", snap.schema_version);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "patch_id: {},", ron_escape_str(&snap.patch_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "sequence: {},", snap.sequence);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&snap.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_locale: {},", ron_escape_str(&snap.base_locale));
    push_indent(out, depth + 1);
    out.push_str("protected_key_prefixes: ");
    write_string_set_ron(out, &snap.protected_key_prefixes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_revision: {},", snap.base_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_revision: {},", snap.target_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "base_snapshot_blake3_hex: {},",
        ron_escape_str(&snap.base_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "target_snapshot_blake3_hex: {},",
        ron_escape_str(&snap.target_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    out.push_str("prev_audit_hash: ");
    write_opt_string_ron(out, snap.prev_audit_hash.as_deref());
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "author: {},", ron_escape_str(&snap.author));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "reason: {},", ron_escape_str(&snap.reason));
    write_delta_maps_ron(
        out,
        snap.base_locale_delta.as_ref(),
        &snap.protected_prefix_deltas,
        &snap.locale_rule_deltas,
        &snap.placeholder_contract_deltas,
        &snap.metadata_deltas,
        depth + 1,
    );
    push_indent(out, depth + 1);
    out.push_str("approval_notes: ");
    write_string_map_ron(out, &snap.approval_notes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("stats: ");
    write_stats_ron(out, &snap.stats, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("preflight_audit: ");
    write_preflight_audit_ron(out, &snap.preflight_audit, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&snap.content_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "audit_hash: {},", ron_escape_str(&snap.audit_hash));
    push_indent(out, depth);
    out.push(')');
}

// ============================================================================
// 严格 RON / JSON 解析器（拒绝未知字段、限制深度与体积）
// ============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Uint(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<Self>>),
    Seq(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Result<Self, String> {
        if input.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
            return Err(format!(
                "payload size {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES} bytes",
                input.len()
            ));
        }
        if input.contains('\0') {
            return Err(String::from("RON payload contains NUL byte"));
        }
        Ok(Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        })
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'/' && self.pos + 1 < self.bytes.len() {
                let next = self.bytes[self.pos + 1];
                if next == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                } else if next == b'*' {
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        return Err(String::from("unterminated RON block comment"));
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<RonValue, String> {
        let val = self.parse_value()?;
        self.skip_ws_and_comments()?;
        if self.pos != self.bytes.len() {
            return Err(format!("trailing RON tokens at byte offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit {MAX_RON_NESTING_DEPTH}"
            ));
        }
        let res = match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_seq(),
            Some(b'{') => self.parse_map(),
            Some(b'"') => self.parse_string().map(RonValue::Str),
            Some(b'0'..=b'9') => self.parse_uint().map(RonValue::Uint),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_or_option(),
            Some(other) => Err(format!(
                "unexpected byte '{}' at offset {}",
                other as char, self.pos
            )),
            None => Err(String::from("unexpected EOF while parsing RON value")),
        };
        self.depth -= 1;
        res
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '('
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_raw_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ')' after field `{key}` at offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(RonValue::Struct(fields))
    }

    fn parse_seq(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in RON sequence at offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(RonValue::Seq(items))
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' in RON map entry at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
        Ok(RonValue::Map(entries))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
                }
                let esc = self.bytes[self.pos];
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
                            return Err(String::from("expected '{' in RON unicode escape"));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated RON unicode escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|_| String::from("invalid UTF-8 in RON unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid RON unicode escape `{hex}`"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{hex}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape `\\{}`", other as char));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let ch = s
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
            .map_err(|_| String::from("invalid UTF-8 in integer"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|err| format!("invalid unsigned integer `{raw}`: {err}"))
    }

    fn parse_raw_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("invalid UTF-8 identifier"))
    }

    fn parse_ident_or_option(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_raw_ident()?;
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            "None" => Ok(RonValue::Option(None)),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b'(') {
                    return Err(format!("expected '(' after Some at offset {}", self.pos));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected ')' after Some(...) at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                Ok(RonValue::Option(Some(Box::new(inner))))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    // Named struct (e.g., `I18nPluralRuleDeltaPatchSnapshot(...)`)
                    self.parse_struct()
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }
}

fn expect_struct_fields<'a>(
    val: &'a RonValue,
    ctx: &str,
    allowed: &[&str],
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    let RonValue::Struct(map) = val else {
        return Err(format!("{ctx}: expected RON struct"));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field `{key}`"));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, RonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field `{field}`"))
}

fn ron_as_str(val: &RonValue, ctx: &str) -> Result<String, String> {
    match val {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_as_u64(val: &RonValue, ctx: &str) -> Result<u64, String> {
    match val {
        RonValue::Uint(v) => Ok(*v),
        _ => Err(format!("{ctx}: expected unsigned integer")),
    }
}

fn ron_as_usize(val: &RonValue, ctx: &str) -> Result<usize, String> {
    let v = ron_as_u64(val, ctx)?;
    usize::try_from(v).map_err(|_| format!("{ctx}: integer {v} overflows usize"))
}

fn ron_as_u32(val: &RonValue, ctx: &str) -> Result<u32, String> {
    let v = ron_as_u64(val, ctx)?;
    u32::try_from(v).map_err(|_| format!("{ctx}: integer {v} overflows u32"))
}

fn ron_as_bool(val: &RonValue, ctx: &str) -> Result<bool, String> {
    match val {
        RonValue::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_as_ident<'a>(val: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected enum variant identifier")),
    }
}

fn ron_as_opt_string(val: &RonValue, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonValue::Option(None) => Ok(None),
        RonValue::Option(Some(inner)) => ron_as_str(inner, ctx).map(Some),
        _ => Err(format!("{ctx}: expected Option<String>")),
    }
}

fn ron_as_string_set(val: &RonValue, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonValue::Seq(items) = val else {
        return Err(format!("{ctx}: expected sequence of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_as_str(item, ctx)?);
    }
    Ok(set)
}

fn ron_as_string_map(val: &RonValue, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonValue::Map(entries) = val else {
        return Err(format!("{ctx}: expected string map"));
    };
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        let ks = ron_as_str(k, ctx)?;
        let vs = ron_as_str(v, ctx)?;
        if map.insert(ks.clone(), vs).is_some() {
            return Err(format!("{ctx}: duplicate map key `{ks}`"));
        }
    }
    Ok(map)
}

fn decode_int_range_ron(val: &RonValue) -> Result<I18nPluralIntRange, String> {
    let m = expect_struct_fields(val, "I18nPluralIntRange", &["min", "max"])?;
    Ok(I18nPluralIntRange {
        min: ron_as_u64(req_field(m, "min", "I18nPluralIntRange")?, "min")?,
        max: ron_as_u64(req_field(m, "max", "I18nPluralIntRange")?, "max")?,
    })
}

fn decode_modulo_condition_ron(val: &RonValue) -> Result<I18nPluralModuloCondition, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralModuloCondition",
        &["divisor", "ranges", "negated"],
    )?;
    let divisor = match req_field(m, "divisor", "I18nPluralModuloCondition")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(ron_as_u64(inner, "divisor")?),
        _ => return Err(String::from("divisor: expected Option<u64>")),
    };
    let RonValue::Seq(range_vals) = req_field(m, "ranges", "I18nPluralModuloCondition")? else {
        return Err(String::from("ranges: expected sequence"));
    };
    let mut ranges = Vec::with_capacity(range_vals.len());
    for rv in range_vals {
        ranges.push(decode_int_range_ron(rv)?);
    }
    let negated = ron_as_bool(
        req_field(m, "negated", "I18nPluralModuloCondition")?,
        "negated",
    )?;
    Ok(I18nPluralModuloCondition {
        divisor,
        ranges,
        negated,
    })
}

fn decode_predicate_clause_ron(val: &RonValue) -> Result<I18nPluralPredicateClause, String> {
    let m = expect_struct_fields(val, "I18nPluralPredicateClause", &["conditions"])?;
    let RonValue::Seq(conds) = req_field(m, "conditions", "I18nPluralPredicateClause")? else {
        return Err(String::from("conditions: expected sequence"));
    };
    let mut conditions = Vec::with_capacity(conds.len());
    for c in conds {
        conditions.push(decode_modulo_condition_ron(c)?);
    }
    Ok(I18nPluralPredicateClause { conditions })
}

fn decode_rule_branch_ron(val: &RonValue) -> Result<I18nPluralRuleBranch, String> {
    let m = expect_struct_fields(val, "I18nPluralRuleBranch", &["category", "clauses"])?;
    let category = I18nPluralCategory::parse(ron_as_ident(
        req_field(m, "category", "I18nPluralRuleBranch")?,
        "category",
    )?)?;
    let RonValue::Seq(clause_vals) = req_field(m, "clauses", "I18nPluralRuleBranch")? else {
        return Err(String::from("clauses: expected sequence"));
    };
    let mut clauses = Vec::with_capacity(clause_vals.len());
    for cl in clause_vals {
        clauses.push(decode_predicate_clause_ron(cl)?);
    }
    Ok(I18nPluralRuleBranch { category, clauses })
}

fn decode_locale_rule_set_ron(val: &RonValue) -> Result<I18nLocalePluralRuleSet, String> {
    let m = expect_struct_fields(
        val,
        "I18nLocalePluralRuleSet",
        &[
            "locale",
            "branches",
            "protected",
            "custom_overrides",
            "notes",
        ],
    )?;
    let locale = ron_as_str(req_field(m, "locale", "I18nLocalePluralRuleSet")?, "locale")?;
    let RonValue::Seq(branch_vals) = req_field(m, "branches", "I18nLocalePluralRuleSet")? else {
        return Err(String::from("branches: expected sequence"));
    };
    let mut branches = Vec::with_capacity(branch_vals.len());
    for b in branch_vals {
        branches.push(decode_rule_branch_ron(b)?);
    }
    let protected = ron_as_bool(
        req_field(m, "protected", "I18nLocalePluralRuleSet")?,
        "protected",
    )?;
    let custom_overrides = ron_as_string_map(
        req_field(m, "custom_overrides", "I18nLocalePluralRuleSet")?,
        "custom_overrides",
    )?;
    let notes = ron_as_opt_string(req_field(m, "notes", "I18nLocalePluralRuleSet")?, "notes")?;
    Ok(I18nLocalePluralRuleSet {
        locale,
        branches,
        protected,
        custom_overrides,
        notes,
    })
}

fn decode_slot_spec_ron(val: &RonValue) -> Result<I18nPluralPlaceholderSlotSpec, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralPlaceholderSlotSpec",
        &[
            "name",
            "value_type",
            "required",
            "plural_driver",
            "format_hint",
        ],
    )?;
    Ok(I18nPluralPlaceholderSlotSpec {
        name: ron_as_str(
            req_field(m, "name", "I18nPluralPlaceholderSlotSpec")?,
            "name",
        )?,
        value_type: I18nPluralPlaceholderValueType::parse(ron_as_ident(
            req_field(m, "value_type", "I18nPluralPlaceholderSlotSpec")?,
            "value_type",
        )?)?,
        required: ron_as_bool(
            req_field(m, "required", "I18nPluralPlaceholderSlotSpec")?,
            "required",
        )?,
        plural_driver: ron_as_bool(
            req_field(m, "plural_driver", "I18nPluralPlaceholderSlotSpec")?,
            "plural_driver",
        )?,
        format_hint: ron_as_opt_string(
            req_field(m, "format_hint", "I18nPluralPlaceholderSlotSpec")?,
            "format_hint",
        )?,
    })
}

fn decode_contract_ron(val: &RonValue) -> Result<I18nPluralPlaceholderContract, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralPlaceholderContract",
        &[
            "message_key",
            "slots",
            "plural_required",
            "allow_extra_placeholders",
            "protected",
            "custom_overrides",
            "tags",
        ],
    )?;
    let message_key = ron_as_str(
        req_field(m, "message_key", "I18nPluralPlaceholderContract")?,
        "message_key",
    )?;
    let RonValue::Map(slot_entries) = req_field(m, "slots", "I18nPluralPlaceholderContract")?
    else {
        return Err(String::from("slots: expected map"));
    };
    let mut slots = BTreeMap::new();
    for (k, v) in slot_entries {
        let ks = ron_as_str(k, "slots key")?;
        if slots.insert(ks.clone(), decode_slot_spec_ron(v)?).is_some() {
            return Err(format!("slots: duplicate key `{ks}`"));
        }
    }
    Ok(I18nPluralPlaceholderContract {
        message_key,
        slots,
        plural_required: ron_as_bool(
            req_field(m, "plural_required", "I18nPluralPlaceholderContract")?,
            "plural_required",
        )?,
        allow_extra_placeholders: ron_as_bool(
            req_field(
                m,
                "allow_extra_placeholders",
                "I18nPluralPlaceholderContract",
            )?,
            "allow_extra_placeholders",
        )?,
        protected: ron_as_bool(
            req_field(m, "protected", "I18nPluralPlaceholderContract")?,
            "protected",
        )?,
        custom_overrides: ron_as_string_map(
            req_field(m, "custom_overrides", "I18nPluralPlaceholderContract")?,
            "custom_overrides",
        )?,
        tags: ron_as_string_set(
            req_field(m, "tags", "I18nPluralPlaceholderContract")?,
            "tags",
        )?,
    })
}

fn decode_base_locale_delta_ron(val: &RonValue) -> Result<I18nPluralBaseLocaleDelta, String> {
    let m = expect_struct_fields(val, "I18nPluralBaseLocaleDelta", &["before", "after"])?;
    Ok(I18nPluralBaseLocaleDelta {
        before: ron_as_str(
            req_field(m, "before", "I18nPluralBaseLocaleDelta")?,
            "before",
        )?,
        after: ron_as_str(req_field(m, "after", "I18nPluralBaseLocaleDelta")?, "after")?,
    })
}

fn decode_protected_prefix_delta_ron(
    val: &RonValue,
) -> Result<I18nPluralProtectedPrefixDelta, String> {
    let m = expect_struct_fields(val, "I18nPluralProtectedPrefixDelta", &["prefix", "kind"])?;
    Ok(I18nPluralProtectedPrefixDelta {
        prefix: ron_as_str(
            req_field(m, "prefix", "I18nPluralProtectedPrefixDelta")?,
            "prefix",
        )?,
        kind: I18nPluralProtectedPrefixOpKind::parse(ron_as_ident(
            req_field(m, "kind", "I18nPluralProtectedPrefixDelta")?,
            "kind",
        )?)?,
    })
}

fn decode_locale_rule_delta_ron(val: &RonValue) -> Result<I18nLocalePluralRuleDelta, String> {
    let m = expect_struct_fields(
        val,
        "I18nLocalePluralRuleDelta",
        &["locale", "kind", "before", "after"],
    )?;
    let before = match req_field(m, "before", "I18nLocalePluralRuleDelta")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(decode_locale_rule_set_ron(inner)?),
        _ => {
            return Err(String::from(
                "before: expected Option<I18nLocalePluralRuleSet>",
            ));
        }
    };
    let after = match req_field(m, "after", "I18nLocalePluralRuleDelta")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(decode_locale_rule_set_ron(inner)?),
        _ => {
            return Err(String::from(
                "after: expected Option<I18nLocalePluralRuleSet>",
            ));
        }
    };
    Ok(I18nLocalePluralRuleDelta {
        locale: ron_as_str(
            req_field(m, "locale", "I18nLocalePluralRuleDelta")?,
            "locale",
        )?,
        kind: I18nPluralRuleDeltaOpKind::parse(ron_as_ident(
            req_field(m, "kind", "I18nLocalePluralRuleDelta")?,
            "kind",
        )?)?,
        before,
        after,
    })
}

fn decode_contract_delta_ron(val: &RonValue) -> Result<I18nPluralPlaceholderContractDelta, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralPlaceholderContractDelta",
        &["message_key", "kind", "before", "after"],
    )?;
    let before = match req_field(m, "before", "I18nPluralPlaceholderContractDelta")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(decode_contract_ron(inner)?),
        _ => {
            return Err(String::from(
                "before: expected Option<I18nPluralPlaceholderContract>",
            ));
        }
    };
    let after = match req_field(m, "after", "I18nPluralPlaceholderContractDelta")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(decode_contract_ron(inner)?),
        _ => {
            return Err(String::from(
                "after: expected Option<I18nPluralPlaceholderContract>",
            ));
        }
    };
    Ok(I18nPluralPlaceholderContractDelta {
        message_key: ron_as_str(
            req_field(m, "message_key", "I18nPluralPlaceholderContractDelta")?,
            "message_key",
        )?,
        kind: I18nPluralRuleDeltaOpKind::parse(ron_as_ident(
            req_field(m, "kind", "I18nPluralPlaceholderContractDelta")?,
            "kind",
        )?)?,
        before,
        after,
    })
}

fn decode_metadata_delta_ron(val: &RonValue) -> Result<I18nPluralMetadataDelta, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralMetadataDelta",
        &["key", "kind", "before", "after"],
    )?;
    Ok(I18nPluralMetadataDelta {
        key: ron_as_str(req_field(m, "key", "I18nPluralMetadataDelta")?, "key")?,
        kind: I18nPluralRuleDeltaOpKind::parse(ron_as_ident(
            req_field(m, "kind", "I18nPluralMetadataDelta")?,
            "kind",
        )?)?,
        before: ron_as_opt_string(req_field(m, "before", "I18nPluralMetadataDelta")?, "before")?,
        after: ron_as_opt_string(req_field(m, "after", "I18nPluralMetadataDelta")?, "after")?,
    })
}

fn decode_stats_ron(val: &RonValue) -> Result<I18nPluralRuleDeltaPatchStats, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralRuleDeltaPatchStats",
        &[
            "base_locale_changed",
            "locales_added",
            "locales_updated",
            "locales_removed",
            "contracts_added",
            "contracts_updated",
            "contracts_removed",
            "protected_prefixes_added",
            "protected_prefixes_removed",
            "metadata_changes",
            "total_changes",
        ],
    )?;
    Ok(I18nPluralRuleDeltaPatchStats {
        base_locale_changed: ron_as_bool(
            req_field(m, "base_locale_changed", "stats")?,
            "base_locale_changed",
        )?,
        locales_added: ron_as_usize(req_field(m, "locales_added", "stats")?, "locales_added")?,
        locales_updated: ron_as_usize(
            req_field(m, "locales_updated", "stats")?,
            "locales_updated",
        )?,
        locales_removed: ron_as_usize(
            req_field(m, "locales_removed", "stats")?,
            "locales_removed",
        )?,
        contracts_added: ron_as_usize(
            req_field(m, "contracts_added", "stats")?,
            "contracts_added",
        )?,
        contracts_updated: ron_as_usize(
            req_field(m, "contracts_updated", "stats")?,
            "contracts_updated",
        )?,
        contracts_removed: ron_as_usize(
            req_field(m, "contracts_removed", "stats")?,
            "contracts_removed",
        )?,
        protected_prefixes_added: ron_as_usize(
            req_field(m, "protected_prefixes_added", "stats")?,
            "protected_prefixes_added",
        )?,
        protected_prefixes_removed: ron_as_usize(
            req_field(m, "protected_prefixes_removed", "stats")?,
            "protected_prefixes_removed",
        )?,
        metadata_changes: ron_as_usize(
            req_field(m, "metadata_changes", "stats")?,
            "metadata_changes",
        )?,
        total_changes: ron_as_usize(req_field(m, "total_changes", "stats")?, "total_changes")?,
    })
}

fn decode_audit_finding_ron(val: &RonValue) -> Result<I18nPluralRuleDeltaAuditFinding, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralRuleDeltaAuditFinding",
        &["code", "severity", "target", "message"],
    )?;
    Ok(I18nPluralRuleDeltaAuditFinding {
        code: ron_as_str(req_field(m, "code", "audit_finding")?, "code")?,
        severity: I18nPluralRuleDeltaAuditSeverity::parse(ron_as_ident(
            req_field(m, "severity", "audit_finding")?,
            "severity",
        )?)?,
        target: ron_as_str(req_field(m, "target", "audit_finding")?, "target")?,
        message: ron_as_str(req_field(m, "message", "audit_finding")?, "message")?,
    })
}

fn decode_preflight_audit_ron(val: &RonValue) -> Result<I18nPluralRuleDeltaPreflightAudit, String> {
    let m = expect_struct_fields(
        val,
        "I18nPluralRuleDeltaPreflightAudit",
        &["verdict", "findings"],
    )?;
    let verdict = I18nPluralRuleDeltaPreflightVerdict::parse(ron_as_ident(
        req_field(m, "verdict", "preflight_audit")?,
        "verdict",
    )?)?;
    let RonValue::Seq(items) = req_field(m, "findings", "preflight_audit")? else {
        return Err(String::from("findings: expected sequence"));
    };
    let mut findings = Vec::with_capacity(items.len());
    for item in items {
        findings.push(decode_audit_finding_ron(item)?);
    }
    Ok(I18nPluralRuleDeltaPreflightAudit { verdict, findings })
}

/// 严格从 RON 字符串解析并校验补丁快照（拒绝未知字段并校验双层 BLAKE3 摘要）。
pub fn parse_i18n_plural_rule_snapshot_from_ron(
    input: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, String> {
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let mut parser = RonParser::new(&normalized)?;
    let root = parser.parse_root()?;
    let m = expect_struct_fields(
        &root,
        "I18nPluralRuleDeltaPatchSnapshot",
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_locale",
            "protected_key_prefixes",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "prev_audit_hash",
            "author",
            "reason",
            "base_locale_delta",
            "protected_prefix_deltas",
            "locale_rule_deltas",
            "placeholder_contract_deltas",
            "metadata_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "content_blake3_hex",
            "audit_hash",
        ],
    )?;

    let base_locale_delta = match req_field(m, "base_locale_delta", "snapshot")? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => Some(decode_base_locale_delta_ron(inner)?),
        _ => return Err(String::from("base_locale_delta: expected Option")),
    };

    let RonValue::Map(prefix_entries) = req_field(m, "protected_prefix_deltas", "snapshot")? else {
        return Err(String::from("protected_prefix_deltas: expected map"));
    };
    let mut protected_prefix_deltas = BTreeMap::new();
    for (k, v) in prefix_entries {
        let ks = ron_as_str(k, "protected_prefix_deltas key")?;
        if protected_prefix_deltas
            .insert(ks.clone(), decode_protected_prefix_delta_ron(v)?)
            .is_some()
        {
            return Err(format!("protected_prefix_deltas: duplicate key `{ks}`"));
        }
    }

    let RonValue::Map(locale_entries) = req_field(m, "locale_rule_deltas", "snapshot")? else {
        return Err(String::from("locale_rule_deltas: expected map"));
    };
    let mut locale_rule_deltas = BTreeMap::new();
    for (k, v) in locale_entries {
        let ks = ron_as_str(k, "locale_rule_deltas key")?;
        if locale_rule_deltas
            .insert(ks.clone(), decode_locale_rule_delta_ron(v)?)
            .is_some()
        {
            return Err(format!("locale_rule_deltas: duplicate key `{ks}`"));
        }
    }

    let RonValue::Map(contract_entries) = req_field(m, "placeholder_contract_deltas", "snapshot")?
    else {
        return Err(String::from("placeholder_contract_deltas: expected map"));
    };
    let mut placeholder_contract_deltas = BTreeMap::new();
    for (k, v) in contract_entries {
        let ks = ron_as_str(k, "placeholder_contract_deltas key")?;
        if placeholder_contract_deltas
            .insert(ks.clone(), decode_contract_delta_ron(v)?)
            .is_some()
        {
            return Err(format!("placeholder_contract_deltas: duplicate key `{ks}`"));
        }
    }

    let RonValue::Map(meta_entries) = req_field(m, "metadata_deltas", "snapshot")? else {
        return Err(String::from("metadata_deltas: expected map"));
    };
    let mut metadata_deltas = BTreeMap::new();
    for (k, v) in meta_entries {
        let ks = ron_as_str(k, "metadata_deltas key")?;
        if metadata_deltas
            .insert(ks.clone(), decode_metadata_delta_ron(v)?)
            .is_some()
        {
            return Err(format!("metadata_deltas: duplicate key `{ks}`"));
        }
    }

    let snap = I18nPluralRuleDeltaPatchSnapshot {
        schema_version: ron_as_u32(
            req_field(m, "schema_version", "snapshot")?,
            "schema_version",
        )?,
        patch_id: ron_as_str(req_field(m, "patch_id", "snapshot")?, "patch_id")?,
        sequence: ron_as_u64(req_field(m, "sequence", "snapshot")?, "sequence")?,
        workspace_id: ron_as_str(req_field(m, "workspace_id", "snapshot")?, "workspace_id")?,
        base_locale: ron_as_str(req_field(m, "base_locale", "snapshot")?, "base_locale")?,
        protected_key_prefixes: ron_as_string_set(
            req_field(m, "protected_key_prefixes", "snapshot")?,
            "protected_key_prefixes",
        )?,
        base_revision: ron_as_u64(req_field(m, "base_revision", "snapshot")?, "base_revision")?,
        target_revision: ron_as_u64(
            req_field(m, "target_revision", "snapshot")?,
            "target_revision",
        )?,
        base_snapshot_blake3_hex: ron_as_str(
            req_field(m, "base_snapshot_blake3_hex", "snapshot")?,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: ron_as_str(
            req_field(m, "target_snapshot_blake3_hex", "snapshot")?,
            "target_snapshot_blake3_hex",
        )?,
        prev_audit_hash: ron_as_opt_string(
            req_field(m, "prev_audit_hash", "snapshot")?,
            "prev_audit_hash",
        )?,
        author: ron_as_str(req_field(m, "author", "snapshot")?, "author")?,
        reason: ron_as_str(req_field(m, "reason", "snapshot")?, "reason")?,
        base_locale_delta,
        protected_prefix_deltas,
        locale_rule_deltas,
        placeholder_contract_deltas,
        metadata_deltas,
        approval_notes: ron_as_string_map(
            req_field(m, "approval_notes", "snapshot")?,
            "approval_notes",
        )?,
        stats: decode_stats_ron(req_field(m, "stats", "snapshot")?)?,
        preflight_audit: decode_preflight_audit_ron(req_field(m, "preflight_audit", "snapshot")?)?,
        content_blake3_hex: ron_as_str(
            req_field(m, "content_blake3_hex", "snapshot")?,
            "content_blake3_hex",
        )?,
        audit_hash: ron_as_str(req_field(m, "audit_hash", "snapshot")?, "audit_hash")?,
    };
    snap.validate()?;
    Ok(snap)
}

/// 严格从 RON 字符串解析并校验基线快照。
pub fn parse_i18n_plural_rule_baseline_from_ron(
    input: &str,
) -> Result<I18nPluralRuleBaselineSnapshot, String> {
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let mut parser = RonParser::new(&normalized)?;
    let root = parser.parse_root()?;
    let m = expect_struct_fields(
        &root,
        "I18nPluralRuleBaselineSnapshot",
        &[
            "workspace_id",
            "revision",
            "base_locale",
            "protected_key_prefixes",
            "plural_rules",
            "placeholder_contracts",
            "metadata",
        ],
    )?;

    let RonValue::Map(rule_entries) = req_field(m, "plural_rules", "baseline")? else {
        return Err(String::from("plural_rules: expected map"));
    };
    let mut plural_rules = BTreeMap::new();
    for (k, v) in rule_entries {
        let ks = ron_as_str(k, "plural_rules key")?;
        if plural_rules
            .insert(ks.clone(), decode_locale_rule_set_ron(v)?)
            .is_some()
        {
            return Err(format!("plural_rules: duplicate key `{ks}`"));
        }
    }

    let RonValue::Map(contract_entries) = req_field(m, "placeholder_contracts", "baseline")? else {
        return Err(String::from("placeholder_contracts: expected map"));
    };
    let mut placeholder_contracts = BTreeMap::new();
    for (k, v) in contract_entries {
        let ks = ron_as_str(k, "placeholder_contracts key")?;
        if placeholder_contracts
            .insert(ks.clone(), decode_contract_ron(v)?)
            .is_some()
        {
            return Err(format!("placeholder_contracts: duplicate key `{ks}`"));
        }
    }

    let baseline = I18nPluralRuleBaselineSnapshot {
        workspace_id: ron_as_str(req_field(m, "workspace_id", "baseline")?, "workspace_id")?,
        revision: ron_as_u64(req_field(m, "revision", "baseline")?, "revision")?,
        base_locale: ron_as_str(req_field(m, "base_locale", "baseline")?, "base_locale")?,
        protected_key_prefixes: ron_as_string_set(
            req_field(m, "protected_key_prefixes", "baseline")?,
            "protected_key_prefixes",
        )?,
        plural_rules,
        placeholder_contracts,
        metadata: ron_as_string_map(req_field(m, "metadata", "baseline")?, "metadata")?,
    };
    baseline.validate()?;
    Ok(baseline)
}

/// 自动识别并解析基线快照（支持 RON 或 JSON）。
pub fn parse_i18n_plural_rule_baseline_auto_str(
    input: &str,
) -> Result<I18nPluralRuleBaselineSnapshot, String> {
    let trimmed = input.trim();
    if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(trimmed).map_err(|err| format!("invalid JSON: {err}"))?;
        let obj = parsed
            .as_object()
            .map_err(|err| format!("baseline JSON root: {err}"))?;
        return decode_baseline_from_json_obj(obj);
    }
    parse_i18n_plural_rule_baseline_from_ron(input)
}

fn decode_baseline_from_json_obj(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nPluralRuleBaselineSnapshot, String> {
    let allowed = [
        "workspace_id",
        "revision",
        "base_locale",
        "protected_key_prefixes",
        "plural_rules",
        "placeholder_contracts",
        "metadata",
    ];
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("baseline JSON: unknown field `{key}`"));
        }
    }
    let workspace_id = json_req_str(obj, "workspace_id")?;
    let revision = json_req_u64(obj, "revision")?;
    let base_locale = json_req_str(obj, "base_locale")?;
    let protected_key_prefixes = json_req_str_set(obj, "protected_key_prefixes")?;
    let rules_obj = obj
        .get("plural_rules")
        .ok_or_else(|| String::from("baseline JSON: missing `plural_rules`"))?
        .as_object()
        .map_err(|e| format!("plural_rules: {e}"))?;
    let mut plural_rules = BTreeMap::new();
    for (k, v) in rules_obj {
        let robj = v
            .as_object()
            .map_err(|e| format!("plural_rules.{k}: {e}"))?;
        plural_rules.insert(k.clone(), decode_locale_rule_set_json(robj)?);
    }
    let contracts_obj = obj
        .get("placeholder_contracts")
        .ok_or_else(|| String::from("baseline JSON: missing `placeholder_contracts`"))?
        .as_object()
        .map_err(|e| format!("placeholder_contracts: {e}"))?;
    let mut placeholder_contracts = BTreeMap::new();
    for (k, v) in contracts_obj {
        let cobj = v
            .as_object()
            .map_err(|e| format!("placeholder_contracts.{k}: {e}"))?;
        placeholder_contracts.insert(k.clone(), decode_contract_json(cobj)?);
    }
    let metadata = json_req_str_map(obj, "metadata")?;
    let baseline = I18nPluralRuleBaselineSnapshot {
        workspace_id,
        revision,
        base_locale,
        protected_key_prefixes,
        plural_rules,
        placeholder_contracts,
        metadata,
    };
    baseline.validate()?;
    Ok(baseline)
}

fn json_req_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing field `{key}`"))?
        .as_str()
        .map(str::to_owned)
        .map_err(|e| format!("{key}: {e}"))
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing field `{key}`"))?
        .as_u64()
        .map_err(|e| format!("{key}: {e}"))
}

fn json_req_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing field `{key}`"))?
        .as_bool()
        .map_err(|e| format!("{key}: {e}"))
}

fn json_opt_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        Some(ParsedJson::Null) | None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|e| format!("{key}: {e}")),
    }
}

fn json_req_str_set(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let arr = obj
        .get(key)
        .ok_or_else(|| format!("missing field `{key}`"))?
        .as_array()
        .map_err(|e| format!("{key}: {e}"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        set.insert(item.as_str().map_err(|e| format!("{key}: {e}"))?.to_owned());
    }
    Ok(set)
}

fn json_req_str_map(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let m = obj
        .get(key)
        .ok_or_else(|| format!("missing field `{key}`"))?
        .as_object()
        .map_err(|e| format!("{key}: {e}"))?;
    let mut out = BTreeMap::new();
    for (k, v) in m {
        out.insert(
            k.clone(),
            v.as_str()
                .map_err(|e| format!("{key}.{k}: {e}"))?
                .to_owned(),
        );
    }
    Ok(out)
}

fn decode_locale_rule_set_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nLocalePluralRuleSet, String> {
    let locale = json_req_str(obj, "locale")?;
    let branches_arr = obj
        .get("branches")
        .ok_or_else(|| String::from("missing field `branches`"))?
        .as_array()
        .map_err(|e| format!("branches: {e}"))?;
    let mut branches = Vec::with_capacity(branches_arr.len());
    for b in branches_arr {
        let bobj = b.as_object().map_err(|e| format!("branch: {e}"))?;
        let category = I18nPluralCategory::parse(&json_req_str(bobj, "category")?)?;
        let clauses_arr = bobj
            .get("clauses")
            .ok_or_else(|| String::from("missing field `clauses`"))?
            .as_array()
            .map_err(|e| format!("clauses: {e}"))?;
        let mut clauses = Vec::with_capacity(clauses_arr.len());
        for cl in clauses_arr {
            let clobj = cl.as_object().map_err(|e| format!("clause: {e}"))?;
            let conds_arr = clobj
                .get("conditions")
                .ok_or_else(|| String::from("missing field `conditions`"))?
                .as_array()
                .map_err(|e| format!("conditions: {e}"))?;
            let mut conditions = Vec::with_capacity(conds_arr.len());
            for c in conds_arr {
                let cobj = c.as_object().map_err(|e| format!("condition: {e}"))?;
                let divisor = match cobj.get("divisor") {
                    Some(ParsedJson::Null) | None => None,
                    Some(v) => Some(v.as_u64().map_err(|e| format!("divisor: {e}"))?),
                };
                let ranges_arr = cobj
                    .get("ranges")
                    .ok_or_else(|| String::from("missing field `ranges`"))?
                    .as_array()
                    .map_err(|e| format!("ranges: {e}"))?;
                let mut ranges = Vec::with_capacity(ranges_arr.len());
                for r in ranges_arr {
                    let robj = r.as_object().map_err(|e| format!("range: {e}"))?;
                    ranges.push(I18nPluralIntRange {
                        min: json_req_u64(robj, "min")?,
                        max: json_req_u64(robj, "max")?,
                    });
                }
                let negated = json_req_bool(cobj, "negated")?;
                conditions.push(I18nPluralModuloCondition {
                    divisor,
                    ranges,
                    negated,
                });
            }
            clauses.push(I18nPluralPredicateClause { conditions });
        }
        branches.push(I18nPluralRuleBranch { category, clauses });
    }
    Ok(I18nLocalePluralRuleSet {
        locale,
        branches,
        protected: json_req_bool(obj, "protected")?,
        custom_overrides: json_req_str_map(obj, "custom_overrides")?,
        notes: json_opt_str(obj, "notes")?,
    })
}

fn decode_contract_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<I18nPluralPlaceholderContract, String> {
    let message_key = json_req_str(obj, "message_key")?;
    let slots_obj = obj
        .get("slots")
        .ok_or_else(|| String::from("missing field `slots`"))?
        .as_object()
        .map_err(|e| format!("slots: {e}"))?;
    let mut slots = BTreeMap::new();
    for (k, v) in slots_obj {
        let sobj = v.as_object().map_err(|e| format!("slots.{k}: {e}"))?;
        slots.insert(
            k.clone(),
            I18nPluralPlaceholderSlotSpec {
                name: json_req_str(sobj, "name")?,
                value_type: I18nPluralPlaceholderValueType::parse(&json_req_str(
                    sobj,
                    "value_type",
                )?)?,
                required: json_req_bool(sobj, "required")?,
                plural_driver: json_req_bool(sobj, "plural_driver")?,
                format_hint: json_opt_str(sobj, "format_hint")?,
            },
        );
    }
    Ok(I18nPluralPlaceholderContract {
        message_key,
        slots,
        plural_required: json_req_bool(obj, "plural_required")?,
        allow_extra_placeholders: json_req_bool(obj, "allow_extra_placeholders")?,
        protected: json_req_bool(obj, "protected")?,
        custom_overrides: json_req_str_map(obj, "custom_overrides")?,
        tags: json_req_str_set(obj, "tags")?,
    })
}

// ============================================================================
// 存储扫描与审计链校验核心引擎
// ============================================================================

struct StoreScanResult {
    active_present: bool,
    active_snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    active_error: Option<String>,
    backup_present: bool,
    backup_snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    backup_error: Option<String>,
    valid_history: BTreeMap<u64, (PathBuf, I18nPluralRuleDeltaPatchSnapshot)>,
    corrupted_history: Vec<(PathBuf, String)>,
    quarantine_files: Vec<PathBuf>,
    residual_tmp_files: Vec<PathBuf>,
    audit_chain_errors: Vec<String>,
}

fn load_and_validate_snapshot_file(
    path: &Path,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, String> {
    let raw =
        fs::read(path).map_err(|err| format!("IO read failed `{}`: {err}", path.display()))?;
    if raw.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file `{}` size {} exceeds max {I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            raw.len()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|err| format!("invalid UTF-8 in `{}`: {err}", path.display()))?;
    parse_i18n_plural_rule_snapshot_from_ron(text)
}

fn collect_sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read dir `{}`: {err}", dir.display()))?;
    for entry in rd {
        let entry =
            entry.map_err(|err| format!("failed to iterate dir `{}`: {err}", dir.display()))?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn scan_store_directory(store_dir: &Path) -> Result<StoreScanResult, String> {
    if !store_dir.exists() || !store_dir.is_dir() {
        return Err(format!(
            "store directory does not exist or is not a directory: `{}`",
            store_dir.display()
        ));
    }

    let active_path = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_present = active_path.is_file();
    let (active_snapshot, active_error) = if active_present {
        match load_and_validate_snapshot_file(&active_path) {
            Ok(snap) => (Some(snap), None),
            Err(err) => (None, Some(err)),
        }
    } else {
        (None, None)
    };

    let bak_path = backup_path_for(&active_path);
    let backup_present = bak_path.is_file();
    let (backup_snapshot, backup_error) = if backup_present {
        match load_and_validate_snapshot_file(&bak_path) {
            Ok(snap) => (Some(snap), None),
            Err(err) => (None, Some(err)),
        }
    } else {
        (None, None)
    };

    let mut residual_tmp_files = Vec::new();
    for entry in collect_sorted_entries(store_dir)? {
        if entry.is_file()
            && entry
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX))
        {
            residual_tmp_files.push(entry);
        }
    }

    let history_dir = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut valid_history = BTreeMap::new();
    let mut corrupted_history = Vec::new();
    for entry in collect_sorted_entries(&history_dir)? {
        if !entry.is_file() {
            continue;
        }
        let name = entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.ends_with(I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX) {
            residual_tmp_files.push(entry);
            continue;
        }
        let Some(expected_seq) = parse_i18n_plural_rule_delta_patch_history_sequence(name) else {
            let reason = format!("unexpected history file name `{name}`");
            corrupted_history.push((entry, reason));
            continue;
        };
        match load_and_validate_snapshot_file(&entry) {
            Ok(snap) => {
                if snap.sequence != expected_seq {
                    corrupted_history.push((
                        entry,
                        format!(
                            "history filename sequence {expected_seq} != snapshot.sequence {}",
                            snap.sequence
                        ),
                    ));
                } else {
                    valid_history.insert(expected_seq, (entry, snap));
                }
            }
            Err(err) => corrupted_history.push((entry, err)),
        }
    }

    let quarantine_dir = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut quarantine_files = Vec::new();
    for entry in collect_sorted_entries(&quarantine_dir)? {
        if entry.is_file() {
            quarantine_files.push(entry);
        }
    }

    let audit_chain_errors = verify_audit_chain(&valid_history, active_snapshot.as_ref());

    Ok(StoreScanResult {
        active_present,
        active_snapshot,
        active_error,
        backup_present,
        backup_snapshot,
        backup_error,
        valid_history,
        corrupted_history,
        quarantine_files,
        residual_tmp_files,
        audit_chain_errors,
    })
}

fn verify_audit_chain(
    valid_history: &BTreeMap<u64, (PathBuf, I18nPluralRuleDeltaPatchSnapshot)>,
    active_snapshot: Option<&I18nPluralRuleDeltaPatchSnapshot>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut prev: Option<&I18nPluralRuleDeltaPatchSnapshot> = None;

    for (seq, (_, snap)) in valid_history {
        if let Some(prev_snap) = prev {
            if *seq == prev_snap.sequence + 1 {
                let expected_prev = Some(prev_snap.audit_hash.as_str());
                let actual_prev = snap.prev_audit_hash.as_deref();
                if actual_prev != expected_prev {
                    errors.push(format!(
                        "audit chain break at seq {seq} ({:?}): expected prev_audit_hash {:?}, found {:?}",
                        snap.patch_id, expected_prev, actual_prev
                    ));
                }
            }
        } else if *seq == 1
            && let Some(prev_hash) = &snap.prev_audit_hash
            && prev_hash != I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
        {
            errors.push(format!(
                "audit chain genesis mismatch at seq 1 ({:?}): unexpected prev_audit_hash {prev_hash:?}",
                snap.patch_id
            ));
        }
        prev = Some(snap);
    }

    if let Some(active) = active_snapshot
        && let Some((_, hist_snap)) = valid_history.get(&active.sequence)
        && hist_snap.audit_hash != active.audit_hash
    {
        errors.push(format!(
            "active snapshot seq {} audit_hash {} does not match history audit_hash {}",
            active.sequence, active.audit_hash, hist_snap.audit_hash
        ));
    }

    errors
}

fn load_snapshot_by_seq(
    store_dir: &Path,
    seq: u64,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, (u8, &'static str, String)> {
    let hist_path = store_dir
        .join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_plural_rule_delta_patch_history_file_name(seq));
    if hist_path.is_file() {
        let snap = load_and_validate_snapshot_file(&hist_path).map_err(|err| {
            (
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                "SNAPSHOT_CORRUPTED",
                format!("corrupted snapshot at seq {seq}: {err}"),
            )
        })?;
        if snap.sequence != seq {
            return Err((
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                "SEQUENCE_MISMATCH",
                format!(
                    "history seq {seq} file contains mismatched sequence {}",
                    snap.sequence
                ),
            ));
        }
        return Ok(snap);
    }
    let active_path = store_dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let snap = load_and_validate_snapshot_file(&active_path).map_err(|err| {
            (
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                "ACTIVE_SNAPSHOT_CORRUPTED",
                format!("corrupted active snapshot: {err}"),
            )
        })?;
        if snap.sequence == seq {
            return Ok(snap);
        }
    }
    Err((
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
        "SEQUENCE_NOT_FOUND",
        format!(
            "snapshot sequence {seq} not found in store `{}`",
            store_dir.display()
        ),
    ))
}

// ============================================================================
// 公共 CLI 核心 API（inspect / verify / diff / audit / replay / rollback / quarantine）
// ============================================================================

/// 执行 `inspect` 只读检视。
pub fn inspect_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreInspectOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreInspectReport, String), HubError> {
    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    let mut issues = Vec::new();
    if let Some(err) = &scan.active_error {
        issues.push(format!("active snapshot invalid: {err}"));
    }
    if let Some(err) = &scan.backup_error {
        issues.push(format!("backup snapshot invalid: {err}"));
    }
    for (path, err) in &scan.corrupted_history {
        issues.push(format!(
            "history `{}` invalid: {err}",
            normalize_display_path(path)
        ));
    }
    issues.extend(scan.audit_chain_errors.iter().cloned());

    let integrity_status = if !issues.is_empty() {
        I18nPluralRuleDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !scan.active_present && scan.valid_history.is_empty() {
        I18nPluralRuleDeltaPatchStoreIntegrityStatus::Empty
    } else {
        I18nPluralRuleDeltaPatchStoreIntegrityStatus::Healthy
    };

    let report = I18nPluralRuleDeltaPatchStoreInspectReport {
        store_dir: normalize_display_path(&options.store_dir),
        integrity_status,
        active_present: scan.active_present,
        active_valid: scan.active_snapshot.is_some(),
        backup_present: scan.backup_present,
        valid_history_count: scan.valid_history.len(),
        corrupted_history_count: scan.corrupted_history.len(),
        quarantine_file_count: scan.quarantine_files.len(),
        residual_tmp_count: scan.residual_tmp_files.len(),
        audit_chain_valid: scan.audit_chain_errors.is_empty(),
        active_summary: scan
            .active_snapshot
            .as_ref()
            .map(I18nPluralRuleDeltaPatchSnapshot::summary),
        history_summaries: scan
            .valid_history
            .values()
            .map(|(_, s)| s.summary())
            .collect(),
        issues,
    };

    let rendered = render_inspect_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

/// 执行 `verify` 完整性与审计链校验。
pub fn verify_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreVerifyOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreVerifyReport, String), HubError> {
    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    let mut file_checks = Vec::new();
    let mut errors = Vec::new();

    if let Some(target_seq) = options.target_seq {
        let hist_path = options
            .store_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(i18n_plural_rule_delta_patch_history_file_name(target_seq));
        if !hist_path.is_file() {
            return Err(make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "SEQUENCE_NOT_FOUND",
                &format!("history snapshot seq {target_seq} not found"),
                options.format,
            ));
        }
        match load_and_validate_snapshot_file(&hist_path) {
            Ok(snap) if snap.sequence == target_seq => {
                file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(&hist_path),
                    role: String::from("history"),
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id),
                    detail: String::from("ok"),
                });
            }
            Ok(snap) => {
                let msg = format!(
                    "sequence mismatch: filename seq {target_seq}, payload seq {}",
                    snap.sequence
                );
                errors.push(msg.clone());
                file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(&hist_path),
                    role: String::from("history"),
                    ok: false,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id),
                    detail: msg,
                });
            }
            Err(err) => {
                errors.push(err.clone());
                file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(&hist_path),
                    role: String::from("history"),
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    detail: err,
                });
            }
        }
    } else {
        let active_path = options
            .store_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
        if scan.active_present {
            match (&scan.active_snapshot, &scan.active_error) {
                (Some(snap), None) => file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(&active_path),
                    role: String::from("active"),
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id.clone()),
                    detail: String::from("ok"),
                }),
                (_, Some(err)) => {
                    errors.push(format!("active: {err}"));
                    file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                        path: normalize_display_path(&active_path),
                        role: String::from("active"),
                        ok: false,
                        sequence: None,
                        patch_id: None,
                        detail: err.clone(),
                    });
                }
                _ => {}
            }
        }
        let bak_path = backup_path_for(&active_path);
        if scan.backup_present {
            match (&scan.backup_snapshot, &scan.backup_error) {
                (Some(snap), None) => file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(&bak_path),
                    role: String::from("backup"),
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id.clone()),
                    detail: String::from("ok"),
                }),
                (_, Some(err)) => {
                    errors.push(format!("backup: {err}"));
                    file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                        path: normalize_display_path(&bak_path),
                        role: String::from("backup"),
                        ok: false,
                        sequence: None,
                        patch_id: None,
                        detail: err.clone(),
                    });
                }
                _ => {}
            }
        }
        for (path, snap) in scan.valid_history.values() {
            file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                path: normalize_display_path(path),
                role: String::from("history"),
                ok: true,
                sequence: Some(snap.sequence),
                patch_id: Some(snap.patch_id.clone()),
                detail: String::from("ok"),
            });
        }
        for (path, err) in &scan.corrupted_history {
            errors.push(format!("history `{}`: {err}", normalize_display_path(path)));
            file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                path: normalize_display_path(path),
                role: String::from("history"),
                ok: false,
                sequence: None,
                patch_id: None,
                detail: err.clone(),
            });
        }
        if options.check_audit_chain {
            errors.extend(scan.audit_chain_errors.iter().cloned());
        }
        if options.strict {
            for tmp in &scan.residual_tmp_files {
                let msg = format!(
                    "strict mode: residual temp file `{}`",
                    normalize_display_path(tmp)
                );
                errors.push(msg.clone());
                file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(tmp),
                    role: String::from("temp"),
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    detail: msg,
                });
            }
            for q in &scan.quarantine_files {
                let msg = format!(
                    "strict mode: quarantine file present `{}`",
                    normalize_display_path(q)
                );
                errors.push(msg.clone());
                file_checks.push(I18nPluralRuleDeltaPatchStoreFileCheck {
                    path: normalize_display_path(q),
                    role: String::from("quarantine"),
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    detail: msg,
                });
            }
        }
    }

    let valid_file_count = file_checks.iter().filter(|c| c.ok).count();
    let failed_file_count = file_checks.iter().filter(|c| !c.ok).count();
    let audit_chain_valid = scan.audit_chain_errors.is_empty();
    let verified = errors.is_empty() && failed_file_count == 0;

    let report = I18nPluralRuleDeltaPatchStoreVerifyReport {
        store_dir: normalize_display_path(&options.store_dir),
        strict: options.strict,
        verified,
        audit_chain_valid,
        valid_file_count,
        failed_file_count,
        file_checks,
        errors,
    };

    let rendered = render_verify_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    if !report.verified {
        return Err(HubError::I18nPluralRuleDeltaPatchStoreVerifyFailed {
            code: "I18N_PLURAL_RULE_DELTA_PATCH_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 计算两版快照的结构化差异（纯内存确定性计算）。
#[must_use]
pub fn compute_i18n_plural_rule_delta_patch_diff(
    from: &I18nPluralRuleDeltaPatchSnapshot,
    to: &I18nPluralRuleDeltaPatchSnapshot,
) -> (Vec<I18nPluralRuleDeltaPatchDiffEntry>, String) {
    let mut entries = Vec::new();

    if from.base_locale != to.base_locale {
        entries.push(I18nPluralRuleDeltaPatchDiffEntry {
            scope: String::from("base_locale"),
            key: String::from("base_locale"),
            kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
            detail: format!("{} -> {}", from.base_locale, to.base_locale),
        });
    }

    let all_prefixes: BTreeSet<&String> = from
        .protected_prefix_deltas
        .keys()
        .chain(to.protected_prefix_deltas.keys())
        .collect();
    for prefix in all_prefixes {
        match (
            from.protected_prefix_deltas.get(prefix),
            to.protected_prefix_deltas.get(prefix),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("protected_prefix"),
                key: prefix.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                detail: format!("op={}", after.kind.as_str()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("protected_prefix"),
                key: prefix.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                detail: format!("prev_op={}", before.kind.as_str()),
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("protected_prefix"),
                    key: prefix.clone(),
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    detail: format!("{} -> {}", before.kind.as_str(), after.kind.as_str()),
                });
            }
            _ => {}
        }
    }

    let all_locales: BTreeSet<&String> = from
        .locale_rule_deltas
        .keys()
        .chain(to.locale_rule_deltas.keys())
        .collect();
    for locale in all_locales {
        match (
            from.locale_rule_deltas.get(locale),
            to.locale_rule_deltas.get(locale),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("locale_rule"),
                key: locale.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                detail: format!("op={}", after.kind.as_str()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("locale_rule"),
                key: locale.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                detail: format!("prev_op={}", before.kind.as_str()),
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("locale_rule"),
                    key: locale.clone(),
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    detail: format!("{} -> {}", before.kind.as_str(), after.kind.as_str()),
                });
            }
            _ => {}
        }
    }

    let all_contracts: BTreeSet<&String> = from
        .placeholder_contract_deltas
        .keys()
        .chain(to.placeholder_contract_deltas.keys())
        .collect();
    for key in all_contracts {
        match (
            from.placeholder_contract_deltas.get(key),
            to.placeholder_contract_deltas.get(key),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("placeholder_contract"),
                key: key.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                detail: format!("op={}", after.kind.as_str()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("placeholder_contract"),
                key: key.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                detail: format!("prev_op={}", before.kind.as_str()),
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("placeholder_contract"),
                    key: key.clone(),
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    detail: format!("{} -> {}", before.kind.as_str(), after.kind.as_str()),
                });
            }
            _ => {}
        }
    }

    let all_meta: BTreeSet<&String> = from
        .metadata_deltas
        .keys()
        .chain(to.metadata_deltas.keys())
        .collect();
    for key in all_meta {
        match (from.metadata_deltas.get(key), to.metadata_deltas.get(key)) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("metadata"),
                key: key.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                detail: format!("op={}", after.kind.as_str()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("metadata"),
                key: key.clone(),
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                detail: format!("prev_op={}", before.kind.as_str()),
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("metadata"),
                    key: key.clone(),
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    detail: format!("{} -> {}", before.kind.as_str(), after.kind.as_str()),
                });
            }
            _ => {}
        }
    }

    entries.sort();
    let mut digest_buf = String::new();
    let _ = writeln!(
        digest_buf,
        "from={}:{}",
        from.sequence, from.content_blake3_hex
    );
    let _ = writeln!(digest_buf, "to={}:{}", to.sequence, to.content_blake3_hex);
    for e in &entries {
        let _ = writeln!(
            digest_buf,
            "{}|{}|{}|{}",
            e.scope,
            e.key,
            e.kind.as_str(),
            e.detail
        );
    }
    let diff_blake3_hex = compute_domain_digest_hex(
        I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        digest_buf.as_bytes(),
    );
    (entries, diff_blake3_hex)
}

/// 执行 `diff` 两版本结构化差异对比与门禁评估。
pub fn diff_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreDiffOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreDiffReport, String), HubError> {
    if !options.store_dir.exists() || !options.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &format!(
                "store directory does not exist: `{}`",
                options.store_dir.display()
            ),
            options.format,
        ));
    }
    let from = load_snapshot_by_seq(&options.store_dir, options.from_seq)
        .map_err(|(exit, code, msg)| make_hub_error(exit, code, &msg, options.format))?;
    let to = load_snapshot_by_seq(&options.store_dir, options.to_seq)
        .map_err(|(exit, code, msg)| make_hub_error(exit, code, &msg, options.format))?;

    let (entries, diff_blake3_hex) = compute_i18n_plural_rule_delta_patch_diff(&from, &to);
    let changed = !entries.is_empty() || from.content_blake3_hex != to.content_blake3_hex;
    let removed_change_count = entries
        .iter()
        .filter(|e| e.kind == I18nPluralRuleDeltaPatchDiffKind::Removed)
        .count()
        + to.stats.locales_removed
        + to.stats.contracts_removed
        + to.stats.protected_prefixes_removed;

    let protected_change_count = to
        .preflight_audit
        .findings
        .iter()
        .filter(|f| f.severity == I18nPluralRuleDeltaAuditSeverity::Blocked)
        .count();
    let base_locale_changed = from.base_locale != to.base_locale || to.base_locale_delta.is_some();
    let audit_regressed =
        to.preflight_audit.verdict.severity_rank() > from.preflight_audit.verdict.severity_rank();

    let mut gate_violations = Vec::new();
    if options.fail_on_change && changed {
        gate_violations.push(String::from("FAIL_ON_CHANGE: snapshots differ"));
    }
    if options.fail_on_removed && removed_change_count > 0 {
        gate_violations.push(format!(
            "FAIL_ON_REMOVED: detected {removed_change_count} removal(s)"
        ));
    }
    if options.fail_on_protected_change && protected_change_count > 0 {
        gate_violations.push(format!(
            "FAIL_ON_PROTECTED_CHANGE: detected {protected_change_count} protected zone mutation(s)"
        ));
    }
    if options.fail_on_base_locale_change && base_locale_changed {
        gate_violations.push(String::from(
            "FAIL_ON_BASE_LOCALE_CHANGE: base_locale changed between snapshots",
        ));
    }
    if options.fail_on_audit_regression && audit_regressed {
        gate_violations.push(format!(
            "FAIL_ON_AUDIT_REGRESSION: verdict regressed from {} to {}",
            from.preflight_audit.verdict.as_str(),
            to.preflight_audit.verdict.as_str()
        ));
    }
    if options.fail_on_blocked
        && to.preflight_audit.verdict == I18nPluralRuleDeltaPreflightVerdict::Blocked
    {
        gate_violations.push(String::from(
            "FAIL_ON_BLOCKED: target snapshot has Blocked preflight verdict",
        ));
    }

    let gate_passed = gate_violations.is_empty();
    let report = I18nPluralRuleDeltaPatchStoreDiffReport {
        store_dir: normalize_display_path(&options.store_dir),
        from_seq: from.sequence,
        to_seq: to.sequence,
        from_patch_id: from.patch_id,
        to_patch_id: to.patch_id,
        changed,
        removed_change_count,
        protected_change_count,
        base_locale_changed,
        audit_regressed,
        to_verdict: to.preflight_audit.verdict,
        gate_passed,
        gate_violations,
        entries,
        diff_blake3_hex,
    };

    let rendered = render_diff_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    if !report.gate_passed {
        return Err(HubError::I18nPluralRuleDeltaPatchStoreAuditViolation {
            code: "I18N_PLURAL_RULE_DELTA_PATCH_DIFF_GATE_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `audit` 预检审计与受保护 `base_locale`/前缀门禁评估。
pub fn audit_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreAuditOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreAuditReport, String), HubError> {
    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    if let Some(err) = &scan.active_error {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
            "ACTIVE_SNAPSHOT_CORRUPTED",
            err,
            options.format,
        ));
    }

    let target_snap = if let Some(seq) = options.target_seq {
        load_snapshot_by_seq(&options.store_dir, seq)
            .map_err(|(exit, code, msg)| make_hub_error(exit, code, &msg, options.format))?
    } else if let Some(active) = scan.active_snapshot.clone() {
        active
    } else if let Some((_, (_, latest))) = scan.valid_history.iter().next_back() {
        latest.clone()
    } else {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_EMPTY",
            "store contains no valid snapshots to audit",
            options.format,
        ));
    };

    let mut violations = Vec::new();

    if options.require_clean {
        if !scan.corrupted_history.is_empty() {
            violations.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("STORE_CORRUPTED_HISTORY"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: String::from("history"),
                message: format!(
                    "require_clean failed: {} corrupted history file(s)",
                    scan.corrupted_history.len()
                ),
            });
        }
        if !scan.residual_tmp_files.is_empty() {
            violations.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("STORE_RESIDUAL_TMP"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: String::from("tmp"),
                message: format!(
                    "require_clean failed: {} residual .tmp file(s)",
                    scan.residual_tmp_files.len()
                ),
            });
        }
        if !scan.quarantine_files.is_empty() {
            violations.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("STORE_QUARANTINE_NOT_EMPTY"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: String::from("quarantine"),
                message: format!(
                    "require_clean failed: {} quarantined file(s) present",
                    scan.quarantine_files.len()
                ),
            });
        }
        if !scan.audit_chain_errors.is_empty() {
            violations.push(I18nPluralRuleDeltaAuditFinding {
                code: String::from("STORE_AUDIT_CHAIN_BROKEN"),
                severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                target: String::from("audit_chain"),
                message: scan.audit_chain_errors.join("; "),
            });
        }
    }

    // Protected base_locale / prefix approval check
    let approval_violations = target_snap.evaluate_protected_approval(&options.approval);
    let has_explicit_approval = options.approval.approval_token.is_some();
    for v in approval_violations {
        violations.push(v);
    }

    if options.fail_on_blocked
        && target_snap.preflight_audit.verdict == I18nPluralRuleDeltaPreflightVerdict::Blocked
        && !has_explicit_approval
    {
        violations.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("PREFLIGHT_VERDICT_BLOCKED"),
            severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
            target: target_snap.patch_id.clone(),
            message: String::from("preflight audit verdict is Blocked"),
        });
    }

    if options.fail_on_warnings
        && matches!(
            target_snap.preflight_audit.verdict,
            I18nPluralRuleDeltaPreflightVerdict::Warning
                | I18nPluralRuleDeltaPreflightVerdict::Blocked
        )
    {
        violations.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("PREFLIGHT_WARNINGS_DISALLOWED"),
            severity: I18nPluralRuleDeltaAuditSeverity::Warning,
            target: target_snap.patch_id.clone(),
            message: format!(
                "preflight audit verdict is {}",
                target_snap.preflight_audit.verdict.as_str()
            ),
        });
    }

    if options.disallow_base_locale_change && target_snap.base_locale_delta.is_some() {
        violations.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("DISALLOW_BASE_LOCALE_CHANGE"),
            severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
            target: String::from("base_locale"),
            message: String::from("base_locale mutation is disallowed by policy"),
        });
    }

    if options.disallow_protected_prefix_removal
        && target_snap
            .protected_prefix_deltas
            .values()
            .any(|d| d.kind == I18nPluralProtectedPrefixOpKind::Remove)
    {
        violations.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("DISALLOW_PROTECTED_PREFIX_REMOVAL"),
            severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
            target: String::from("protected_key_prefixes"),
            message: String::from("removing protected_key_prefixes is disallowed by policy"),
        });
    }

    if options.disallow_protected_locale_change {
        for (locale, delta) in &target_snap.locale_rule_deltas {
            let is_protected = locale == &target_snap.base_locale
                || delta.before.as_ref().is_some_and(|r| r.protected);
            if is_protected
                && matches!(
                    delta.kind,
                    I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
                )
            {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code: String::from("DISALLOW_PROTECTED_LOCALE_CHANGE"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: locale.clone(),
                    message: format!(
                        "protected locale {locale:?} mutation is disallowed by policy"
                    ),
                });
            }
        }
    }

    if options.disallow_protected_key_change {
        for (key, delta) in &target_snap.placeholder_contract_deltas {
            let is_protected = is_key_matching_prefixes(key, &target_snap.protected_key_prefixes)
                || delta.before.as_ref().is_some_and(|c| c.protected);
            if is_protected
                && matches!(
                    delta.kind,
                    I18nPluralRuleDeltaOpKind::Update | I18nPluralRuleDeltaOpKind::Remove
                )
            {
                violations.push(I18nPluralRuleDeltaAuditFinding {
                    code: String::from("DISALLOW_PROTECTED_KEY_CHANGE"),
                    severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
                    target: key.clone(),
                    message: format!(
                        "protected message_key {key:?} mutation is disallowed by policy"
                    ),
                });
            }
        }
    }

    if let Some(max_findings) = options.max_findings
        && target_snap.preflight_audit.findings.len() > max_findings
    {
        violations.push(I18nPluralRuleDeltaAuditFinding {
            code: String::from("MAX_FINDINGS_EXCEEDED"),
            severity: I18nPluralRuleDeltaAuditSeverity::Blocked,
            target: target_snap.patch_id.clone(),
            message: format!(
                "preflight findings {} exceeds max_findings {max_findings}",
                target_snap.preflight_audit.findings.len()
            ),
        });
    }

    violations.sort();
    violations.dedup();
    let gate_passed = violations.is_empty();

    let report = I18nPluralRuleDeltaPatchStoreAuditReport {
        store_dir: normalize_display_path(&options.store_dir),
        target_seq: target_snap.sequence,
        patch_id: target_snap.patch_id,
        preflight_verdict: target_snap.preflight_audit.verdict,
        preflight_finding_count: target_snap.preflight_audit.findings.len(),
        audit_chain_valid: scan.audit_chain_errors.is_empty(),
        gate_passed,
        violations,
        preflight_findings: target_snap.preflight_audit.findings,
    };

    let rendered = render_audit_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    if !report.gate_passed {
        return Err(HubError::I18nPluralRuleDeltaPatchStoreAuditViolation {
            code: "I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `replay` 试演重放（校验审计链、摘要衔接与受保护审批门禁；提供 `--baseline` 时逐补丁应用并核验目标摘要）。
pub fn replay_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreReplayOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreReplayReport, String), HubError> {
    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    if !scan.corrupted_history.is_empty() {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
            "CORRUPTED_HISTORY_IN_REPLAY",
            &format!(
                "cannot replay store with {} corrupted history file(s)",
                scan.corrupted_history.len()
            ),
            options.format,
        ));
    }

    if !scan.audit_chain_errors.is_empty() {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
            "AUDIT_CHAIN_BROKEN",
            &scan.audit_chain_errors.join("; "),
            options.format,
        ));
    }

    let selected: Vec<&I18nPluralRuleDeltaPatchSnapshot> = scan
        .valid_history
        .iter()
        .filter(|(seq, _)| options.from_seq.is_none_or(|f| **seq >= f))
        .filter(|(seq, _)| options.to_seq.is_none_or(|t| **seq <= t))
        .map(|(_, (_, snap))| snap)
        .collect();

    if selected.is_empty() {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "REPLAY_RANGE_EMPTY",
            "no history snapshots matched the requested replay sequence range",
            options.format,
        ));
    }

    let mut replayed_sequences = Vec::with_capacity(selected.len());
    let initial_baseline_blake3_hex;
    let final_baseline_blake3_hex;
    let final_revision;
    let final_base_locale;

    if let Some(baseline_path) = &options.baseline_path {
        let raw = fs::read_to_string(baseline_path).map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "BASELINE_READ_FAILED",
                &format!(
                    "failed to read baseline `{}`: {err}",
                    baseline_path.display()
                ),
                options.format,
            )
        })?;
        let mut current = parse_i18n_plural_rule_baseline_auto_str(&raw).map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "BASELINE_PARSE_FAILED",
                &err,
                options.format,
            )
        })?;
        initial_baseline_blake3_hex = Some(current.compute_digest_hex().map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                "BASELINE_DIGEST_FAILED",
                &err,
                options.format,
            )
        })?);

        for snap in &selected {
            match snap.apply_to_baseline(&current, &options.approval) {
                Ok(next) => {
                    current = next;
                    replayed_sequences.push(snap.sequence);
                }
                Err(ApplyBaselineError::Integrity(msg)) => {
                    return Err(make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                        "REPLAY_INTEGRITY_FAILED",
                        &msg,
                        options.format,
                    ));
                }
                Err(ApplyBaselineError::ApprovalBlocked(findings)) => {
                    let msg = findings
                        .iter()
                        .map(|f| format!("[{}] {}: {}", f.code, f.target, f.message))
                        .collect::<Vec<_>>()
                        .join("; ");
                    return Err(make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                        "REPLAY_APPROVAL_BLOCKED",
                        &msg,
                        options.format,
                    ));
                }
            }
        }
        final_baseline_blake3_hex = Some(current.compute_digest_hex().map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                "BASELINE_DIGEST_FAILED",
                &err,
                options.format,
            )
        })?);
        final_revision = Some(current.revision);
        final_base_locale = Some(current.base_locale);
    } else {
        // Without an external baseline file, verify contiguous base/target digest linkage and approval gates.
        initial_baseline_blake3_hex = selected.first().map(|s| s.base_snapshot_blake3_hex.clone());
        let mut prev_target_digest: Option<&str> = None;
        for snap in &selected {
            if let Some(prev_target) = prev_target_digest
                && snap.base_snapshot_blake3_hex != prev_target
            {
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "REPLAY_BASELINE_LINK_BROKEN",
                    &format!(
                        "seq {} ({:?}) base_snapshot_blake3_hex {} does not match previous target_snapshot_blake3_hex {prev_target}",
                        snap.sequence, snap.patch_id, snap.base_snapshot_blake3_hex
                    ),
                    options.format,
                ));
            }
            let violations = snap.evaluate_protected_approval(&options.approval);
            if !violations.is_empty() {
                let msg = violations
                    .iter()
                    .map(|f| format!("[{}] {}: {}", f.code, f.target, f.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                    "REPLAY_APPROVAL_BLOCKED",
                    &msg,
                    options.format,
                ));
            }
            prev_target_digest = Some(&snap.target_snapshot_blake3_hex);
            replayed_sequences.push(snap.sequence);
        }
        final_baseline_blake3_hex = selected
            .last()
            .map(|s| s.target_snapshot_blake3_hex.clone());
        final_revision = selected.last().map(|s| s.target_revision);
        final_base_locale = selected.last().map(|s| {
            s.base_locale_delta
                .as_ref()
                .map_or_else(|| s.base_locale.clone(), |d| d.after.clone())
        });
    }

    let report = I18nPluralRuleDeltaPatchStoreReplayReport {
        store_dir: normalize_display_path(&options.store_dir),
        dry_run: options.dry_run,
        replayed_count: replayed_sequences.len(),
        replayed_sequences,
        initial_baseline_blake3_hex,
        final_baseline_blake3_hex,
        final_revision,
        final_base_locale,
        audit_chain_valid: true,
        passed: true,
    };

    let rendered = render_replay_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

/// 执行 `rollback` 安全回滚至已校验的历史快照（按 `--seq` 或 `--patch-id`）。
pub fn rollback_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreRollbackOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreRollbackReport, String), HubError> {
    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    let target = match (options.target_seq, options.target_patch_id.as_deref()) {
        (Some(seq), None) => load_snapshot_by_seq(&options.store_dir, seq)
            .map_err(|(exit, code, msg)| make_hub_error(exit, code, &msg, options.format))?,
        (None, Some(patch_id)) => {
            if let Err(err) = validate_i18n_plural_rule_delta_patch_id(patch_id) {
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "INVALID_PATCH_ID",
                    &err,
                    options.format,
                ));
            }
            scan.valid_history
                .values()
                .rev()
                .find(|(_, snap)| snap.patch_id == patch_id)
                .map(|(_, snap)| snap.clone())
                .ok_or_else(|| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "PATCH_ID_NOT_FOUND",
                        &format!("patch_id `{patch_id}` not found in valid history"),
                        options.format,
                    )
                })?
        }
        _ => {
            return Err(make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "INVALID_ROLLBACK_ARGS",
                "rollback requires exactly one of `--seq <u64>` or `--patch-id <id>`",
                options.format,
            ));
        }
    };

    let previous_active_seq = scan.active_snapshot.as_ref().map(|s| s.sequence);
    let mut backup_written = false;

    if !options.dry_run {
        let active_path = options
            .store_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
        if active_path.is_file() {
            let bak_path = backup_path_for(&active_path);
            let prev = fs::read_to_string(&active_path).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BACKUP_READ_FAILED",
                    &format!("failed to read active snapshot for backup: {err}"),
                    options.format,
                )
            })?;
            write_i18n_plural_rule_delta_patch_atomic_lf(&bak_path, &prev).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BACKUP_WRITE_FAILED",
                    &err,
                    options.format,
                )
            })?;
            backup_written = true;
        }
        let encoded =
            serialize_i18n_plural_rule_snapshot_to_canonical_ron(&target).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "SERIALIZE_FAILED",
                    &err,
                    options.format,
                )
            })?;
        write_i18n_plural_rule_delta_patch_atomic_lf(&active_path, &encoded).map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "ROLLBACK_WRITE_FAILED",
                &err,
                options.format,
            )
        })?;
    }

    let report = I18nPluralRuleDeltaPatchStoreRollbackReport {
        store_dir: normalize_display_path(&options.store_dir),
        dry_run: options.dry_run,
        previous_active_seq,
        target_seq: target.sequence,
        target_patch_id: target.patch_id,
        target_content_blake3_hex: target.content_blake3_hex,
        target_audit_hash: target.audit_hash,
        backup_written,
    };

    let rendered = render_rollback_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

/// 执行 `quarantine` 隔离区检视、损坏文件隔离恢复与有界修剪。
pub fn quarantine_i18n_plural_rule_delta_patch_store_cli(
    options: &I18nPluralRuleDeltaPatchStoreQuarantineOptions,
) -> Result<(I18nPluralRuleDeltaPatchStoreQuarantineReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_MAX_HISTORY",
            &format!(
                "max-history must be within 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT}"
            ),
            options.format,
        ));
    }
    if options.max_quarantine > I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_MAX_QUARANTINE",
            &format!(
                "max-quarantine must be within 0..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT}"
            ),
            options.format,
        ));
    }

    let scan = scan_store_directory(&options.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_IO_ERROR",
            &err,
            options.format,
        )
    })?;

    let quarantine_dir = options
        .store_dir
        .join(I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let active_path = options
        .store_dir
        .join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let mut quarantined_files = Vec::new();
    let mut cleaned_tmp_files = Vec::new();
    let mut pruned_history_files = Vec::new();
    let mut pruned_quarantine_files = Vec::new();
    let mut restored_from = if scan.active_snapshot.is_some() {
        String::from("active")
    } else {
        String::from("none")
    };
    let mut protected_active_seq = scan.active_snapshot.as_ref().map(|s| s.sequence);

    if options.recover {
        if !options.dry_run && (scan.active_error.is_some() || !scan.corrupted_history.is_empty()) {
            fs::create_dir_all(&quarantine_dir).map_err(|err| {
                make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "QUARANTINE_DIR_ERROR",
                    &format!("failed to create quarantine dir: {err}"),
                    options.format,
                )
            })?;
        }

        // Quarantine corrupted history files
        for (idx, (path, _)) in scan.corrupted_history.iter().enumerate() {
            let orig_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("history");
            let q_name = format!(
                "history_{orig_name}_{idx:04}{I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX}"
            );
            quarantined_files.push(q_name.clone());
            if !options.dry_run {
                let dest = quarantine_dir.join(&q_name);
                fs::rename(path, &dest).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "QUARANTINE_MOVE_FAILED",
                        &format!("failed to quarantine `{}`: {err}", path.display()),
                        options.format,
                    )
                })?;
            }
        }

        // Quarantine corrupted active file and recover from backup or latest valid history
        if scan.active_error.is_some() {
            let q_name = format!(
                "active_{I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME}{I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX}"
            );
            quarantined_files.push(q_name.clone());
            if !options.dry_run {
                let dest = quarantine_dir.join(&q_name);
                fs::rename(&active_path, &dest).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "QUARANTINE_MOVE_FAILED",
                        &format!("failed to quarantine active file: {err}"),
                        options.format,
                    )
                })?;
            }

            if let Some(bak) = &scan.backup_snapshot {
                restored_from = String::from("backup");
                protected_active_seq = Some(bak.sequence);
                if !options.dry_run {
                    let encoded = serialize_i18n_plural_rule_snapshot_to_canonical_ron(bak)
                        .map_err(|e| {
                            make_hub_error(
                                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                                "RECOVER_SERIALIZE_FAILED",
                                &e,
                                options.format,
                            )
                        })?;
                    write_i18n_plural_rule_delta_patch_atomic_lf(&active_path, &encoded).map_err(
                        |e| {
                            make_hub_error(
                                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "RECOVER_WRITE_FAILED",
                                &e,
                                options.format,
                            )
                        },
                    )?;
                }
            } else if let Some((_, (_, latest))) = scan.valid_history.iter().next_back() {
                restored_from = String::from("history");
                protected_active_seq = Some(latest.sequence);
                if !options.dry_run {
                    let encoded = serialize_i18n_plural_rule_snapshot_to_canonical_ron(latest)
                        .map_err(|e| {
                            make_hub_error(
                                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
                                "RECOVER_SERIALIZE_FAILED",
                                &e,
                                options.format,
                            )
                        })?;
                    write_i18n_plural_rule_delta_patch_atomic_lf(&active_path, &encoded).map_err(
                        |e| {
                            make_hub_error(
                                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "RECOVER_WRITE_FAILED",
                                &e,
                                options.format,
                            )
                        },
                    )?;
                }
            }
        }
    }

    if options.clean_tmp || options.recover {
        for tmp in &scan.residual_tmp_files {
            if let Some(name) = tmp.file_name().and_then(|n| n.to_str()) {
                cleaned_tmp_files.push(name.to_owned());
            }
            if !options.dry_run {
                fs::remove_file(tmp).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "TMP_REMOVE_FAILED",
                        &format!("failed to remove temp file `{}`: {err}", tmp.display()),
                        options.format,
                    )
                })?;
            }
        }
    }

    let mut retained_history_count = scan.valid_history.len();
    if options.prune && scan.valid_history.len() > options.max_history {
        let excess = scan.valid_history.len() - options.max_history;
        let mut removed = 0usize;
        for (seq, (path, _)) in &scan.valid_history {
            if removed >= excess {
                break;
            }
            if protected_active_seq == Some(*seq) {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                pruned_history_files.push(name.to_owned());
            }
            if !options.dry_run {
                fs::remove_file(path).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "PRUNE_HISTORY_FAILED",
                        &format!("failed to prune history `{}`: {err}", path.display()),
                        options.format,
                    )
                })?;
            }
            removed += 1;
        }
        retained_history_count = scan.valid_history.len().saturating_sub(removed);
    }

    let mut all_q_names: Vec<String> = scan
        .quarantine_files
        .iter()
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect();
    for q in &quarantined_files {
        if !all_q_names.contains(q) {
            all_q_names.push(q.clone());
        }
    }
    all_q_names.sort();

    if options.prune && all_q_names.len() > options.max_quarantine {
        let excess = all_q_names.len() - options.max_quarantine;
        for name in all_q_names.iter().take(excess) {
            pruned_quarantine_files.push(name.clone());
            if !options.dry_run {
                let p = quarantine_dir.join(name);
                if p.exists() {
                    fs::remove_file(&p).map_err(|err| {
                        make_hub_error(
                            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "PRUNE_QUARANTINE_FAILED",
                            &format!("failed to prune quarantine `{}`: {err}", p.display()),
                            options.format,
                        )
                    })?;
                }
            }
        }
    }

    let remaining_quarantine_files: Vec<String> = all_q_names
        .into_iter()
        .filter(|name| !pruned_quarantine_files.contains(name))
        .collect();

    let report = I18nPluralRuleDeltaPatchStoreQuarantineReport {
        store_dir: normalize_display_path(&options.store_dir),
        dry_run: options.dry_run,
        restored_from,
        protected_active_seq,
        quarantined_files,
        cleaned_tmp_files,
        pruned_history_files,
        pruned_quarantine_files,
        remaining_quarantine_files,
        retained_history_count,
    };

    let rendered = render_quarantine_report(&report, options.format);
    maybe_write_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

// ============================================================================
// 确定性三格式渲染器（text | json | ron）与错误封装
// ============================================================================

fn json_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quoted(item));
    }
    out.push(']');
    out
}

fn json_u64_array(items: &[u64]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{item}");
    }
    out.push(']');
    out
}

fn make_hub_error(
    exit_code: u8,
    code: &'static str,
    message: &str,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> HubError {
    let report = match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => format!(
            "{{\n  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"command\": \"i18n-plural-rule-delta-patch-store\",\n  \"status\": \"failed\",\n  \"error_code\": {},\n  \"exit_code\": {exit_code},\n  \"message\": {}\n}}",
            json_quoted(code),
            json_quoted(message)
        ),
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    command: \"i18n-plural-rule-delta-patch-store\",\n    status: \"failed\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n)",
            ron_escape_str(code),
            ron_escape_str(message)
        ),
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
    };
    match exit_code {
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED => {
            HubError::I18nPluralRuleDeltaPatchStoreVerifyFailed { code, report }
        }
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION => {
            HubError::I18nPluralRuleDeltaPatchStoreAuditViolation { code, report }
        }
        _ => HubError::I18nPluralRuleDeltaPatchStoreIoOrFormatError { code, report },
    }
}

fn maybe_write_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        write_i18n_plural_rule_delta_patch_atomic_lf(path, rendered).map_err(|err| {
            make_hub_error(
                EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "OUT_WRITE_FAILED",
                &err,
                format,
            )
        })?;
    }
    Ok(())
}

fn render_inspect_report(
    r: &I18nPluralRuleDeltaPatchStoreInspectReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store inspect");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(out, "integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "active_present: {} active_valid: {} backup_present: {}",
                r.active_present, r.active_valid, r.backup_present
            );
            let _ = writeln!(
                out,
                "history_valid: {} history_corrupted: {} quarantine: {} residual_tmp: {}",
                r.valid_history_count,
                r.corrupted_history_count,
                r.quarantine_file_count,
                r.residual_tmp_count
            );
            let _ = writeln!(out, "audit_chain_valid: {}", r.audit_chain_valid);
            if let Some(active) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "active: seq={} patch_id={} rev={}->{} verdict={} audit_hash={}",
                    active.sequence,
                    active.patch_id,
                    active.base_revision,
                    active.target_revision,
                    active.verdict.as_str(),
                    active.audit_hash
                );
            }
            for issue in &r.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"inspect\",");
            let _ = writeln!(out, "  \"status\": \"ok\",");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(
                out,
                "  \"integrity_status\": {},",
                json_quoted(r.integrity_status.as_str())
            );
            let _ = writeln!(out, "  \"active_present\": {},", r.active_present);
            let _ = writeln!(out, "  \"active_valid\": {},", r.active_valid);
            let _ = writeln!(out, "  \"backup_present\": {},", r.backup_present);
            let _ = writeln!(out, "  \"valid_history_count\": {},", r.valid_history_count);
            let _ = writeln!(
                out,
                "  \"corrupted_history_count\": {},",
                r.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "  \"quarantine_file_count\": {},",
                r.quarantine_file_count
            );
            let _ = writeln!(out, "  \"residual_tmp_count\": {},", r.residual_tmp_count);
            let _ = writeln!(out, "  \"audit_chain_valid\": {},", r.audit_chain_valid);
            match &r.active_summary {
                Some(a) => {
                    let _ = writeln!(
                        out,
                        "  \"active_summary\": {{\"sequence\": {}, \"patch_id\": {}, \"workspace_id\": {}, \"base_locale\": {}, \"base_revision\": {}, \"target_revision\": {}, \"total_changes\": {}, \"verdict\": {}, \"content_blake3_hex\": {}, \"audit_hash\": {}}},",
                        a.sequence,
                        json_quoted(&a.patch_id),
                        json_quoted(&a.workspace_id),
                        json_quoted(&a.base_locale),
                        a.base_revision,
                        a.target_revision,
                        a.total_changes,
                        json_quoted(a.verdict.as_str()),
                        json_quoted(&a.content_blake3_hex),
                        json_quoted(&a.audit_hash)
                    );
                }
                None => out.push_str("  \"active_summary\": null,\n"),
            }
            let _ = writeln!(out, "  \"issues\": {}", json_string_array(&r.issues));
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"inspect\",");
            let _ = writeln!(out, "    store_dir: {},", ron_escape_str(&r.store_dir));
            let _ = writeln!(
                out,
                "    integrity_status: {},",
                ron_escape_str(r.integrity_status.as_str())
            );
            let _ = writeln!(out, "    active_present: {},", r.active_present);
            let _ = writeln!(out, "    active_valid: {},", r.active_valid);
            let _ = writeln!(out, "    backup_present: {},", r.backup_present);
            let _ = writeln!(out, "    valid_history_count: {},", r.valid_history_count);
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                r.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "    quarantine_file_count: {},",
                r.quarantine_file_count
            );
            let _ = writeln!(out, "    residual_tmp_count: {},", r.residual_tmp_count);
            let _ = writeln!(out, "    audit_chain_valid: {},", r.audit_chain_valid);
            let _ = writeln!(out, "    issue_count: {},", r.issues.len());
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    r: &I18nPluralRuleDeltaPatchStoreVerifyReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.verified {
        EXIT_OK
    } else {
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
    };
    let status = if r.verified { "ok" } else { "failed" };
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store verify");
            let _ = writeln!(out, "store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "verified: {} strict: {} audit_chain_valid: {}",
                r.verified, r.strict, r.audit_chain_valid
            );
            let _ = writeln!(
                out,
                "valid_files: {} failed_files: {}",
                r.valid_file_count, r.failed_file_count
            );
            for err in &r.errors {
                let _ = writeln!(out, "error: {err}");
            }
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"verify\",");
            let _ = writeln!(out, "  \"status\": {},", json_quoted(status));
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"strict\": {},", r.strict);
            let _ = writeln!(out, "  \"verified\": {},", r.verified);
            let _ = writeln!(out, "  \"audit_chain_valid\": {},", r.audit_chain_valid);
            let _ = writeln!(out, "  \"valid_file_count\": {},", r.valid_file_count);
            let _ = writeln!(out, "  \"failed_file_count\": {},", r.failed_file_count);
            let _ = writeln!(out, "  \"errors\": {}", json_string_array(&r.errors));
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"verify\",");
            let _ = writeln!(out, "    store_dir: {},", ron_escape_str(&r.store_dir));
            let _ = writeln!(out, "    strict: {},", r.strict);
            let _ = writeln!(out, "    verified: {},", r.verified);
            let _ = writeln!(out, "    audit_chain_valid: {},", r.audit_chain_valid);
            let _ = writeln!(out, "    valid_file_count: {},", r.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", r.failed_file_count);
            let _ = writeln!(out, "    error_count: {},", r.errors.len());
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    r: &I18nPluralRuleDeltaPatchStoreDiffReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.gate_passed {
        EXIT_OK
    } else {
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let status = if r.gate_passed { "ok" } else { "blocked" };
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store diff");
            let _ = writeln!(
                out,
                "from: seq={} ({}) -> to: seq={} ({})",
                r.from_seq, r.from_patch_id, r.to_seq, r.to_patch_id
            );
            let _ = writeln!(
                out,
                "changed: {} removed: {} protected_changes: {} base_locale_changed: {} audit_regressed: {} gate_passed: {}",
                r.changed,
                r.removed_change_count,
                r.protected_change_count,
                r.base_locale_changed,
                r.audit_regressed,
                r.gate_passed
            );
            let _ = writeln!(out, "diff_blake3_hex: {}", r.diff_blake3_hex);
            for e in &r.entries {
                let _ = writeln!(
                    out,
                    "  [{}] {}.{} ({})",
                    e.kind.as_str(),
                    e.scope,
                    e.key,
                    e.detail
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "violation: {v}");
            }
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"diff\",");
            let _ = writeln!(out, "  \"status\": {},", json_quoted(status));
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"from_seq\": {},", r.from_seq);
            let _ = writeln!(out, "  \"to_seq\": {},", r.to_seq);
            let _ = writeln!(
                out,
                "  \"from_patch_id\": {},",
                json_quoted(&r.from_patch_id)
            );
            let _ = writeln!(out, "  \"to_patch_id\": {},", json_quoted(&r.to_patch_id));
            let _ = writeln!(out, "  \"changed\": {},", r.changed);
            let _ = writeln!(
                out,
                "  \"removed_change_count\": {},",
                r.removed_change_count
            );
            let _ = writeln!(
                out,
                "  \"protected_change_count\": {},",
                r.protected_change_count
            );
            let _ = writeln!(out, "  \"base_locale_changed\": {},", r.base_locale_changed);
            let _ = writeln!(out, "  \"audit_regressed\": {},", r.audit_regressed);
            let _ = writeln!(
                out,
                "  \"to_verdict\": {},",
                json_quoted(r.to_verdict.as_str())
            );
            let _ = writeln!(out, "  \"gate_passed\": {},", r.gate_passed);
            let _ = writeln!(
                out,
                "  \"gate_violations\": {},",
                json_string_array(&r.gate_violations)
            );
            let _ = writeln!(out, "  \"entry_count\": {},", r.entries.len());
            let _ = writeln!(
                out,
                "  \"diff_blake3_hex\": {}",
                json_quoted(&r.diff_blake3_hex)
            );
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"diff\",");
            let _ = writeln!(out, "    from_seq: {},", r.from_seq);
            let _ = writeln!(out, "    to_seq: {},", r.to_seq);
            let _ = writeln!(out, "    changed: {},", r.changed);
            let _ = writeln!(out, "    removed_change_count: {},", r.removed_change_count);
            let _ = writeln!(
                out,
                "    protected_change_count: {},",
                r.protected_change_count
            );
            let _ = writeln!(out, "    base_locale_changed: {},", r.base_locale_changed);
            let _ = writeln!(out, "    audit_regressed: {},", r.audit_regressed);
            let _ = writeln!(out, "    gate_passed: {},", r.gate_passed);
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                ron_escape_str(&r.diff_blake3_hex)
            );
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    r: &I18nPluralRuleDeltaPatchStoreAuditReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    let exit_code = if r.gate_passed {
        EXIT_OK
    } else {
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    let status = if r.gate_passed { "ok" } else { "blocked" };
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store audit");
            let _ = writeln!(out, "target_seq: {} patch_id: {}", r.target_seq, r.patch_id);
            let _ = writeln!(
                out,
                "preflight_verdict: {} findings: {} audit_chain_valid: {} gate_passed: {}",
                r.preflight_verdict.as_str(),
                r.preflight_finding_count,
                r.audit_chain_valid,
                r.gate_passed
            );
            for v in &r.violations {
                let _ = writeln!(
                    out,
                    "violation: [{}] ({}) {}: {}",
                    v.code,
                    v.severity.as_str(),
                    v.target,
                    v.message
                );
            }
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"audit\",");
            let _ = writeln!(out, "  \"status\": {},", json_quoted(status));
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"target_seq\": {},", r.target_seq);
            let _ = writeln!(out, "  \"patch_id\": {},", json_quoted(&r.patch_id));
            let _ = writeln!(
                out,
                "  \"preflight_verdict\": {},",
                json_quoted(r.preflight_verdict.as_str())
            );
            let _ = writeln!(
                out,
                "  \"preflight_finding_count\": {},",
                r.preflight_finding_count
            );
            let _ = writeln!(out, "  \"audit_chain_valid\": {},", r.audit_chain_valid);
            let _ = writeln!(out, "  \"gate_passed\": {},", r.gate_passed);
            let violation_strs: Vec<String> = r
                .violations
                .iter()
                .map(|v| format!("[{}] {}: {}", v.code, v.target, v.message))
                .collect();
            let _ = writeln!(
                out,
                "  \"violations\": {}",
                json_string_array(&violation_strs)
            );
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"audit\",");
            let _ = writeln!(out, "    target_seq: {},", r.target_seq);
            let _ = writeln!(out, "    patch_id: {},", ron_escape_str(&r.patch_id));
            let _ = writeln!(
                out,
                "    preflight_verdict: {},",
                r.preflight_verdict.as_str()
            );
            let _ = writeln!(out, "    audit_chain_valid: {},", r.audit_chain_valid);
            let _ = writeln!(out, "    gate_passed: {},", r.gate_passed);
            let _ = writeln!(out, "    violation_count: {},", r.violations.len());
            out.push(')');
            out
        }
    }
}

fn render_replay_report(
    r: &I18nPluralRuleDeltaPatchStoreReplayReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store replay");
            let _ = writeln!(
                out,
                "dry_run: {} replayed_count: {} audit_chain_valid: {} passed: {}",
                r.dry_run, r.replayed_count, r.audit_chain_valid, r.passed
            );
            if let Some(rev) = r.final_revision {
                let _ = writeln!(out, "final_revision: {rev}");
            }
            if let Some(loc) = &r.final_base_locale {
                let _ = writeln!(out, "final_base_locale: {loc}");
            }
            if let Some(hex) = &r.final_baseline_blake3_hex {
                let _ = writeln!(out, "final_baseline_blake3_hex: {hex}");
            }
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"replay\",");
            let _ = writeln!(out, "  \"status\": \"ok\",");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"dry_run\": {},", r.dry_run);
            let _ = writeln!(out, "  \"replayed_count\": {},", r.replayed_count);
            let _ = writeln!(
                out,
                "  \"replayed_sequences\": {},",
                json_u64_array(&r.replayed_sequences)
            );
            match &r.initial_baseline_blake3_hex {
                Some(h) => {
                    let _ = writeln!(
                        out,
                        "  \"initial_baseline_blake3_hex\": {},",
                        json_quoted(h)
                    );
                }
                None => out.push_str("  \"initial_baseline_blake3_hex\": null,\n"),
            }
            match &r.final_baseline_blake3_hex {
                Some(h) => {
                    let _ = writeln!(out, "  \"final_baseline_blake3_hex\": {},", json_quoted(h));
                }
                None => out.push_str("  \"final_baseline_blake3_hex\": null,\n"),
            }
            match r.final_revision {
                Some(rev) => {
                    let _ = writeln!(out, "  \"final_revision\": {rev},");
                }
                None => out.push_str("  \"final_revision\": null,\n"),
            }
            match &r.final_base_locale {
                Some(loc) => {
                    let _ = writeln!(out, "  \"final_base_locale\": {},", json_quoted(loc));
                }
                None => out.push_str("  \"final_base_locale\": null,\n"),
            }
            let _ = writeln!(out, "  \"audit_chain_valid\": {},", r.audit_chain_valid);
            let _ = writeln!(out, "  \"passed\": {}", r.passed);
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"replay\",");
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(out, "    replayed_count: {},", r.replayed_count);
            let _ = writeln!(out, "    audit_chain_valid: {},", r.audit_chain_valid);
            let _ = writeln!(out, "    passed: {},", r.passed);
            out.push(')');
            out
        }
    }
}

fn render_rollback_report(
    r: &I18nPluralRuleDeltaPatchStoreRollbackReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store rollback");
            let _ = writeln!(
                out,
                "dry_run: {} previous_active_seq: {:?} -> target_seq: {} ({})",
                r.dry_run, r.previous_active_seq, r.target_seq, r.target_patch_id
            );
            let _ = writeln!(
                out,
                "backup_written: {} audit_hash: {}",
                r.backup_written, r.target_audit_hash
            );
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"rollback\",");
            let _ = writeln!(out, "  \"status\": \"ok\",");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"dry_run\": {},", r.dry_run);
            match r.previous_active_seq {
                Some(seq) => {
                    let _ = writeln!(out, "  \"previous_active_seq\": {seq},");
                }
                None => out.push_str("  \"previous_active_seq\": null,\n"),
            }
            let _ = writeln!(out, "  \"target_seq\": {},", r.target_seq);
            let _ = writeln!(
                out,
                "  \"target_patch_id\": {},",
                json_quoted(&r.target_patch_id)
            );
            let _ = writeln!(
                out,
                "  \"target_content_blake3_hex\": {},",
                json_quoted(&r.target_content_blake3_hex)
            );
            let _ = writeln!(
                out,
                "  \"target_audit_hash\": {},",
                json_quoted(&r.target_audit_hash)
            );
            let _ = writeln!(out, "  \"backup_written\": {}", r.backup_written);
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"rollback\",");
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(out, "    target_seq: {},", r.target_seq);
            let _ = writeln!(
                out,
                "    target_patch_id: {},",
                ron_escape_str(&r.target_patch_id)
            );
            let _ = writeln!(out, "    backup_written: {},", r.backup_written);
            out.push(')');
            out
        }
    }
}

fn render_quarantine_report(
    r: &I18nPluralRuleDeltaPatchStoreQuarantineReport,
    format: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nPluralRuleDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-plural-rule-delta-patch-store quarantine");
            let _ = writeln!(
                out,
                "dry_run: {} restored_from: {} protected_active_seq: {:?}",
                r.dry_run, r.restored_from, r.protected_active_seq
            );
            let _ = writeln!(
                out,
                "quarantined: {} cleaned_tmp: {} pruned_history: {} pruned_quarantine: {} remaining_quarantine: {} retained_history: {}",
                r.quarantined_files.len(),
                r.cleaned_tmp_files.len(),
                r.pruned_history_files.len(),
                r.pruned_quarantine_files.len(),
                r.remaining_quarantine_files.len(),
                r.retained_history_count
            );
            out.trim_end().to_owned()
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{\n");
            let _ = writeln!(
                out,
                "  \"schema_version\": {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"i18n-plural-rule-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"quarantine\",");
            let _ = writeln!(out, "  \"status\": \"ok\",");
            let _ = writeln!(out, "  \"exit_code\": {EXIT_OK},");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quoted(&r.store_dir));
            let _ = writeln!(out, "  \"dry_run\": {},", r.dry_run);
            let _ = writeln!(
                out,
                "  \"restored_from\": {},",
                json_quoted(&r.restored_from)
            );
            match r.protected_active_seq {
                Some(seq) => {
                    let _ = writeln!(out, "  \"protected_active_seq\": {seq},");
                }
                None => out.push_str("  \"protected_active_seq\": null,\n"),
            }
            let _ = writeln!(
                out,
                "  \"quarantined_files\": {},",
                json_string_array(&r.quarantined_files)
            );
            let _ = writeln!(
                out,
                "  \"cleaned_tmp_files\": {},",
                json_string_array(&r.cleaned_tmp_files)
            );
            let _ = writeln!(
                out,
                "  \"pruned_history_files\": {},",
                json_string_array(&r.pruned_history_files)
            );
            let _ = writeln!(
                out,
                "  \"pruned_quarantine_files\": {},",
                json_string_array(&r.pruned_quarantine_files)
            );
            let _ = writeln!(
                out,
                "  \"remaining_quarantine_files\": {},",
                json_string_array(&r.remaining_quarantine_files)
            );
            let _ = writeln!(
                out,
                "  \"retained_history_count\": {}",
                r.retained_history_count
            );
            out.push('}');
            out
        }
        I18nPluralRuleDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"quarantine\",");
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(
                out,
                "    restored_from: {},",
                ron_escape_str(&r.restored_from)
            );
            let _ = writeln!(out, "    quarantined_count: {},", r.quarantined_files.len());
            let _ = writeln!(out, "    cleaned_tmp_count: {},", r.cleaned_tmp_files.len());
            let _ = writeln!(
                out,
                "    pruned_history_count: {},",
                r.pruned_history_files.len()
            );
            let _ = writeln!(
                out,
                "    pruned_quarantine_count: {},",
                r.pruned_quarantine_files.len()
            );
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                r.retained_history_count
            );
            out.push(')');
            out
        }
    }
}

// ============================================================================
// CLI 参数解析与子命令分发入口
// ============================================================================

/// 返回 `i18n-plural-rule-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn i18n_plural_rule_delta_patch_store_usage_text() -> &'static str {
    "Usage:
  unbound-engine-hub i18n-plural-rule-delta-patch-store <action> [store_dir] [options]

Actions:
  inspect      Inspect store layout, active/backup/history/quarantine status & audit chain
  verify       Verify schema, unknown fields, BLAKE3 digests & audit chain (--strict, --seq <n>)
  diff         Compare two history snapshots (--from <n> --to <n> + gate flags)
  audit        Run preflight & protected base_locale/prefix policy audit (--seq <n> + gate/approval flags)
  replay       Dry-run replay patch history chain with optional --baseline <path> & approval flags
  rollback     Atomically roll back active snapshot to verified history (--seq <n> | --patch-id <id>, --dry-run)
  quarantine   Inspect, recover corrupted files, clean .tmp & prune bounded history/quarantine

Common Options:
  --store <dir>            Target store directory (alternative to positional <store_dir>)
  --format <text|json|ron> Output format (default: text)
  --json                   Shorthand for --format json
  --ron                    Shorthand for --format ron
  --out <path>             Atomically write LF output report to <path>
  -h, --help               Show this help text"
}

fn detect_requested_format(args: &[String]) -> I18nPluralRuleDeltaPatchStoreOutputFormat {
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            "--ron" => return I18nPluralRuleDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(i + 1)
                    && let Ok(fmt) = I18nPluralRuleDeltaPatchStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    I18nPluralRuleDeltaPatchStoreOutputFormat::Text
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fmt: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_FLAG_VALUE",
            &format!("flag `{flag}` requires a value"),
            fmt,
        )
    })
}

fn parse_u64_flag(
    raw: &str,
    flag: &str,
    fmt: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects an unsigned integer, got `{raw}`"),
            fmt,
        )
    })
}

fn parse_usize_flag(
    raw: &str,
    flag: &str,
    fmt: I18nPluralRuleDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects a non-negative integer, got `{raw}`"),
            fmt,
        )
    })
}

/// 分发并执行 `unbound-engine-hub i18n-plural-rule-delta-patch-store` 子命令。
pub fn run_i18n_plural_rule_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(i18n_plural_rule_delta_patch_store_usage_text().to_owned());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(i18n_plural_rule_delta_patch_store_usage_text().to_owned());
    }
    let fallback_fmt = detect_requested_format(rest);

    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nPluralRuleDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut check_audit_chain = true;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_protected_change = false;
    let mut fail_on_base_locale_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut require_clean = false;
    let mut disallow_base_locale_change = false;
    let mut disallow_protected_prefix_removal = false;
    let mut disallow_protected_locale_change = false;
    let mut disallow_protected_key_change = false;
    let mut max_findings: Option<usize> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut target_patch_id: Option<String> = None;
    let mut approval = I18nPluralRuleDeltaApprovalOptions::default();
    let mut dry_run = false;
    let mut recover = false;
    let mut prune = false;
    let mut clean_tmp = false;
    let mut max_history = I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;

    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--format" => {
                let raw = next_arg_value(rest, &mut i, "--format", fallback_fmt)?;
                format = I18nPluralRuleDeltaPatchStoreOutputFormat::parse(raw).map_err(|err| {
                    make_hub_error(
                        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_FORMAT",
                        &err,
                        fallback_fmt,
                    )
                })?;
            }
            "--json" => format = I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = I18nPluralRuleDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            "--strict" => strict = true,
            "--seq" => {
                let raw = next_arg_value(rest, &mut i, "--seq", fallback_fmt)?;
                target_seq = Some(parse_u64_flag(raw, "--seq", fallback_fmt)?);
            }
            "--no-audit-chain" => check_audit_chain = false,
            "--check-audit-chain" => check_audit_chain = true,
            "--from" | "--from-seq" => {
                let raw = next_arg_value(rest, &mut i, arg, fallback_fmt)?;
                from_seq = Some(parse_u64_flag(raw, arg, fallback_fmt)?);
            }
            "--to" | "--to-seq" => {
                let raw = next_arg_value(rest, &mut i, arg, fallback_fmt)?;
                to_seq = Some(parse_u64_flag(raw, arg, fallback_fmt)?);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-removed" => fail_on_removed = true,
            "--fail-on-protected-change" => fail_on_protected_change = true,
            "--fail-on-base-locale-change" => fail_on_base_locale_change = true,
            "--fail-on-audit-regression" => fail_on_audit_regression = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--fail-on-warnings" => fail_on_warnings = true,
            "--require-clean" => require_clean = true,
            "--disallow-base-locale-change" => disallow_base_locale_change = true,
            "--disallow-protected-prefix-removal" => disallow_protected_prefix_removal = true,
            "--disallow-protected-locale-change" => disallow_protected_locale_change = true,
            "--disallow-protected-key-change" => disallow_protected_key_change = true,
            "--max-findings" => {
                let raw = next_arg_value(rest, &mut i, "--max-findings", fallback_fmt)?;
                max_findings = Some(parse_usize_flag(raw, "--max-findings", fallback_fmt)?);
            }
            "--baseline" => {
                baseline_path = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--baseline",
                    fallback_fmt,
                )?));
            }
            "--patch-id" => {
                target_patch_id =
                    Some(next_arg_value(rest, &mut i, "--patch-id", fallback_fmt)?.to_owned());
            }
            "--allow-base-locale-mutation" => approval.allow_base_locale_mutation = true,
            "--allow-protected-prefix-mutation" => approval.allow_protected_prefix_mutation = true,
            "--approve-locale" => {
                let raw = next_arg_value(rest, &mut i, "--approve-locale", fallback_fmt)?;
                approval.approved_protected_locales.insert(raw.to_owned());
            }
            "--approve-key" => {
                let raw = next_arg_value(rest, &mut i, "--approve-key", fallback_fmt)?;
                approval.approved_protected_keys.insert(raw.to_owned());
            }
            "--approval-token" => {
                approval.approval_token = Some(
                    next_arg_value(rest, &mut i, "--approval-token", fallback_fmt)?.to_owned(),
                );
            }
            "--required-approval-token" => {
                approval.required_approval_token = Some(
                    next_arg_value(rest, &mut i, "--required-approval-token", fallback_fmt)?
                        .to_owned(),
                );
            }
            "--allow-revision-regression" => approval.allow_revision_regression = true,
            "--allow-noop-patch" => approval.allow_noop_patch = true,
            "--dry-run" => dry_run = true,
            "--recover" => recover = true,
            "--prune" => prune = true,
            "--clean-tmp" => clean_tmp = true,
            "--max-history" => {
                let raw = next_arg_value(rest, &mut i, "--max-history", fallback_fmt)?;
                max_history = parse_usize_flag(raw, "--max-history", fallback_fmt)?;
            }
            "--max-quarantine" => {
                let raw = next_arg_value(rest, &mut i, "--max-quarantine", fallback_fmt)?;
                max_quarantine = parse_usize_flag(raw, "--max-quarantine", fallback_fmt)?;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            unknown => {
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_ARGUMENT",
                    &format!("unknown argument `{unknown}` for action `{action}`"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "missing required store directory path (pass positional <store_dir> or --store <dir>)",
            format,
        ));
    };

    match action {
        "inspect" => inspect_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreInspectOptions {
                store_dir,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "verify" => verify_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreVerifyOptions {
                store_dir,
                strict,
                target_seq,
                check_audit_chain,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "diff" => {
            let Some(from_seq) = from_seq else {
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "MISSING_FROM_SEQ",
                    "diff requires `--from <seq>` (or `--from-seq <seq>`)",
                    format,
                ));
            };
            let Some(to_seq) = to_seq else {
                return Err(make_hub_error(
                    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "MISSING_TO_SEQ",
                    "diff requires `--to <seq>` (or `--to-seq <seq>`)",
                    format,
                ));
            };
            diff_i18n_plural_rule_delta_patch_store_cli(&I18nPluralRuleDeltaPatchStoreDiffOptions {
                store_dir,
                from_seq,
                to_seq,
                fail_on_change,
                fail_on_removed,
                fail_on_protected_change,
                fail_on_base_locale_change,
                fail_on_audit_regression,
                fail_on_blocked,
                format,
                out_path,
            })
            .map(|(_, s)| s)
        }
        "audit" => audit_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreAuditOptions {
                store_dir,
                target_seq,
                require_clean,
                fail_on_blocked,
                fail_on_warnings,
                disallow_base_locale_change,
                disallow_protected_prefix_removal,
                disallow_protected_locale_change,
                disallow_protected_key_change,
                approval,
                max_findings,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "replay" => replay_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreReplayOptions {
                store_dir,
                baseline_path,
                from_seq,
                to_seq,
                approval,
                dry_run: true,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "rollback" => rollback_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreRollbackOptions {
                store_dir,
                target_seq,
                target_patch_id,
                dry_run,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        "quarantine" => quarantine_i18n_plural_rule_delta_patch_store_cli(
            &I18nPluralRuleDeltaPatchStoreQuarantineOptions {
                store_dir,
                recover,
                prune,
                max_history,
                max_quarantine,
                clean_tmp,
                dry_run,
                format,
                out_path,
            },
        )
        .map(|(_, s)| s),
        other => Err(make_hub_error(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` (expected inspect|verify|diff|audit|replay|rollback|quarantine)"
            ),
            format,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn en_rule(protected: bool) -> I18nLocalePluralRuleSet {
        I18nLocalePluralRuleSet {
            locale: String::from("en-US"),
            branches: vec![
                I18nPluralRuleBranch::new(
                    I18nPluralCategory::One,
                    vec![I18nPluralPredicateClause::all_of(vec![
                        I18nPluralModuloCondition::exact(1),
                    ])],
                ),
                I18nPluralRuleBranch::other_fallback(),
            ],
            protected,
            custom_overrides: BTreeMap::new(),
            notes: None,
        }
    }

    fn ja_rule() -> I18nLocalePluralRuleSet {
        I18nLocalePluralRuleSet {
            locale: String::from("ja-JP"),
            branches: vec![I18nPluralRuleBranch::other_fallback()],
            protected: false,
            custom_overrides: BTreeMap::new(),
            notes: Some(String::from("no plural distinction")),
        }
    }

    fn sample_contract(key: &str, protected: bool) -> I18nPluralPlaceholderContract {
        let mut slots = BTreeMap::new();
        slots.insert(
            String::from("count"),
            I18nPluralPlaceholderSlotSpec {
                name: String::from("count"),
                value_type: I18nPluralPlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: Some(String::from("decimal")),
            },
        );
        I18nPluralPlaceholderContract {
            message_key: String::from(key),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected,
            custom_overrides: BTreeMap::new(),
            tags: BTreeSet::from([String::from("spec-297")]),
        }
    }

    fn base_v1() -> I18nPluralRuleBaselineSnapshot {
        let mut plural_rules = BTreeMap::new();
        plural_rules.insert(String::from("en-US"), en_rule(true));
        let mut placeholder_contracts = BTreeMap::new();
        placeholder_contracts.insert(
            String::from("sys.auth.retry"),
            sample_contract("sys.auth.retry", false),
        );
        I18nPluralRuleBaselineSnapshot {
            workspace_id: String::from("ws-plural-cli"),
            revision: 1,
            base_locale: String::from("en-US"),
            protected_key_prefixes: BTreeSet::from([String::from("sys.")]),
            plural_rules,
            placeholder_contracts,
            metadata: BTreeMap::from([(String::from("owner"), String::from("l10n"))]),
        }
    }

    #[test]
    fn canonical_ron_roundtrip_and_digest_verification() {
        let b1 = base_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.plural_rules.insert(String::from("ja-JP"), ja_rule());

        let snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "patch-add-ja",
            1,
            "ci-bot",
            "add ja-JP plural rules",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("build snapshot");

        let ron_text =
            serialize_i18n_plural_rule_snapshot_to_canonical_ron(&snap).expect("serialize ron");
        let parsed = parse_i18n_plural_rule_snapshot_from_ron(&ron_text).expect("parse ron");
        assert_eq!(parsed, snap);
        assert_eq!(
            parsed.preflight_audit.verdict,
            I18nPluralRuleDeltaPreflightVerdict::Approved
        );

        // Tampering any field invalidates BLAKE3 content/audit digests.
        let tampered = ron_text.replace("add ja-JP plural rules", "tampered reason");
        let err = parse_i18n_plural_rule_snapshot_from_ron(&tampered)
            .expect_err("tampered reason must fail audit_hash");
        assert!(err.contains("audit_hash"));
    }

    #[test]
    fn protected_base_locale_and_prefix_gate_blocks_without_token() {
        let b1 = base_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.placeholder_contracts
            .get_mut("sys.auth.retry")
            .expect("sys key")
            .allow_extra_placeholders = true;

        let snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "patch-sys-key",
            1,
            "dev",
            "mutate protected sys key",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("build protected patch");
        assert_eq!(
            snap.preflight_audit.verdict,
            I18nPluralRuleDeltaPreflightVerdict::Blocked
        );

        let blocked = snap.apply_to_baseline(&b1, &I18nPluralRuleDeltaApprovalOptions::default());
        assert!(matches!(
            blocked,
            Err(ApplyBaselineError::ApprovalBlocked(_))
        ));

        let approved_opts =
            I18nPluralRuleDeltaApprovalOptions::default().with_approval_token("APPROVE-297-OK");
        let applied = snap
            .apply_to_baseline(&b1, &approved_opts)
            .expect("approved apply succeeds");
        assert_eq!(applied, b2);
    }

    #[test]
    fn history_sequence_filename_roundtrip() {
        let name = i18n_plural_rule_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_i18n_plural_rule_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_i18n_plural_rule_delta_patch_history_sequence("seq_00000000000000000000.ron"),
            None
        );
    }
}

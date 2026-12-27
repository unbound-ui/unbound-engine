//! i18n 复数规则与占位符格式契约增量补丁原子存储引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源）的
//! 复数规则增量补丁持久化、双层域分离 BLAKE3 摘要与审计链、原子落盘与崩溃恢复引擎：
//! - **双层域分离 BLAKE3 摘要**：内层内容摘要 `content_blake3_hex` + 外层审计链哈希
//!   `prev_audit_hash -> audit_hash`
//! - **原子持久化与崩溃恢复**：`.tmp` + `sync_all` + `.bak` + 原子替换 + 写后回读校验；
//!   内置多阶段确定性故障注入钩子与有界 `quarantine/` 损坏文件隔离淘汰
//! - **历史环、回滚与重放**：有界 `history/seq_{sequence:020}.ron`，支持按 `sequence` 或
//!   `patch_id` 精确回滚、两版本结构化 diff、全量历史审计链校验与篡改检测
//! - **受保护区域审批门禁**：针对 `base_locale` 与 `protected_key_prefixes` 的修改/删除实施
//!   显式审批令牌门禁，未获审批时零副作用拒绝（不写盘、不推进序列号、不污染审计链）
//! - **规范化序列化**：规范 LF 换行 RON 读写 + 手写确定性 JSON 编解码（`*_into` 缓冲复用）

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
use crate::mod_fingerprint::DIGEST_HEX_LEN;

pub const I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const I18N_PLURAL_RULE_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_plural_rule_delta_patches";
pub const I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_plural_rule_delta_patch.ron";
pub const I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const I18N_PLURAL_RULE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES: usize = 256;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS: usize = 4096;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH: usize = 16;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE: usize = 32;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT: usize = 32;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES: usize = 128;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN: usize = 32;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN: usize = 160;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN: usize = 64;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

pub const I18N_PLURAL_RULE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_baseline.v1\0";
pub const I18N_PLURAL_RULE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.content.v1\0";
pub const I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.audit_chain.v1\0";
pub const I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_plural_rule_delta_patch.diff.v1\0";
pub const I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_FORMAT_HINT_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

// ============================================================================
// Domain Types: CLDR Plural Rules & Placeholder Format Contracts
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl I18nPluralCategory {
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Zero" | "zero" => Some(Self::Zero),
            "One" | "one" => Some(Self::One),
            "Two" | "two" => Some(Self::Two),
            "Few" | "few" => Some(Self::Few),
            "Many" | "many" => Some(Self::Many),
            "Other" | "other" => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralIntRange {
    pub min: u64,
    pub max: u64,
}

impl I18nPluralIntRange {
    #[must_use]
    pub const fn single(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    #[must_use]
    pub const fn inclusive(min: u64, max: u64) -> Self {
        Self { min, max }
    }

    #[must_use]
    pub const fn matches(self, value: u64) -> bool {
        value >= self.min && value <= self.max
    }

    pub fn validate(self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.min > self.max {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "plural_range",
                reason: format!("range min {} exceeds max {}", self.min, self.max),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralModuloCondition {
    pub divisor: Option<u64>,
    pub ranges: Vec<I18nPluralIntRange>,
    pub negated: bool,
}

impl I18nPluralModuloCondition {
    #[must_use]
    pub fn exact(value: u64) -> Self {
        Self {
            divisor: None,
            ranges: vec![I18nPluralIntRange::single(value)],
            negated: false,
        }
    }

    #[must_use]
    pub fn mod_in(divisor: u64, ranges: Vec<I18nPluralIntRange>) -> Self {
        Self {
            divisor: Some(divisor),
            ranges,
            negated: false,
        }
    }

    #[must_use]
    pub fn mod_not_in(divisor: u64, ranges: Vec<I18nPluralIntRange>) -> Self {
        Self {
            divisor: Some(divisor),
            ranges,
            negated: true,
        }
    }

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

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if let Some(d) = self.divisor
            && d < 2
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "plural_condition.divisor",
                reason: format!("modulo divisor must be >= 2, got {d}"),
            });
        }
        if self.ranges.is_empty()
            || self.ranges.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "plural_condition.ranges",
                actual: self.ranges.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_RANGES_PER_PREDICATE,
            });
        }
        for r in &self.ranges {
            r.validate()?;
            if let Some(d) = self.divisor
                && r.max >= d
            {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "plural_condition.ranges",
                    reason: format!("range max {} must be < modulo divisor {d}", r.max),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralPredicateClause {
    pub conditions: Vec<I18nPluralModuloCondition>,
}

impl I18nPluralPredicateClause {
    #[must_use]
    pub fn all_of(conditions: Vec<I18nPluralModuloCondition>) -> Self {
        Self { conditions }
    }

    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        !self.conditions.is_empty() && self.conditions.iter().all(|c| c.matches(n))
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.conditions.is_empty()
            || self.conditions.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "plural_clause.conditions",
                actual: self.conditions.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH,
            });
        }
        for c in &self.conditions {
            c.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleBranch {
    pub category: I18nPluralCategory,
    pub clauses: Vec<I18nPluralPredicateClause>,
}

impl I18nPluralRuleBranch {
    #[must_use]
    pub fn other_fallback() -> Self {
        Self {
            category: I18nPluralCategory::Other,
            clauses: Vec::new(),
        }
    }

    #[must_use]
    pub fn new(category: I18nPluralCategory, clauses: Vec<I18nPluralPredicateClause>) -> Self {
        Self { category, clauses }
    }

    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        if self.category == I18nPluralCategory::Other {
            return true;
        }
        self.clauses.iter().any(|clause| clause.matches(n))
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.category == I18nPluralCategory::Other {
            if !self.clauses.is_empty() {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "plural_branch.clauses",
                    reason: String::from(
                        "'Other' fallback branch must not define predicate clauses",
                    ),
                });
            }
            return Ok(());
        }
        if self.clauses.is_empty()
            || self.clauses.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "plural_branch.clauses",
                actual: self.clauses.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PREDICATES_PER_BRANCH,
            });
        }
        for clause in &self.clauses {
            clause.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocalePluralRuleSet {
    pub locale: String,
    pub branches: Vec<I18nPluralRuleBranch>,
    pub protected: bool,
    pub custom_overrides: BTreeMap<String, String>,
    pub notes: Option<String>,
}

impl I18nLocalePluralRuleSet {
    #[must_use]
    pub fn has_other_fallback(&self) -> bool {
        self.branches
            .iter()
            .any(|b| b.category == I18nPluralCategory::Other)
    }

    #[must_use]
    pub fn classify(&self, count: u64) -> I18nPluralCategory {
        for branch in &self.branches {
            if branch.category != I18nPluralCategory::Other && branch.matches(count) {
                return branch.category;
            }
        }
        I18nPluralCategory::Other
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        let canonical = validate_i18n_plural_locale_tag(&self.locale)?;
        if canonical != self.locale {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "locale_rule.locale",
                reason: format!(
                    "locale tag {:?} must be canonicalized as {canonical:?}",
                    self.locale
                ),
            });
        }
        if let Some(notes) = &self.notes {
            validate_optional_text("locale_rule.notes", notes, MAX_NOTES_LEN)?;
        }
        validate_metadata_map("locale_rule.custom_overrides", &self.custom_overrides)?;
        let mut seen = BTreeSet::new();
        let mut has_other = false;
        for branch in &self.branches {
            if !seen.insert(branch.category) {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "locale_rule.branches",
                    reason: format!(
                        "locale {:?} defines duplicate plural category {}",
                        self.locale,
                        branch.category.as_str()
                    ),
                });
            }
            if branch.category == I18nPluralCategory::Other {
                has_other = true;
            }
            branch.validate()?;
        }
        if !has_other {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "locale_rule.branches",
                reason: format!(
                    "locale {:?} is missing mandatory 'Other' fallback branch",
                    self.locale
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralPlaceholderValueType {
    String,
    Int,
    Uint,
    FixedDecimal,
    Identifier,
    LocaleTag,
}

impl I18nPluralPlaceholderValueType {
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

    #[must_use]
    pub const fn is_plural_compatible(self) -> bool {
        matches!(self, Self::Int | Self::Uint)
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "String" => Some(Self::String),
            "Int" => Some(Self::Int),
            "Uint" => Some(Self::Uint),
            "FixedDecimal" => Some(Self::FixedDecimal),
            "Identifier" => Some(Self::Identifier),
            "LocaleTag" => Some(Self::LocaleTag),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralPlaceholderSlotSpec {
    pub name: String,
    pub value_type: I18nPluralPlaceholderValueType,
    pub required: bool,
    pub plural_driver: bool,
    pub format_hint: Option<String>,
}

impl I18nPluralPlaceholderSlotSpec {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_placeholder_name(&self.name)?;
        if self.plural_driver && !self.value_type.is_plural_compatible() {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "placeholder_slot.plural_driver",
                reason: format!(
                    "plural_driver slot {:?} requires Int or Uint, got {}",
                    self.name,
                    self.value_type.as_str()
                ),
            });
        }
        if let Some(hint) = &self.format_hint {
            validate_optional_text("placeholder_slot.format_hint", hint, MAX_FORMAT_HINT_LEN)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralPlaceholderContract {
    pub message_key: String,
    pub slots: BTreeMap<String, I18nPluralPlaceholderSlotSpec>,
    pub plural_required: bool,
    pub allow_extra_placeholders: bool,
    pub protected: bool,
    pub custom_overrides: BTreeMap<String, String>,
    pub tags: BTreeSet<String>,
}

impl I18nPluralPlaceholderContract {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_contract_key(&self.message_key)?;
        if self.slots.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "contract.slots",
                actual: self.slots.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_SLOTS_PER_CONTRACT,
            });
        }
        let mut plural_driver_count = 0usize;
        for (slot_key, spec) in &self.slots {
            validate_i18n_plural_placeholder_name(slot_key)?;
            if slot_key != &spec.name {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "contract.slots",
                    reason: format!(
                        "slot map key {slot_key:?} does not match spec.name {:?}",
                        spec.name
                    ),
                });
            }
            spec.validate()?;
            if spec.plural_driver {
                plural_driver_count += 1;
            }
        }
        if self.plural_required && plural_driver_count == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "contract.plural_required",
                reason: format!(
                    "plural_required contract {:?} must declare at least one plural_driver slot",
                    self.message_key
                ),
            });
        }
        validate_metadata_map("contract.custom_overrides", &self.custom_overrides)?;
        validate_tags("contract.tags", &self.tags)?;
        Ok(())
    }
}

// ============================================================================
// Baseline Snapshot
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleBaselineSnapshot {
    pub workspace_id: String,
    pub revision: u64,
    pub base_locale: String,
    pub protected_key_prefixes: BTreeSet<String>,
    pub plural_rules: BTreeMap<String, I18nLocalePluralRuleSet>,
    pub placeholder_contracts: BTreeMap<String, I18nPluralPlaceholderContract>,
    pub metadata: BTreeMap<String, String>,
}

impl I18nPluralRuleBaselineSnapshot {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        let canonical_base = validate_i18n_plural_locale_tag(&self.base_locale)?;
        if canonical_base != self.base_locale {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "base_locale",
                reason: format!(
                    "base_locale {:?} must be canonicalized as {canonical_base:?}",
                    self.base_locale
                ),
            });
        }
        if self.protected_key_prefixes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "protected_key_prefixes",
                actual: self.protected_key_prefixes.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES,
            });
        }
        for prefix in &self.protected_key_prefixes {
            validate_i18n_plural_protected_prefix(prefix)?;
        }
        if self.plural_rules.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "plural_rules",
                actual: self.plural_rules.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALES,
            });
        }
        for (locale_key, rule_set) in &self.plural_rules {
            if locale_key != &rule_set.locale {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "plural_rules",
                    reason: format!(
                        "map key {locale_key:?} does not match rule_set.locale {:?}",
                        rule_set.locale
                    ),
                });
            }
            rule_set.validate()?;
        }
        if !self.plural_rules.contains_key(&self.base_locale) {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "base_locale",
                reason: format!(
                    "missing plural rule set for base_locale {:?}",
                    self.base_locale
                ),
            });
        }
        if self.placeholder_contracts.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "placeholder_contracts",
                actual: self.placeholder_contracts.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_CONTRACTS,
            });
        }
        for (msg_key, contract) in &self.placeholder_contracts {
            if msg_key != &contract.message_key {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "placeholder_contracts",
                    reason: format!(
                        "map key {msg_key:?} does not match contract.message_key {:?}",
                        contract.message_key
                    ),
                });
            }
            contract.validate()?;
        }
        validate_metadata_map("metadata", &self.metadata)?;
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::RonCodec {
                    context: String::from("I18nPluralRuleBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_PLURAL_RULE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_locale_protected(&self, locale: &str) -> bool {
        locale == self.base_locale || self.plural_rules.get(locale).is_some_and(|r| r.protected)
    }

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

// ============================================================================
// Delta Operations, Audit & Approval Governance
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralRuleDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl I18nPluralRuleDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralProtectedPrefixOpKind {
    Add,
    Remove,
}

impl I18nPluralProtectedPrefixOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralBaseLocaleDelta {
    pub before: String,
    pub after: String,
}

impl I18nPluralBaseLocaleDelta {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        let c_before = validate_i18n_plural_locale_tag(&self.before)?;
        let c_after = validate_i18n_plural_locale_tag(&self.after)?;
        if c_before != self.before || c_after != self.after {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "base_locale_delta",
                reason: String::from("before and after locale tags must be canonicalized"),
            });
        }
        if self.before == self.after {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "base_locale_delta",
                reason: String::from("before and after base_locale must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralProtectedPrefixDelta {
    pub prefix: String,
    pub kind: I18nPluralProtectedPrefixOpKind,
}

impl I18nPluralProtectedPrefixDelta {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_protected_prefix(&self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocalePluralRuleDelta {
    pub locale: String,
    pub kind: I18nPluralRuleDeltaOpKind,
    pub before: Option<I18nLocalePluralRuleSet>,
    pub after: Option<I18nLocalePluralRuleSet>,
}

impl I18nLocalePluralRuleDelta {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        let canonical = validate_i18n_plural_locale_tag(&self.locale)?;
        if canonical != self.locale {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "locale_rule_delta.locale",
                reason: format!(
                    "locale tag {:?} must be canonicalized as {canonical:?}",
                    self.locale
                ),
            });
        }
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.before",
                        reason: String::from("Add locale rule delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.after",
                        reason: String::from("Add locale rule delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.locale != self.locale {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.after",
                        reason: format!(
                            "after.locale {:?} does not match {:?}",
                            after.locale, self.locale
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.before",
                        reason: String::from("Update locale rule delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.after",
                        reason: String::from("Update locale rule delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.locale != self.locale || after.locale != self.locale {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta",
                        reason: format!(
                            "before/after locale must match delta key {:?}",
                            self.locale
                        ),
                    });
                }
                if before == after {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta",
                        reason: format!(
                            "Update locale rule delta for {:?} has identical before and after",
                            self.locale
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.before",
                        reason: String::from("Remove locale rule delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.after",
                        reason: String::from("Remove locale rule delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.locale != self.locale {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "locale_rule_delta.before",
                        reason: format!(
                            "before.locale {:?} does not match {:?}",
                            before.locale, self.locale
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralPlaceholderContractDelta {
    pub message_key: String,
    pub kind: I18nPluralRuleDeltaOpKind,
    pub before: Option<I18nPluralPlaceholderContract>,
    pub after: Option<I18nPluralPlaceholderContract>,
}

impl I18nPluralPlaceholderContractDelta {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_contract_key(&self.message_key)?;
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.before",
                        reason: String::from("Add contract delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.after",
                        reason: String::from("Add contract delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.message_key != self.message_key {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.after",
                        reason: format!(
                            "after.message_key {:?} does not match {:?}",
                            after.message_key, self.message_key
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.before",
                        reason: String::from("Update contract delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.after",
                        reason: String::from("Update contract delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.message_key != self.message_key || after.message_key != self.message_key {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta",
                        reason: format!(
                            "before/after message_key must match delta key {:?}",
                            self.message_key
                        ),
                    });
                }
                if before == after {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta",
                        reason: format!(
                            "Update contract delta for {:?} has identical before and after",
                            self.message_key
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.before",
                        reason: String::from("Remove contract delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.after",
                        reason: String::from("Remove contract delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.message_key != self.message_key {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "contract_delta.before",
                        reason: format!(
                            "before.message_key {:?} does not match {:?}",
                            before.message_key, self.message_key
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralMetadataDelta {
    pub key: String,
    pub kind: I18nPluralRuleDeltaOpKind,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl I18nPluralMetadataDelta {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.key.is_empty()
            || self.key.len() > MAX_KV_KEY_LEN
            || self.key.trim() != self.key
            || self.key.chars().any(char::is_control)
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "metadata_delta.key",
                reason: format!("invalid metadata key {:?}", self.key),
            });
        }
        match self.kind {
            I18nPluralRuleDeltaOpKind::Add => {
                if self.before.is_some() || self.after.is_none() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "metadata_delta",
                        reason: String::from("Add metadata delta requires before=None, after=Some"),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                if self.before.is_none() || self.after.is_none() || self.before == self.after {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "metadata_delta",
                        reason: String::from(
                            "Update metadata delta requires distinct before=Some, after=Some",
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                if self.before.is_none() || self.after.is_some() {
                    return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                        field: "metadata_delta",
                        reason: String::from(
                            "Remove metadata delta requires before=Some, after=None",
                        ),
                    });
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralRuleDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl I18nPluralRuleDeltaPreflightVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nPluralRuleDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl I18nPluralRuleDeltaAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaAuditFinding {
    pub code: String,
    pub severity: I18nPluralRuleDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl I18nPluralRuleDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPreflightAudit {
    pub verdict: I18nPluralRuleDeltaPreflightVerdict,
    pub findings: Vec<I18nPluralRuleDeltaAuditFinding>,
}

impl I18nPluralRuleDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.findings.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaApprovalOptions {
    pub allow_base_locale_mutation: bool,
    pub allow_protected_prefix_mutation: bool,
    pub approved_protected_locales: BTreeSet<String>,
    pub approved_protected_keys: BTreeSet<String>,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
}

impl I18nPluralRuleDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_base_locale_mutation = true;
        self.allow_protected_prefix_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_base_locale_mutation: true,
            allow_protected_prefix_mutation: true,
            approved_protected_locales: BTreeSet::new(),
            approved_protected_keys: BTreeSet::new(),
            approval_token: Some(String::from("approval-i18n-plural-all")),
            required_approval_token: None,
            allow_revision_regression: true,
            allow_noop_patch: true,
        }
    }

    fn validate_token_if_present(&self) -> Result<bool, I18nPluralRuleDeltaPatchStoreError> {
        let global_flag = self.allow_base_locale_mutation || self.allow_protected_prefix_mutation;
        match &self.approval_token {
            Some(token) => {
                validate_i18n_plural_rule_approval_token(token).map_err(|err| {
                    I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                        code: "INVALID_APPROVAL_TOKEN",
                        target: String::from("approval_token"),
                        reason: err.to_string(),
                    }
                })?;
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                        code: "APPROVAL_TOKEN_MISMATCH",
                        target: String::from("approval_token"),
                        reason: String::from(
                            "approval_token does not match required_approval_token",
                        ),
                    });
                }
                Ok(true)
            }
            None if global_flag => Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason: String::from(
                    "protected mutation requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            }),
            None => Ok(false),
        }
    }

    fn is_base_locale_approved(&self, token_valid: bool) -> bool {
        self.allow_base_locale_mutation && token_valid
    }

    fn is_locale_approved(&self, locale: &str, is_base: bool, token_valid: bool) -> bool {
        if is_base {
            return (self.allow_base_locale_mutation && token_valid)
                || (token_valid && self.approved_protected_locales.contains(locale));
        }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchStats {
    pub base_locale_changed: bool,
    pub locales_added: usize,
    pub locales_updated: usize,
    pub locales_removed: usize,
    pub contracts_added: usize,
    pub contracts_updated: usize,
    pub contracts_removed: usize,
    pub protected_prefixes_added: usize,
    pub protected_prefixes_removed: usize,
    pub metadata_changes: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_locale: String,
    pub protected_key_prefixes: BTreeSet<String>,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub base_locale_delta: Option<I18nPluralBaseLocaleDelta>,
    pub protected_prefix_deltas: BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    pub locale_rule_deltas: BTreeMap<String, I18nLocalePluralRuleDelta>,
    pub placeholder_contract_deltas: BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    pub metadata_deltas: BTreeMap<String, I18nPluralMetadataDelta>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ContentDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_locale: &'a str,
    protected_key_prefixes: &'a BTreeSet<String>,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    base_locale_delta: &'a Option<I18nPluralBaseLocaleDelta>,
    protected_prefix_deltas: &'a BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    locale_rule_deltas: &'a BTreeMap<String, I18nLocalePluralRuleDelta>,
    placeholder_contract_deltas: &'a BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    metadata_deltas: &'a BTreeMap<String, I18nPluralMetadataDelta>,
}

#[derive(Serialize)]
struct AuditChainDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    prev_audit_hash: &'a str,
    author: &'a str,
    reason: &'a str,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a I18nPluralRuleDeltaPatchStats,
    preflight_audit: &'a I18nPluralRuleDeltaPreflightAudit,
    content_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_locale: String,
    pub protected_key_prefixes: BTreeSet<String>,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub base_locale_delta: Option<I18nPluralBaseLocaleDelta>,
    pub protected_prefix_deltas: BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    pub locale_rule_deltas: BTreeMap<String, I18nLocalePluralRuleDelta>,
    pub placeholder_contract_deltas: BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    pub metadata_deltas: BTreeMap<String, I18nPluralMetadataDelta>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: I18nPluralRuleDeltaPatchStats,
    pub preflight_audit: I18nPluralRuleDeltaPreflightAudit,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

impl I18nPluralRuleDeltaPatchSnapshot {
    pub fn build(
        params: I18nPluralRuleDeltaPatchBuildParams,
    ) -> Result<Self, I18nPluralRuleDeltaPatchStoreError> {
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
    ) -> Result<Self, I18nPluralRuleDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(I18nPluralRuleDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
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

    pub fn compute_content_blake3_hex(&self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = ContentDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_locale: &self.base_locale,
            protected_key_prefixes: &self.protected_key_prefixes,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            base_locale_delta: &self.base_locale_delta,
            protected_prefix_deltas: &self.protected_prefix_deltas,
            locale_rule_deltas: &self.locale_rule_deltas,
            placeholder_contract_deltas: &self.placeholder_contract_deltas,
            metadata_deltas: &self.metadata_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "I18nPluralRuleDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_PLURAL_RULE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_audit_hash(&self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev_ref = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
        let view = AuditChainDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            prev_audit_hash: prev_ref,
            author: &self.author,
            reason: &self.reason,
            approval_notes: &self.approval_notes,
            stats: &self.stats,
            preflight_audit: &self.preflight_audit,
            content_blake3_hex: &self.content_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::RonCodec {
                    context: String::from("I18nPluralRuleDeltaPatchSnapshot::compute_audit_hash"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            I18N_PLURAL_RULE_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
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
            return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} audit_hash", self.patch_id),
                expected: self.audit_hash.clone(),
                actual: actual_audit,
            });
        }
        Ok(())
    }

    /// 校验当前补丁的受保护区域门禁（`base_locale` 与 `protected_key_prefixes`）。
    /// 未获审批时零副作用返回 `Err(ApprovalRejected)`。
    pub fn check_protected_approval(
        &self,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        let token_valid = options.validate_token_if_present()?;

        if let Some(delta) = &self.base_locale_delta
            && !options.is_base_locale_approved(token_valid)
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                code: "PROTECTED_BASE_LOCALE_CHANGE_BLOCKED",
                target: String::from("base_locale"),
                reason: format!(
                    "changing base_locale {:?} -> {:?} requires allow_base_locale_mutation and valid approval_token",
                    delta.before, delta.after
                ),
            });
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            if delta.kind == I18nPluralProtectedPrefixOpKind::Remove
                && !options.is_protected_prefix_approved(token_valid)
            {
                return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_PREFIX_REMOVAL_BLOCKED",
                    target: prefix.clone(),
                    reason: format!(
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
                && !options.is_locale_approved(locale, is_base, token_valid)
            {
                let code = if is_base {
                    "PROTECTED_BASE_LOCALE_RULE_BLOCKED"
                } else {
                    "PROTECTED_LOCALE_RULE_BLOCKED"
                };
                return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                    code,
                    target: locale.clone(),
                    reason: format!(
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
                return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_KEY_PREFIX_MUTATION_BLOCKED",
                    target: key.clone(),
                    reason: format!(
                        "{} on protected message_key {key:?} requires allow_protected_prefix_mutation (or scoped approval) and valid approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.schema_version != I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nPluralRuleDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_i18n_plural_rule_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        let canonical_base = validate_i18n_plural_locale_tag(&self.base_locale)?;
        if canonical_base != self.base_locale {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "base_locale",
                reason: format!(
                    "base_locale {:?} must be canonicalized as {canonical_base:?}",
                    self.base_locale
                ),
            });
        }
        if self.protected_key_prefixes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "protected_key_prefixes",
                actual: self.protected_key_prefixes.len(),
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PROTECTED_PREFIXES,
            });
        }
        for prefix in &self.protected_key_prefixes {
            validate_i18n_plural_protected_prefix(prefix)?;
        }
        if self.base_revision == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "target_revision",
                value: self.target_revision,
            });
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
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (k, d) in &self.protected_prefix_deltas {
            if k != &d.prefix {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "protected_prefix_deltas",
                    reason: format!("map key {k:?} does not match delta.prefix {:?}", d.prefix),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.locale_rule_deltas {
            if k != &d.locale {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "locale_rule_deltas",
                    reason: format!("map key {k:?} does not match delta.locale {:?}", d.locale),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.placeholder_contract_deltas {
            if k != &d.message_key {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "placeholder_contract_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.message_key {:?}",
                        d.message_key
                    ),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.metadata_deltas {
            if k != &d.key {
                return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                    field: "metadata_deltas",
                    reason: format!("map key {k:?} does not match delta.key {:?}", d.key),
                });
            }
            d.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &I18nPluralRuleBaselineSnapshot,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(I18nPluralRuleDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                I18nPluralRuleDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(I18nPluralRuleDeltaPatchStoreError::BaselineDigestMismatch {
                expected: self.base_snapshot_blake3_hex.clone(),
                actual: actual_base_digest,
            });
        }

        // Protected-zone approval gate (zero side effects on rejection).
        self.check_protected_approval(options)?;

        let token_valid = options.validate_token_if_present()?;

        // Apply cleanly on a clone so rejected paths have zero side effects.
        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(delta) = &self.base_locale_delta {
            if next.base_locale != delta.before {
                return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                    target: String::from("base_locale"),
                    reason: format!(
                        "expected base_locale {:?}, found {:?}",
                        delta.before, next.base_locale
                    ),
                });
            }
            next.base_locale = delta.after.clone();
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            match delta.kind {
                I18nPluralProtectedPrefixOpKind::Add => {
                    if !next.protected_key_prefixes.insert(prefix.clone()) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: prefix.clone(),
                            reason: String::from("prefix already exists in protected_key_prefixes"),
                        });
                    }
                }
                I18nPluralProtectedPrefixOpKind::Remove => {
                    if !next.protected_key_prefixes.contains(prefix) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: prefix.clone(),
                            reason: String::from("prefix not found in protected_key_prefixes"),
                        });
                    }
                    if !options.is_protected_prefix_approved(token_valid) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_PREFIX_REMOVAL_BLOCKED",
                            target: prefix.clone(),
                            reason: format!(
                                "unauthorized removal of protected key prefix {prefix:?}"
                            ),
                        });
                    }
                    next.protected_key_prefixes.remove(prefix);
                }
            }
        }

        for (locale, delta) in &self.locale_rule_deltas {
            let is_base = locale == &base.base_locale;
            let is_protected = base.is_locale_protected(locale);
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.plural_rules.contains_key(locale) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("cannot Add locale plural rule that exists"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("missing after record in Add locale delta"),
                        });
                    };
                    next.plural_rules.insert(locale.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    let Some(existing) = next.plural_rules.get(locale) else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("cannot Update non-existent locale plural rule"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("missing before record in Update locale delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from(
                                "existing locale rule does not match delta before snapshot",
                            ),
                        });
                    }
                    if is_protected && !options.is_locale_approved(locale, is_base, token_valid) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_LOCALE_RULE_BLOCKED",
                            target: locale.clone(),
                            reason: format!("unauthorized Update on protected locale {locale:?}"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("missing after record in Update locale delta"),
                        });
                    };
                    next.plural_rules.insert(locale.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    let Some(existing) = next.plural_rules.get(locale) else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("cannot Remove non-existent locale plural rule"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from("missing before record in Remove locale delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: locale.clone(),
                            reason: String::from(
                                "existing locale rule does not match Remove before snapshot",
                            ),
                        });
                    }
                    if is_protected && !options.is_locale_approved(locale, is_base, token_valid) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_LOCALE_RULE_BLOCKED",
                            target: locale.clone(),
                            reason: format!("unauthorized Remove on protected locale {locale:?}"),
                        });
                    }
                    next.plural_rules.remove(locale);
                }
            }
        }

        for (key, delta) in &self.placeholder_contract_deltas {
            let is_protected = base.is_key_protected(key);
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.placeholder_contracts.contains_key(key) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("cannot Add contract that already exists"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("missing after record in Add contract delta"),
                        });
                    };
                    next.placeholder_contracts
                        .insert(key.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    let Some(existing) = next.placeholder_contracts.get(key) else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("cannot Update non-existent contract"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("missing before record in Update contract delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from(
                                "existing contract does not match delta before snapshot",
                            ),
                        });
                    }
                    if is_protected && !options.is_protected_key_approved(key, token_valid) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_KEY_PREFIX_MUTATION_BLOCKED",
                            target: key.clone(),
                            reason: format!("unauthorized Update on protected contract {key:?}"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("missing after record in Update contract delta"),
                        });
                    };
                    next.placeholder_contracts
                        .insert(key.clone(), after.clone());
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    let Some(existing) = next.placeholder_contracts.get(key) else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("cannot Remove non-existent contract"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from("missing before record in Remove contract delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: key.clone(),
                            reason: String::from(
                                "existing contract does not match Remove before snapshot",
                            ),
                        });
                    }
                    if is_protected && !options.is_protected_key_approved(key, token_valid) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_KEY_PREFIX_MUTATION_BLOCKED",
                            target: key.clone(),
                            reason: format!("unauthorized Remove on protected contract {key:?}"),
                        });
                    }
                    next.placeholder_contracts.remove(key);
                }
            }
        }

        for (key, delta) in &self.metadata_deltas {
            match delta.kind {
                I18nPluralRuleDeltaOpKind::Add => {
                    if next.metadata.contains_key(key) {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: format!("metadata.{key}"),
                            reason: String::from("cannot Add metadata key that already exists"),
                        });
                    }
                    if let Some(after) = &delta.after {
                        next.metadata.insert(key.clone(), after.clone());
                    }
                }
                I18nPluralRuleDeltaOpKind::Update => {
                    if next.metadata.get(key) != delta.before.as_ref() {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: format!("metadata.{key}"),
                            reason: String::from("metadata before value mismatch"),
                        });
                    }
                    if let Some(after) = &delta.after {
                        next.metadata.insert(key.clone(), after.clone());
                    }
                }
                I18nPluralRuleDeltaOpKind::Remove => {
                    if next.metadata.get(key) != delta.before.as_ref() {
                        return Err(I18nPluralRuleDeltaPatchStoreError::ApplyConflict {
                            target: format!("metadata.{key}"),
                            reason: String::from("metadata Remove before value mismatch"),
                        });
                    }
                    next.metadata.remove(key);
                }
            }
        }

        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        to_canonical_i18n_plural_rule_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        to_canonical_i18n_plural_rule_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        to_canonical_i18n_plural_rule_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        to_canonical_i18n_plural_rule_delta_patch_json_into(self, out)
    }
}

// ============================================================================
// Store Config, Fault Injection, Reports & Errors
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for I18nPluralRuleDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: I18N_PLURAL_RULE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl I18nPluralRuleDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if self.max_history > I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nPluralRuleDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeWrite,
    FailAfterTempSync,
    FailDuringBackupSwap,
    FailReadbackVerify,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_locale: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: I18nPluralRuleDeltaPreflightVerdict,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nPluralRuleDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: I18nPluralRuleDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<I18nPluralRuleDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchSaveReport {
    pub patch_id: String,
    pub previous_sequence: Option<u64>,
    pub saved_sequence: u64,
    pub content_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub audit_hash: String,
    pub archived_previous: bool,
    pub pruned_sequences: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nPluralRuleDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<I18nPluralRuleDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<I18nPluralRuleDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl I18nPluralRuleDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    I18nPluralRuleDeltaPatchRecoverySource::Backup
                        | I18nPluralRuleDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<I18nPluralRuleDeltaPatchSnapshot>,
    pub source: Option<I18nPluralRuleDeltaPatchRecoverySource>,
    pub recovery: I18nPluralRuleDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: I18nPluralRuleDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleAuditChainReport {
    pub verified_sequences: Vec<u64>,
    pub verified_patch_ids: Vec<String>,
    pub head_audit_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub head_audit_hash: String,
    pub resulting_snapshot: I18nPluralRuleBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaPatchStoreError {
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    InvalidSequence {
        field: &'static str,
        value: u64,
    },
    NonMonotonicSequence {
        current: u64,
        proposed: u64,
    },
    DuplicatePatchId {
        patch_id: String,
    },
    InvalidField {
        field: &'static str,
        reason: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    InvalidDigestHex {
        field: &'static str,
        value: String,
    },
    IntegrityMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    AuditChainBroken {
        sequence: u64,
        expected_prev_audit_hash: String,
        actual_prev_audit_hash: String,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    BaselineRevisionMismatch {
        expected: u64,
        actual: u64,
    },
    BaselineDigestMismatch {
        expected: String,
        actual: String,
    },
    ApprovalRejected {
        code: &'static str,
        target: String,
        reason: String,
    },
    ApplyConflict {
        target: String,
        reason: String,
    },
    InvalidConfig {
        field: &'static str,
        value: usize,
        max_allowed: usize,
    },
    NotFound {
        target: String,
    },
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    NestingDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    RonCodec {
        context: String,
        message: String,
    },
    JsonCodec {
        context: String,
        message: String,
    },
    RolledBack {
        operation: &'static str,
        path: String,
        reason: String,
    },
    CrashSimulated {
        operation: &'static str,
        path: String,
        reason: String,
    },
    RecoveryFailed {
        path: String,
        reason: String,
    },
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl I18nPluralRuleDeltaPatchStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "I18N_PLURAL_RULE_DELTA_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "I18N_PLURAL_RULE_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "I18N_PLURAL_RULE_DELTA_NON_MONOTONIC_SEQUENCE",
            Self::DuplicatePatchId { .. } => "I18N_PLURAL_RULE_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "I18N_PLURAL_RULE_DELTA_INVALID_FIELD",
            Self::LimitExceeded { .. } => "I18N_PLURAL_RULE_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "I18N_PLURAL_RULE_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "I18N_PLURAL_RULE_DELTA_INTEGRITY_MISMATCH",
            Self::AuditChainBroken { .. } => "I18N_PLURAL_RULE_DELTA_AUDIT_CHAIN_BROKEN",
            Self::WorkspaceMismatch { .. } => "I18N_PLURAL_RULE_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "I18N_PLURAL_RULE_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => {
                "I18N_PLURAL_RULE_DELTA_BASELINE_DIGEST_MISMATCH"
            }
            Self::ApprovalRejected { .. } => "I18N_PLURAL_RULE_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "I18N_PLURAL_RULE_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "I18N_PLURAL_RULE_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "I18N_PLURAL_RULE_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "I18N_PLURAL_RULE_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "I18N_PLURAL_RULE_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "I18N_PLURAL_RULE_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "I18N_PLURAL_RULE_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "I18N_PLURAL_RULE_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "I18N_PLURAL_RULE_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "I18N_PLURAL_RULE_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "I18N_PLURAL_RULE_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for I18nPluralRuleDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::InvalidSequence { field, value } => {
                write!(f, "invalid {field} {value} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "non-monotonic sequence: current={current}, proposed={proposed}"
                )
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id {patch_id:?}")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(f, "{field} count/size {actual} exceeds limit {max_allowed}"),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
            ),
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, got {actual}"
            ),
            Self::AuditChainBroken {
                sequence,
                expected_prev_audit_hash,
                actual_prev_audit_hash,
            } => write!(
                f,
                "audit chain broken at sequence {sequence}: expected prev_audit_hash {expected_prev_audit_hash}, got {actual_prev_audit_hash}"
            ),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::BaselineRevisionMismatch { expected, actual } => write!(
                f,
                "baseline revision mismatch: expected {expected}, got {actual}"
            ),
            Self::BaselineDigestMismatch { expected, actual } => write!(
                f,
                "baseline digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ApprovalRejected {
                code,
                target,
                reason,
            } => write!(f, "approval rejected [{code}] on {target:?}: {reason}"),
            Self::ApplyConflict { target, reason } => {
                write!(f, "delta apply conflict on {target:?}: {reason}")
            }
            Self::InvalidConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config {field}={value} (allowed 0..={max_allowed} / 1..={max_allowed})"
            ),
            Self::NotFound { target } => write!(f, "delta patch snapshot not found: {target}"),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(f, "nesting depth {depth} exceeds limit {max_depth}")
            }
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
            } => write!(f, "{operation} rolled back on {path}: {reason}"),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(f, "simulated crash during {operation} on {path}: {reason}"),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "recovery failed on {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for I18nPluralRuleDeltaPatchStoreError {}

// ============================================================================
// Atomic Persistent Store
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nPluralRuleDeltaPatchStoreConfig,
}

impl I18nPluralRuleDeltaPatchStore {
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, I18nPluralRuleDeltaPatchStoreError> {
        Self::open_with_config(root_dir, I18nPluralRuleDeltaPatchStoreConfig::default())
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: I18nPluralRuleDeltaPatchStoreConfig,
    ) -> Result<Self, I18nPluralRuleDeltaPatchStoreError> {
        config.validate()?;
        let store = Self {
            root_dir: root_dir.into(),
            config,
        };
        store.ensure_layout()?;
        Ok(store)
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> I18nPluralRuleDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, I18nPluralRuleDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    /// 原子保存快照（默认受保护区域门禁：未授权的 `base_locale` / `protected_key_prefixes` 变更零副作用拒绝）。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nPluralRuleDeltaPatchSnapshot,
    ) -> Result<I18nPluralRuleDeltaPatchSaveReport, I18nPluralRuleDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nPluralRuleDeltaApprovalOptions::default(),
            I18nPluralRuleDeltaPatchFaultInjection::None,
        )
    }

    /// 带显式审批选项的原子保存快照（未获审批时零副作用拒绝：不写盘、不推进序列号、不污染审计链）。
    pub fn save_snapshot_with_options(
        &self,
        snapshot: &I18nPluralRuleDeltaPatchSnapshot,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleDeltaPatchSaveReport, I18nPluralRuleDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            options,
            I18nPluralRuleDeltaPatchFaultInjection::None,
        )
    }

    /// 带确定性故障注入的原子保存快照（默认审批门禁）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nPluralRuleDeltaPatchSnapshot,
        fault: I18nPluralRuleDeltaPatchFaultInjection,
    ) -> Result<I18nPluralRuleDeltaPatchSaveReport, I18nPluralRuleDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &I18nPluralRuleDeltaApprovalOptions::default(),
            fault,
        )
    }

    /// 带显式审批选项与故障注入的原子保存快照。
    pub fn save_snapshot_with_options_and_fault(
        &self,
        snapshot: &I18nPluralRuleDeltaPatchSnapshot,
        options: &I18nPluralRuleDeltaApprovalOptions,
        fault: I18nPluralRuleDeltaPatchFaultInjection,
    ) -> Result<I18nPluralRuleDeltaPatchSaveReport, I18nPluralRuleDeltaPatchStoreError> {
        snapshot.validate()?;
        // Protected-zone approval gate runs BEFORE any disk write, sequence advance, or audit chain mutation.
        snapshot.check_protected_approval(options)?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_i18n_plural_rule_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(I18nPluralRuleDeltaPatchStoreError::NonMonotonicSequence {
                        current: doc.sequence,
                        proposed: snapshot.sequence,
                    });
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(I18nPluralRuleDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                match &snapshot.prev_audit_hash {
                    Some(prev_hex) if prev_hex == &doc.audit_hash => {}
                    Some(prev_hex) => {
                        return Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: prev_hex.clone(),
                        });
                    }
                    None => {
                        return Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: String::from("<none>"),
                        });
                    }
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(prev_hex) = &snapshot.prev_audit_hash
                    && prev_hex != I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
                {
                    return Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken {
                        sequence: snapshot.sequence,
                        expected_prev_audit_hash: String::from(
                            I18N_PLURAL_RULE_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
                        ),
                        actual_prev_audit_hash: prev_hex.clone(),
                    });
                }
                None
            }
            Err(err) => {
                return Err(I18nPluralRuleDeltaPatchStoreError::io(
                    "read_existing_active",
                    &active_path,
                    &err,
                ));
            }
        };

        for hist_seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist_doc) = self.load_history_sequence(hist_seq)?
                && hist_doc.patch_id == snapshot.patch_id
            {
                return Err(I18nPluralRuleDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_i18n_plural_rule_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_i18n_plural_rule_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.audit_hash != snapshot.audit_hash
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.audit_hash.clone(),
                        actual: parsed.audit_hash,
                    });
                }
                Ok(())
            },
        )?;

        let mut archived_previous = false;
        let mut pruned_sequences = Vec::new();
        let previous_sequence = existing.as_ref().map(|(doc, _)| doc.sequence);

        if let Some((prev_doc, prev_bytes)) = &existing
            && self.config.max_history > 0
        {
            let hist_path = self.history_path(prev_doc.sequence)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous = true;
            pruned_sequences = self.prune_history()?;
        }

        Ok(I18nPluralRuleDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            previous_sequence,
            saved_sequence: snapshot.sequence,
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            prev_audit_hash: snapshot.prev_audit_hash.clone(),
            audit_hash: snapshot.audit_hash.clone(),
            archived_previous,
            pruned_sequences,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<Option<I18nPluralRuleDeltaPatchSnapshot>, I18nPluralRuleDeltaPatchStoreError> {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_plural_rule_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nPluralRuleDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<I18nPluralRuleDeltaPatchSafeLoadOutcome, I18nPluralRuleDeltaPatchStoreError> {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(I18nPluralRuleDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(I18nPluralRuleDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(I18nPluralRuleDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc =
            parse_i18n_plural_rule_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("backup file is corrupted: {err}"),
                }
            })?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        fs::remove_file(&bak_path).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<I18nPluralRuleDeltaPatchRecoveryReport, I18nPluralRuleDeltaPatchStoreError> {
        let mut report = I18nPluralRuleDeltaPatchRecoveryReport::default();
        if !self.root_dir.exists() {
            return Ok(report);
        }
        self.ensure_layout()?;

        cleanup_temp_files_in_dir(&self.root_dir, &mut report.removed_temp_files)?;
        cleanup_temp_files_in_dir(&self.history_dir(), &mut report.removed_temp_files)?;
        report.removed_temp_files.sort();

        let active_path = self.active_path();
        let bak_path = self.active_backup_path();

        if active_path.exists() {
            match self.load_active() {
                Ok(Some(doc)) => {
                    if bak_path.exists() {
                        fs::remove_file(&bak_path).map_err(|err| {
                            I18nPluralRuleDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(I18nPluralRuleDeltaPatchRecoverySource::Active);
                    report.active_sequence = Some(doc.sequence);
                    report.pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(report);
                }
                Ok(None) => {}
                Err(err) => {
                    let record = self.quarantine_corrupt_file(&active_path, &err.to_string())?;
                    report.quarantined_files.push(record);
                }
            }
        }

        if bak_path.exists() {
            match fs::read(&bak_path) {
                Ok(bak_bytes) => {
                    let bak_ctx = bak_path.display().to_string();
                    match self
                        .check_payload_size("backup_snapshot", bak_bytes.len())
                        .and_then(|()| {
                            parse_i18n_plural_rule_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                I18nPluralRuleDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(I18nPluralRuleDeltaPatchRecoverySource::Backup);
                            report.active_sequence = Some(doc.sequence);
                            report.pruned_quarantine_files = self.prune_quarantine()?;
                            return Ok(report);
                        }
                        Err(err) => {
                            let record =
                                self.quarantine_corrupt_file(&bak_path, &err.to_string())?;
                            report.quarantined_files.push(record);
                        }
                    }
                }
                Err(err) => {
                    return Err(I18nPluralRuleDeltaPatchStoreError::io(
                        "read_backup_during_recover",
                        &bak_path,
                        &err,
                    ));
                }
            }
        }

        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        for &seq in sequences.iter().rev() {
            let hist_path = self.history_path(seq)?;
            let Ok(bytes) = fs::read(&hist_path) else {
                continue;
            };
            let ctx = hist_path.display().to_string();
            if self
                .check_payload_size("history_snapshot", bytes.len())
                .and_then(|()| parse_i18n_plural_rule_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(I18nPluralRuleDeltaPatchRecoverySource::History);
                report.active_sequence = Some(seq);
                break;
            }
        }

        report.pruned_quarantine_files = self.prune_quarantine()?;
        report.cleaned_backups.sort();
        Ok(report)
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nPluralRuleDeltaPatchSummary>, I18nPluralRuleDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        let mut summaries = Vec::with_capacity(sequences.len());
        for seq in sequences {
            if let Some(doc) = self.load_history_sequence(seq)? {
                summaries.push(summary_from_snapshot(&doc));
            }
        }
        Ok(summaries)
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<Option<I18nPluralRuleDeltaPatchSnapshot>, I18nPluralRuleDeltaPatchStoreError> {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_i18n_plural_rule_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(I18nPluralRuleDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<I18nPluralRuleDeltaPatchSnapshot>, I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_rule_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == patch_id
            {
                return Ok(Some(hist));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, I18nPluralRuleDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("read_quarantine_dir", &dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::io("read_quarantine_entry", &dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX)
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nPluralRuleDeltaPatchRollbackReport, I18nPluralRuleDeltaPatchStoreError> {
        self.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &I18nPluralRuleDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_sequence_with_options(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleDeltaPatchRollbackReport, I18nPluralRuleDeltaPatchStoreError> {
        if target_sequence == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: current.sequence,
            },
        )?;
        let mut notes = historical.approval_notes.clone();
        notes.insert(
            String::from("rollback_from_sequence"),
            target_sequence.to_string(),
        );
        notes.insert(
            String::from("rollback_from_patch_id"),
            historical.patch_id.clone(),
        );

        let restored =
            I18nPluralRuleDeltaPatchSnapshot::build(I18nPluralRuleDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                base_locale: historical.base_locale,
                protected_key_prefixes: historical.protected_key_prefixes,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                prev_audit_hash: Some(current.audit_hash.clone()),
                author: author.into(),
                reason: reason.into(),
                base_locale_delta: historical.base_locale_delta,
                protected_prefix_deltas: historical.protected_prefix_deltas,
                locale_rule_deltas: historical.locale_rule_deltas,
                placeholder_contract_deltas: historical.placeholder_contract_deltas,
                metadata_deltas: historical.metadata_deltas,
                approval_notes: notes,
            })?;

        self.save_snapshot_with_options(&restored, options)?;
        Ok(I18nPluralRuleDeltaPatchRollbackReport {
            previous_sequence: current.sequence,
            restored_from_sequence: target_sequence,
            restored_from_patch_id: historical.patch_id,
            new_sequence: next_sequence,
            snapshot: restored,
        })
    }

    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nPluralRuleDeltaPatchRollbackReport, I18nPluralRuleDeltaPatchStoreError> {
        validate_i18n_plural_rule_delta_patch_id(target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence(seq, rollback_patch_id, author, reason);
            }
        }
        Err(I18nPluralRuleDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<I18nPluralRuleDeltaPatchDiff, I18nPluralRuleDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_i18n_plural_rule_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &I18nPluralRuleBaselineSnapshot,
    ) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &I18nPluralRuleDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &I18nPluralRuleBaselineSnapshot,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    /// 全量历史审计链重放与篡改检测（校验历史环与 active 的双层 BLAKE3 摘要及 `prev_audit_hash -> audit_hash` 连续性）。
    pub fn verify_audit_chain(
        &self,
    ) -> Result<I18nPluralRuleAuditChainReport, I18nPluralRuleDeltaPatchStoreError> {
        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()? {
            ordered.insert(active.sequence, active);
        }

        let mut verified_sequences = Vec::with_capacity(ordered.len());
        let mut verified_patch_ids = Vec::with_capacity(ordered.len());
        let mut prev_hash: Option<String> = None;

        for (seq, doc) in ordered {
            doc.validate()?;
            if let Some(expected_prev) = &prev_hash {
                let actual_prev = doc.prev_audit_hash.as_deref().unwrap_or("<none>");
                if actual_prev != expected_prev {
                    return Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken {
                        sequence: seq,
                        expected_prev_audit_hash: expected_prev.clone(),
                        actual_prev_audit_hash: actual_prev.to_owned(),
                    });
                }
            }
            prev_hash = Some(doc.audit_hash);
            verified_sequences.push(seq);
            verified_patch_ids.push(doc.patch_id);
        }

        Ok(I18nPluralRuleAuditChainReport {
            verified_sequences,
            verified_patch_ids,
            head_audit_hash: prev_hash,
        })
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &I18nPluralRuleBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &I18nPluralRuleDeltaApprovalOptions,
    ) -> Result<I18nPluralRuleDeltaPatchReplayReport, I18nPluralRuleDeltaPatchStoreError> {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "up_to_sequence",
                value: limit,
            });
        }

        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if up_to_sequence.is_some_and(|limit| seq > limit) {
                continue;
            }
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()?
            && up_to_sequence.is_none_or(|limit| active.sequence <= limit)
        {
            ordered.insert(active.sequence, active);
        }

        if ordered.is_empty() {
            return Err(I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: String::from("replay patch chain"),
            });
        }

        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        let mut prev_audit: Option<String> = None;

        for (seq, patch) in ordered {
            if let Some(expected_prev) = &prev_audit {
                let actual_prev = patch.prev_audit_hash.as_deref().unwrap_or("<none>");
                if actual_prev != expected_prev {
                    return Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken {
                        sequence: seq,
                        expected_prev_audit_hash: expected_prev.clone(),
                        actual_prev_audit_hash: actual_prev.to_owned(),
                    });
                }
            }
            current = patch.apply_to_baseline(&current, options)?;
            prev_audit = Some(patch.audit_hash);
            applied_sequences.push(seq);
            applied_patch_ids.push(patch.patch_id);
        }

        let resulting_digest_hex = current.compute_digest_hex()?;
        let head_audit_hash = prev_audit.unwrap_or_default();
        Ok(I18nPluralRuleDeltaPatchReplayReport {
            initial_revision: initial_base.revision,
            final_revision: current.revision,
            applied_sequences,
            applied_patch_ids,
            head_audit_hash,
            resulting_snapshot: current,
            resulting_digest_hex,
        })
    }

    fn load_sequence_any(
        &self,
        sequence: u64,
    ) -> Result<Option<I18nPluralRuleDeltaPatchSnapshot>, I18nPluralRuleDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(Some(active));
        }
        self.load_history_sequence(sequence)
    }

    fn ensure_layout(&self) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("create_history_dir", &self.history_dir(), &err)
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io(
                "create_quarantine_dir",
                &self.quarantine_dir(),
                &err,
            )
        })?;
        Ok(())
    }

    fn check_payload_size(
        &self,
        field: &'static str,
        size: usize,
    ) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
        if size > self.config.max_payload_bytes {
            return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
                field,
                actual: size,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, I18nPluralRuleDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &seq in sequences.iter().take(remove_count) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nPluralRuleDeltaPatchStoreError::io("prune_history_file", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<I18nPluralRuleDeltaPatchQuarantineRecord, I18nPluralRuleDeltaPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &err)
        })?;

        let existing = self.list_quarantine()?;
        let next_idx = existing.len() + 1;
        let raw_bytes = fs::read(path).unwrap_or_default();
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..12];
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "q_{next_idx:06}_{base_name}_{short_hex}{I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let target_path = q_dir.join(target_name);
        if self.config.max_quarantine > 0 {
            fs::rename(path, &target_path).or_else(|_| {
                atomic_write_new_file(&target_path, &raw_bytes)?;
                fs::remove_file(path).map_err(|err| {
                    I18nPluralRuleDeltaPatchStoreError::io("remove_quarantined_source", path, &err)
                })
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                I18nPluralRuleDeltaPatchStoreError::io("remove_corrupt_no_quarantine", path, &err)
            })?;
        }
        Ok(I18nPluralRuleDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: target_path.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nPluralRuleDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let remove_count = names.len() - self.config.max_quarantine;
        let mut pruned = Vec::with_capacity(remove_count);
        for name in names.iter().take(remove_count) {
            let path = self.quarantine_dir().join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    I18nPluralRuleDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(path.display().to_string());
            }
        }
        pruned.sort();
        Ok(pruned)
    }
}

// ============================================================================
// Top-level Apply, Diff & Codec Functions
// ============================================================================

pub fn apply_i18n_plural_rule_delta_patch_to_baseline(
    base: &I18nPluralRuleBaselineSnapshot,
    patch: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &I18nPluralRuleDeltaApprovalOptions::default())
}

pub fn apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
    base: &I18nPluralRuleBaselineSnapshot,
    patch: &I18nPluralRuleDeltaPatchSnapshot,
    options: &I18nPluralRuleDeltaApprovalOptions,
) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_i18n_plural_rule_delta_patch_snapshots(
    from: &I18nPluralRuleDeltaPatchSnapshot,
    to: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<I18nPluralRuleDeltaPatchDiff, I18nPluralRuleDeltaPatchStoreError> {
    let mut entries = Vec::new();

    if from.base_locale_delta != to.base_locale_delta {
        let from_summary = from
            .base_locale_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after));
        let to_summary = to
            .base_locale_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after));
        let kind = match (&from_summary, &to_summary) {
            (None, Some(_)) => I18nPluralRuleDeltaPatchDiffKind::Added,
            (Some(_), None) => I18nPluralRuleDeltaPatchDiffKind::Removed,
            _ => I18nPluralRuleDeltaPatchDiffKind::Modified,
        };
        entries.push(I18nPluralRuleDeltaPatchDiffEntry {
            scope: String::from("base_locale_delta"),
            key: String::from("base_locale"),
            kind,
            from_summary,
            to_summary,
        });
    }

    let mut all_prefixes = BTreeSet::new();
    for k in from.protected_prefix_deltas.keys() {
        all_prefixes.insert(k.clone());
    }
    for k in to.protected_prefix_deltas.keys() {
        all_prefixes.insert(k.clone());
    }
    for key in all_prefixes {
        match (
            from.protected_prefix_deltas.get(&key),
            to.protected_prefix_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("protected_prefix_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("protected_prefix_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("protected_prefix_delta"),
                    key,
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_locales = BTreeSet::new();
    for k in from.locale_rule_deltas.keys() {
        all_locales.insert(k.clone());
    }
    for k in to.locale_rule_deltas.keys() {
        all_locales.insert(k.clone());
    }
    for key in all_locales {
        match (
            from.locale_rule_deltas.get(&key),
            to.locale_rule_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("locale_rule_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("locale_rule_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("locale_rule_delta"),
                    key,
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_contracts = BTreeSet::new();
    for k in from.placeholder_contract_deltas.keys() {
        all_contracts.insert(k.clone());
    }
    for k in to.placeholder_contract_deltas.keys() {
        all_contracts.insert(k.clone());
    }
    for key in all_contracts {
        match (
            from.placeholder_contract_deltas.get(&key),
            to.placeholder_contract_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("placeholder_contract_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("placeholder_contract_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("placeholder_contract_delta"),
                    key,
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_meta = BTreeSet::new();
    for k in from.metadata_deltas.keys() {
        all_meta.insert(k.clone());
    }
    for k in to.metadata_deltas.keys() {
        all_meta.insert(k.clone());
    }
    for key in all_meta {
        match (from.metadata_deltas.get(&key), to.metadata_deltas.get(&key)) {
            (None, Some(after)) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("metadata_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                scope: String::from("metadata_delta"),
                key,
                kind: I18nPluralRuleDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(I18nPluralRuleDeltaPatchDiffEntry {
                    scope: String::from("metadata_delta"),
                    key,
                    kind: I18nPluralRuleDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    #[derive(Serialize)]
    struct DiffHashView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [I18nPluralRuleDeltaPatchDiffEntry],
    }
    let view = DiffHashView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        I18nPluralRuleDeltaPatchStoreError::RonCodec {
            context: String::from("diff_i18n_plural_rule_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(I18nPluralRuleDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

pub fn to_canonical_i18n_plural_rule_delta_patch_ron(
    snapshot: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_plural_rule_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_plural_rule_delta_patch_ron_into(
    snapshot: &I18nPluralRuleDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::RonCodec {
                context: String::from("I18nPluralRuleDeltaPatchSnapshot::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_i18n_plural_rule_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    validate_ron_safety(input, context)?;
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let doc: I18nPluralRuleDeltaPatchSnapshot = ron::Options::default()
        .from_str(&normalized)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_i18n_plural_rule_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nPluralRuleDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_i18n_plural_rule_delta_patch_ron_str(text, context)
}

pub fn to_canonical_i18n_plural_rule_delta_patch_json(
    snapshot: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_plural_rule_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_i18n_plural_rule_delta_patch_json_into(
    snapshot: &I18nPluralRuleDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"sequence\": {},", snapshot.sequence);
    out.push_str("  \"workspace_id\": ");
    write_json_string(out, &snapshot.workspace_id);
    out.push_str(",\n");
    out.push_str("  \"base_locale\": ");
    write_json_string(out, &snapshot.base_locale);
    out.push_str(",\n");
    out.push_str("  \"protected_key_prefixes\": ");
    write_string_set_json(out, &snapshot.protected_key_prefixes, 2);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"base_revision\": {},", snapshot.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snapshot.target_revision);
    out.push_str("  \"base_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"target_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"prev_audit_hash\": ");
    write_opt_json_string(out, snapshot.prev_audit_hash.as_deref());
    out.push_str(",\n");
    out.push_str("  \"author\": ");
    write_json_string(out, &snapshot.author);
    out.push_str(",\n");
    out.push_str("  \"reason\": ");
    write_json_string(out, &snapshot.reason);
    out.push_str(",\n");
    out.push_str("  \"base_locale_delta\": ");
    match &snapshot.base_locale_delta {
        Some(d) => write_base_locale_delta_json(out, d, 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"protected_prefix_deltas\": ");
    write_protected_prefix_deltas_json(out, &snapshot.protected_prefix_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"locale_rule_deltas\": ");
    write_locale_rule_deltas_json(out, &snapshot.locale_rule_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"placeholder_contract_deltas\": ");
    write_contract_deltas_json(out, &snapshot.placeholder_contract_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"metadata_deltas\": ");
    write_metadata_deltas_json(out, &snapshot.metadata_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"approval_notes\": ");
    write_string_map_json(out, &snapshot.approval_notes, 2);
    out.push_str(",\n");
    out.push_str("  \"stats\": ");
    write_stats_json(out, &snapshot.stats, 2);
    out.push_str(",\n");
    out.push_str("  \"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit, 2);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"audit_hash\": ");
    write_json_string(out, &snapshot.audit_hash);
    out.push_str("\n}\n");
    Ok(())
}

pub fn parse_i18n_plural_rule_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_i18n_plural_rule_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nPluralRuleDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_i18n_plural_rule_delta_patch_json_str(text, context)
}

// ============================================================================
// Public Validators
// ============================================================================

pub fn validate_i18n_plural_rule_delta_patch_id(
    patch_id: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "length {} must be within {I18N_PLURAL_RULE_DELTA_PATCH_MIN_ID_LEN}..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_ID_LEN}",
                bytes.len()
            ),
        });
    }
    if patch_id.contains("..")
        || patch_id.contains('/')
        || patch_id.contains('\\')
        || patch_id.contains('\0')
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must not contain path separators or '..'"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must start with lowercase ASCII alphanumeric"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("allowed characters are [a-z0-9._-]"),
        });
    }
    Ok(())
}

pub fn validate_i18n_plural_rule_approval_token(
    token: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if token.len() < I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: format!(
                "approval token must be {I18N_PLURAL_RULE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
            ),
        });
    }
    Ok(())
}

pub fn validate_i18n_plural_locale_tag(
    raw: &str,
) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "locale",
            reason: format!(
                "locale {raw:?} length must be within 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_LOCALE_LEN}"
            ),
        });
    }
    let normalized_sep = trimmed.replace('_', "-");
    let parts: Vec<&str> = normalized_sep.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "locale",
            reason: format!("locale {raw:?} must contain 1..=4 hyphen-separated subtags"),
        });
    }
    let lang = parts[0];
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "locale",
            reason: format!("primary language subtag in {raw:?} must be 2..=3 ASCII letters"),
        });
    }
    let mut out = String::with_capacity(normalized_sep.len());
    out.push_str(&lang.to_ascii_lowercase());
    for subtag in &parts[1..] {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field: "locale",
                reason: format!("invalid subtag {subtag:?} in locale {raw:?}"),
            });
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

pub fn validate_i18n_plural_placeholder_name(
    name: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if name.is_empty() || name.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "placeholder_name",
            reason: format!(
                "length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_PLACEHOLDER_NAME_LEN}, got {}",
                name.len()
            ),
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "placeholder_name",
            reason: format!("placeholder {name:?} must start with an ASCII lowercase letter"),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "placeholder_name",
            reason: format!(
                "placeholder {name:?} must contain only ASCII lowercase letters, digits, or '_'"
            ),
        });
    }
    Ok(())
}

pub fn validate_i18n_plural_contract_key(
    key: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if key.is_empty() || key.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "message_key",
            reason: format!(
                "length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN}, got {}",
                key.len()
            ),
        });
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "message_key",
            reason: format!(
                "message_key {key:?} must not start/end with '.' or contain empty segments"
            ),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "message_key",
            reason: format!(
                "message_key {key:?} must contain only ASCII lowercase letters, digits, '.', '_', or '-'"
            ),
        });
    }
    Ok(())
}

pub fn validate_i18n_plural_protected_prefix(
    prefix: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if prefix.is_empty() || prefix.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "protected_key_prefix",
            reason: format!(
                "length must be in 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_KEY_LEN}, got {}",
                prefix.len()
            ),
        });
    }
    if prefix.starts_with('.') || prefix.contains("..") {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "protected_key_prefix",
            reason: String::from("must not start with '.' or contain '..'"),
        });
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "protected_key_prefix",
            reason: String::from(
                "must contain only ASCII lowercase letters, digits, '.', '_', or '-'",
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn is_key_matching_prefixes(key: &str, prefixes: &BTreeSet<String>) -> bool {
    prefixes
        .iter()
        .any(|prefix| key.starts_with(prefix.as_str()))
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if workspace_id.is_empty()
        || workspace_id.len() > I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: format!(
                "length {} must be within 1..={I18N_PLURAL_RULE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}",
                workspace_id.len()
            ),
        });
    }
    if workspace_id.starts_with('.')
        || workspace_id.ends_with('.')
        || workspace_id.contains("..")
        || workspace_id.contains('/')
        || workspace_id.contains('\\')
        || workspace_id.contains('\0')
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("must not start/end with '.', contain '..', or path separators"),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("allowed characters are ASCII alphanumeric, '.', '_', '-', ':'"),
        });
    }
    Ok(())
}

fn summary_from_snapshot(
    doc: &I18nPluralRuleDeltaPatchSnapshot,
) -> I18nPluralRuleDeltaPatchSummary {
    I18nPluralRuleDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        base_locale: doc.base_locale.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
        audit_hash: doc.audit_hash.clone(),
    }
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

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if value.is_empty() {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > max_len {
        return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not have leading/trailing whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_optional_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if value.len() > max_len {
        return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("tag {tag:?} contains unsupported character"),
            });
        }
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(I18nPluralRuleDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map key {key:?}"),
            });
        }
        if value.len() > MAX_KV_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(I18nPluralRuleDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(I18nPluralRuleDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_ron_safety(
    input: &str,
    context: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nPluralRuleDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => I18nPluralRuleDeltaPatchStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => I18nPluralRuleDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_PLURAL_RULE_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("remove_stale_tmp", &path, &err)
        })?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, I18nPluralRuleDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let suffix = format!(".{I18N_PLURAL_RULE_DELTA_PATCH_FILE_EXTENSION}");
    let mut sequences = BTreeSet::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&suffix))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            sequences.insert(seq);
        }
    }
    Ok(sequences.into_iter().collect())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, I18nPluralRuleDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".i18n-plural-rule-delta-")
        .suffix(I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        I18nPluralRuleDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        I18nPluralRuleDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    I18nPluralRuleDeltaPatchStoreError::io("sync_target_file", target, &err)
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
                return Err(I18nPluralRuleDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(I18nPluralRuleDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| I18nPluralRuleDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: I18nPluralRuleDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nPluralRuleDeltaPatchStoreError>,
{
    if fault == I18nPluralRuleDeltaPatchFaultInjection::FailBeforeWrite {
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before temp write"),
        });
    }

    let parent = target
        .parent()
        .ok_or_else(|| I18nPluralRuleDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == I18nPluralRuleDeltaPatchFaultInjection::FailAfterTempSync {
        drop(temp);
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure after temp sync before atomic replace"),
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
            return Err(I18nPluralRuleDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == I18nPluralRuleDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(I18nPluralRuleDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == I18nPluralRuleDeltaPatchFaultInjection::FailDuringBackupSwap {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during backup swap; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    if fault == I18nPluralRuleDeltaPatchFaultInjection::FailReadbackVerify {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected readback verification failure; rolled back"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| I18nPluralRuleDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nPluralRuleDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            I18nPluralRuleDeltaPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

// ============================================================================
// Deterministic JSON Writer (Zero External Dependencies)
// ============================================================================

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
            '\u{0c}' => out.push_str("\\f"),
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

fn write_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn write_opt_json_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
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
    let total = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_base_locale_delta_json(
    out: &mut String,
    delta: &I18nPluralBaseLocaleDelta,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"before\": ");
    write_json_string(out, &delta.before);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"after\": ");
    write_json_string(out, &delta.after);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_protected_prefix_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, I18nPluralProtectedPrefixDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, delta)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"prefix\": ");
        write_json_string(out, &delta.prefix);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, delta.kind.as_str());
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_plural_rule_set_json(out: &mut String, rule: &I18nLocalePluralRuleSet, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"locale\": ");
    write_json_string(out, &rule.locale);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"branches\": ");
    if rule.branches.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let b_total = rule.branches.len();
        for (bi, branch) in rule.branches.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"category\": ");
            write_json_string(out, branch.category.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"clauses\": ");
            if branch.clauses.is_empty() {
                out.push_str("[]\n");
            } else {
                out.push_str("[\n");
                let c_total = branch.clauses.len();
                for (ci, clause) in branch.clauses.iter().enumerate() {
                    write_indent(out, indent + 8);
                    out.push_str("{\n");
                    write_indent(out, indent + 10);
                    out.push_str("\"conditions\": [\n");
                    let cond_total = clause.conditions.len();
                    for (ki, cond) in clause.conditions.iter().enumerate() {
                        write_indent(out, indent + 12);
                        out.push_str("{\n");
                        write_indent(out, indent + 14);
                        out.push_str("\"divisor\": ");
                        write_opt_json_u64(out, cond.divisor);
                        out.push_str(",\n");
                        write_indent(out, indent + 14);
                        out.push_str("\"ranges\": [\n");
                        let r_total = cond.ranges.len();
                        for (ri, r) in cond.ranges.iter().enumerate() {
                            write_indent(out, indent + 16);
                            let _ = write!(out, "{{\"min\": {}, \"max\": {}}}", r.min, r.max);
                            if ri + 1 < r_total {
                                out.push(',');
                            }
                            out.push('\n');
                        }
                        write_indent(out, indent + 14);
                        out.push_str("],\n");
                        write_indent(out, indent + 14);
                        let _ = writeln!(out, "\"negated\": {}", cond.negated);
                        write_indent(out, indent + 12);
                        out.push('}');
                        if ki + 1 < cond_total {
                            out.push(',');
                        }
                        out.push('\n');
                    }
                    write_indent(out, indent + 10);
                    out.push_str("]\n");
                    write_indent(out, indent + 8);
                    out.push('}');
                    if ci + 1 < c_total {
                        out.push(',');
                    }
                    out.push('\n');
                }
                write_indent(out, indent + 6);
                out.push_str("]\n");
            }
            write_indent(out, indent + 4);
            out.push('}');
            if bi + 1 < b_total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"protected\": {},", rule.protected);
    write_indent(out, indent + 2);
    out.push_str("\"custom_overrides\": ");
    write_string_map_json(out, &rule.custom_overrides, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"notes\": ");
    write_opt_json_string(out, rule.notes.as_deref());
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_locale_rule_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, I18nLocalePluralRuleDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, delta)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"locale\": ");
        write_json_string(out, &delta.locale);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, delta.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &delta.before {
            Some(r) => write_plural_rule_set_json(out, r, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &delta.after {
            Some(r) => write_plural_rule_set_json(out, r, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_contract_json(out: &mut String, contract: &I18nPluralPlaceholderContract, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"message_key\": ");
    write_json_string(out, &contract.message_key);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"slots\": ");
    if contract.slots.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let total = contract.slots.len();
        for (idx, (k, slot)) in contract.slots.iter().enumerate() {
            write_indent(out, indent + 4);
            write_json_string(out, k);
            out.push_str(": {\n");
            write_indent(out, indent + 6);
            out.push_str("\"name\": ");
            write_json_string(out, &slot.name);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"value_type\": ");
            write_json_string(out, slot.value_type.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            let _ = writeln!(out, "\"required\": {},", slot.required);
            write_indent(out, indent + 6);
            let _ = writeln!(out, "\"plural_driver\": {},", slot.plural_driver);
            write_indent(out, indent + 6);
            out.push_str("\"format_hint\": ");
            write_opt_json_string(out, slot.format_hint.as_deref());
            out.push('\n');
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"plural_required\": {},", contract.plural_required);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"allow_extra_placeholders\": {},",
        contract.allow_extra_placeholders
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"protected\": {},", contract.protected);
    write_indent(out, indent + 2);
    out.push_str("\"custom_overrides\": ");
    write_string_map_json(out, &contract.custom_overrides, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &contract.tags, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_contract_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, I18nPluralPlaceholderContractDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, delta)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"message_key\": ");
        write_json_string(out, &delta.message_key);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, delta.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &delta.before {
            Some(c) => write_contract_json(out, c, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &delta.after {
            Some(c) => write_contract_json(out, c, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_metadata_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, I18nPluralMetadataDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, delta)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"key\": ");
        write_json_string(out, &delta.key);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, delta.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        write_opt_json_string(out, delta.before.as_deref());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        write_opt_json_string(out, delta.after.as_deref());
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &I18nPluralRuleDeltaPatchStats, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"base_locale_changed\": {},",
        stats.base_locale_changed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locales_added\": {},", stats.locales_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locales_updated\": {},", stats.locales_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locales_removed\": {},", stats.locales_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"contracts_added\": {},", stats.contracts_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"contracts_updated\": {},", stats.contracts_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"contracts_removed\": {},", stats.contracts_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_prefixes_added\": {},",
        stats.protected_prefixes_added
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_prefixes_removed\": {},",
        stats.protected_prefixes_removed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"metadata_changes\": {},", stats.metadata_changes);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_changes\": {}", stats.total_changes);
    write_indent(out, indent);
    out.push('}');
}

fn write_preflight_audit_json(
    out: &mut String,
    audit: &I18nPluralRuleDeltaPreflightAudit,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let total = audit.findings.len();
        for (idx, item) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &item.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"severity\": ");
            write_json_string(out, item.severity.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"target\": ");
            write_json_string(out, &item.target);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"message\": ");
            write_json_string(out, &item.message);
            out.push('\n');
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

// ============================================================================
// Strict Deterministic JSON Parser
// ============================================================================

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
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

    fn err(&self, message: impl Into<String>) -> I18nPluralRuleDeltaPatchStoreError {
        I18nPluralRuleDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(I18nPluralRuleDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_unsigned_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are not allowed in deterministic JSON"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        slice
            .parse::<u64>()
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' to start JSON string"));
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
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON \\u escape"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code_unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(self.err("unpaired low surrogate in JSON \\u escape"));
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code_unit)) else {
                                return Err(self.err("invalid Unicode scalar in JSON \\u escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid JSON escape byte 0x{esc:02x}"))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nPluralRuleDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        let text = std::str::from_utf8(slice)
            .map_err(|_| self.err("non-UTF-8 hex digits in \\uXXXX escape"))?;
        let parsed = u16::from_str_radix(text, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(parsed)
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(I18nPluralRuleDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nPluralRuleDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(I18nPluralRuleDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> I18nPluralRuleDeltaPatchStoreError {
    I18nPluralRuleDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nPluralRuleDeltaPatchStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), I18nPluralRuleDeltaPatchStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, I18nPluralRuleDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::U64(v)) => Ok(*v),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<u64>, I18nPluralRuleDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::U64(v)) => Ok(Some(*v)),
        Some(_) => Err(json_err(context, format!("expected u64 or null for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, I18nPluralRuleDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_usize(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<usize, I18nPluralRuleDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    usize::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows usize")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, I18nPluralRuleDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Bool(v)) => Ok(*v),
        Some(_) => Err(json_err(context, format!("expected boolean for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, I18nPluralRuleDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, I18nPluralRuleDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(json_err(
            context,
            format!("expected string or null for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, I18nPluralRuleDeltaPatchStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, format!("expected array for {field}")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(
                context,
                format!("expected string element in {field}"),
            ));
        };
        if !out.insert(s.clone()) {
            return Err(json_err(
                context,
                format!("duplicate element {s:?} in {field}"),
            ));
        }
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, I18nPluralRuleDeltaPatchStoreError> {
    let obj = expect_object(value, context, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::String(s) = v else {
            return Err(json_err(
                context,
                format!("expected string value for {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn decode_plural_rule_set(
    value: &JsonValue,
    context: &str,
) -> Result<I18nLocalePluralRuleSet, I18nPluralRuleDeltaPatchStoreError> {
    let obj = expect_object(value, context, "I18nLocalePluralRuleSet")?;
    reject_unknown_keys(
        obj,
        &[
            "locale",
            "branches",
            "protected",
            "custom_overrides",
            "notes",
        ],
        context,
        "I18nLocalePluralRuleSet",
    )?;
    let branches_val = obj
        .get("branches")
        .ok_or_else(|| json_err(context, "missing required field branches"))?;
    let JsonValue::Array(raw_branches) = branches_val else {
        return Err(json_err(context, "expected array for branches"));
    };
    let mut branches = Vec::with_capacity(raw_branches.len());
    for b_val in raw_branches {
        let b_obj = expect_object(b_val, context, "I18nPluralRuleBranch")?;
        reject_unknown_keys(
            b_obj,
            &["category", "clauses"],
            context,
            "I18nPluralRuleBranch",
        )?;
        let cat_str = expect_string(b_obj, "category", context)?;
        let category = I18nPluralCategory::from_exact_str(&cat_str)
            .ok_or_else(|| json_err(context, format!("invalid plural category {cat_str:?}")))?;
        let clauses_val = b_obj
            .get("clauses")
            .ok_or_else(|| json_err(context, "missing required field clauses"))?;
        let JsonValue::Array(raw_clauses) = clauses_val else {
            return Err(json_err(context, "expected array for clauses"));
        };
        let mut clauses = Vec::with_capacity(raw_clauses.len());
        for c_val in raw_clauses {
            let c_obj = expect_object(c_val, context, "I18nPluralPredicateClause")?;
            reject_unknown_keys(c_obj, &["conditions"], context, "I18nPluralPredicateClause")?;
            let conds_val = c_obj
                .get("conditions")
                .ok_or_else(|| json_err(context, "missing required field conditions"))?;
            let JsonValue::Array(raw_conds) = conds_val else {
                return Err(json_err(context, "expected array for conditions"));
            };
            let mut conditions = Vec::with_capacity(raw_conds.len());
            for cond_val in raw_conds {
                let cond_obj = expect_object(cond_val, context, "I18nPluralModuloCondition")?;
                reject_unknown_keys(
                    cond_obj,
                    &["divisor", "ranges", "negated"],
                    context,
                    "I18nPluralModuloCondition",
                )?;
                let ranges_val = cond_obj
                    .get("ranges")
                    .ok_or_else(|| json_err(context, "missing required field ranges"))?;
                let JsonValue::Array(raw_ranges) = ranges_val else {
                    return Err(json_err(context, "expected array for ranges"));
                };
                let mut ranges = Vec::with_capacity(raw_ranges.len());
                for r_val in raw_ranges {
                    let r_obj = expect_object(r_val, context, "I18nPluralIntRange")?;
                    reject_unknown_keys(r_obj, &["min", "max"], context, "I18nPluralIntRange")?;
                    ranges.push(I18nPluralIntRange {
                        min: expect_u64(r_obj, "min", context)?,
                        max: expect_u64(r_obj, "max", context)?,
                    });
                }
                conditions.push(I18nPluralModuloCondition {
                    divisor: expect_optional_u64(cond_obj, "divisor", context)?,
                    ranges,
                    negated: expect_bool(cond_obj, "negated", context)?,
                });
            }
            clauses.push(I18nPluralPredicateClause { conditions });
        }
        branches.push(I18nPluralRuleBranch { category, clauses });
    }
    let overrides_val = obj
        .get("custom_overrides")
        .ok_or_else(|| json_err(context, "missing required field custom_overrides"))?;
    Ok(I18nLocalePluralRuleSet {
        locale: expect_string(obj, "locale", context)?,
        branches,
        protected: expect_bool(obj, "protected", context)?,
        custom_overrides: decode_string_map(overrides_val, context, "custom_overrides")?,
        notes: expect_optional_string(obj, "notes", context)?,
    })
}

fn decode_contract(
    value: &JsonValue,
    context: &str,
) -> Result<I18nPluralPlaceholderContract, I18nPluralRuleDeltaPatchStoreError> {
    let obj = expect_object(value, context, "I18nPluralPlaceholderContract")?;
    reject_unknown_keys(
        obj,
        &[
            "message_key",
            "slots",
            "plural_required",
            "allow_extra_placeholders",
            "protected",
            "custom_overrides",
            "tags",
        ],
        context,
        "I18nPluralPlaceholderContract",
    )?;
    let slots_val = obj
        .get("slots")
        .ok_or_else(|| json_err(context, "missing required field slots"))?;
    let slots_obj = expect_object(slots_val, context, "slots")?;
    let mut slots = BTreeMap::new();
    for (k, v) in slots_obj {
        let s_obj = expect_object(v, context, "I18nPluralPlaceholderSlotSpec")?;
        reject_unknown_keys(
            s_obj,
            &[
                "name",
                "value_type",
                "required",
                "plural_driver",
                "format_hint",
            ],
            context,
            "I18nPluralPlaceholderSlotSpec",
        )?;
        let vt_str = expect_string(s_obj, "value_type", context)?;
        let value_type = I18nPluralPlaceholderValueType::from_exact_str(&vt_str)
            .ok_or_else(|| json_err(context, format!("invalid value_type {vt_str:?}")))?;
        slots.insert(
            k.clone(),
            I18nPluralPlaceholderSlotSpec {
                name: expect_string(s_obj, "name", context)?,
                value_type,
                required: expect_bool(s_obj, "required", context)?,
                plural_driver: expect_bool(s_obj, "plural_driver", context)?,
                format_hint: expect_optional_string(s_obj, "format_hint", context)?,
            },
        );
    }
    let overrides_val = obj
        .get("custom_overrides")
        .ok_or_else(|| json_err(context, "missing required field custom_overrides"))?;
    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    Ok(I18nPluralPlaceholderContract {
        message_key: expect_string(obj, "message_key", context)?,
        slots,
        plural_required: expect_bool(obj, "plural_required", context)?,
        allow_extra_placeholders: expect_bool(obj, "allow_extra_placeholders", context)?,
        protected: expect_bool(obj, "protected", context)?,
        custom_overrides: decode_string_map(overrides_val, context, "custom_overrides")?,
        tags: decode_string_set(tags_val, context, "tags")?,
    })
}

fn decode_snapshot_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStoreError> {
    let map = expect_object(value, context, "I18nPluralRuleDeltaPatchSnapshot")?;
    reject_unknown_keys(
        map,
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
        context,
        "I18nPluralRuleDeltaPatchSnapshot",
    )?;

    let pkp_val = map
        .get("protected_key_prefixes")
        .ok_or_else(|| json_err(context, "missing required field protected_key_prefixes"))?;
    let protected_key_prefixes = decode_string_set(pkp_val, context, "protected_key_prefixes")?;

    let base_locale_delta = match map.get("base_locale_delta") {
        Some(JsonValue::Null) => None,
        Some(v) => {
            let obj = expect_object(v, context, "I18nPluralBaseLocaleDelta")?;
            reject_unknown_keys(
                obj,
                &["before", "after"],
                context,
                "I18nPluralBaseLocaleDelta",
            )?;
            Some(I18nPluralBaseLocaleDelta {
                before: expect_string(obj, "before", context)?,
                after: expect_string(obj, "after", context)?,
            })
        }
        None => {
            return Err(json_err(
                context,
                "missing required field base_locale_delta",
            ));
        }
    };

    let ppd_val = map
        .get("protected_prefix_deltas")
        .ok_or_else(|| json_err(context, "missing required field protected_prefix_deltas"))?;
    let ppd_obj = expect_object(ppd_val, context, "protected_prefix_deltas")?;
    let mut protected_prefix_deltas = BTreeMap::new();
    for (k, v) in ppd_obj {
        let obj = expect_object(v, context, "I18nPluralProtectedPrefixDelta")?;
        reject_unknown_keys(
            obj,
            &["prefix", "kind"],
            context,
            "I18nPluralProtectedPrefixDelta",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = I18nPluralProtectedPrefixOpKind::from_exact_str(&kind_str).ok_or_else(|| {
            json_err(
                context,
                format!("invalid protected prefix op kind {kind_str:?}"),
            )
        })?;
        protected_prefix_deltas.insert(
            k.clone(),
            I18nPluralProtectedPrefixDelta {
                prefix: expect_string(obj, "prefix", context)?,
                kind,
            },
        );
    }

    let lrd_val = map
        .get("locale_rule_deltas")
        .ok_or_else(|| json_err(context, "missing required field locale_rule_deltas"))?;
    let lrd_obj = expect_object(lrd_val, context, "locale_rule_deltas")?;
    let mut locale_rule_deltas = BTreeMap::new();
    for (k, v) in lrd_obj {
        let obj = expect_object(v, context, "I18nLocalePluralRuleDelta")?;
        reject_unknown_keys(
            obj,
            &["locale", "kind", "before", "after"],
            context,
            "I18nLocalePluralRuleDelta",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = I18nPluralRuleDeltaOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("invalid delta op kind {kind_str:?}")))?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_plural_rule_set(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_plural_rule_set(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        locale_rule_deltas.insert(
            k.clone(),
            I18nLocalePluralRuleDelta {
                locale: expect_string(obj, "locale", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let pcd_val = map.get("placeholder_contract_deltas").ok_or_else(|| {
        json_err(
            context,
            "missing required field placeholder_contract_deltas",
        )
    })?;
    let pcd_obj = expect_object(pcd_val, context, "placeholder_contract_deltas")?;
    let mut placeholder_contract_deltas = BTreeMap::new();
    for (k, v) in pcd_obj {
        let obj = expect_object(v, context, "I18nPluralPlaceholderContractDelta")?;
        reject_unknown_keys(
            obj,
            &["message_key", "kind", "before", "after"],
            context,
            "I18nPluralPlaceholderContractDelta",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = I18nPluralRuleDeltaOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("invalid delta op kind {kind_str:?}")))?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_contract(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_contract(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        placeholder_contract_deltas.insert(
            k.clone(),
            I18nPluralPlaceholderContractDelta {
                message_key: expect_string(obj, "message_key", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let md_val = map
        .get("metadata_deltas")
        .ok_or_else(|| json_err(context, "missing required field metadata_deltas"))?;
    let md_obj = expect_object(md_val, context, "metadata_deltas")?;
    let mut metadata_deltas = BTreeMap::new();
    for (k, v) in md_obj {
        let obj = expect_object(v, context, "I18nPluralMetadataDelta")?;
        reject_unknown_keys(
            obj,
            &["key", "kind", "before", "after"],
            context,
            "I18nPluralMetadataDelta",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = I18nPluralRuleDeltaOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("invalid delta op kind {kind_str:?}")))?;
        metadata_deltas.insert(
            k.clone(),
            I18nPluralMetadataDelta {
                key: expect_string(obj, "key", context)?,
                kind,
                before: expect_optional_string(obj, "before", context)?,
                after: expect_optional_string(obj, "after", context)?,
            },
        );
    }

    let notes_val = map
        .get("approval_notes")
        .ok_or_else(|| json_err(context, "missing required field approval_notes"))?;
    let approval_notes = decode_string_map(notes_val, context, "approval_notes")?;

    let stats_val = map
        .get("stats")
        .ok_or_else(|| json_err(context, "missing required field stats"))?;
    let stats_obj = expect_object(stats_val, context, "stats")?;
    reject_unknown_keys(
        stats_obj,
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
        context,
        "I18nPluralRuleDeltaPatchStats",
    )?;
    let stats = I18nPluralRuleDeltaPatchStats {
        base_locale_changed: expect_bool(stats_obj, "base_locale_changed", context)?,
        locales_added: expect_usize(stats_obj, "locales_added", context)?,
        locales_updated: expect_usize(stats_obj, "locales_updated", context)?,
        locales_removed: expect_usize(stats_obj, "locales_removed", context)?,
        contracts_added: expect_usize(stats_obj, "contracts_added", context)?,
        contracts_updated: expect_usize(stats_obj, "contracts_updated", context)?,
        contracts_removed: expect_usize(stats_obj, "contracts_removed", context)?,
        protected_prefixes_added: expect_usize(stats_obj, "protected_prefixes_added", context)?,
        protected_prefixes_removed: expect_usize(stats_obj, "protected_prefixes_removed", context)?,
        metadata_changes: expect_usize(stats_obj, "metadata_changes", context)?,
        total_changes: expect_usize(stats_obj, "total_changes", context)?,
    };

    let audit_val = map
        .get("preflight_audit")
        .ok_or_else(|| json_err(context, "missing required field preflight_audit"))?;
    let audit_obj = expect_object(audit_val, context, "preflight_audit")?;
    reject_unknown_keys(
        audit_obj,
        &["verdict", "findings"],
        context,
        "I18nPluralRuleDeltaPreflightAudit",
    )?;
    let verdict_str = expect_string(audit_obj, "verdict", context)?;
    let verdict = I18nPluralRuleDeltaPreflightVerdict::from_exact_str(&verdict_str)
        .ok_or_else(|| json_err(context, format!("invalid verdict {verdict_str:?}")))?;
    let findings_val = audit_obj
        .get("findings")
        .ok_or_else(|| json_err(context, "missing required field findings"))?;
    let JsonValue::Array(raw_findings) = findings_val else {
        return Err(json_err(context, "expected array for findings"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = expect_object(item, context, "I18nPluralRuleDeltaAuditFinding")?;
        reject_unknown_keys(
            f_obj,
            &["code", "severity", "target", "message"],
            context,
            "I18nPluralRuleDeltaAuditFinding",
        )?;
        let sev_str = expect_string(f_obj, "severity", context)?;
        let severity = I18nPluralRuleDeltaAuditSeverity::from_exact_str(&sev_str)
            .ok_or_else(|| json_err(context, format!("invalid severity {sev_str:?}")))?;
        findings.push(I18nPluralRuleDeltaAuditFinding {
            code: expect_string(f_obj, "code", context)?,
            severity,
            target: expect_string(f_obj, "target", context)?,
            message: expect_string(f_obj, "message", context)?,
        });
    }

    Ok(I18nPluralRuleDeltaPatchSnapshot {
        schema_version: expect_u32(map, "schema_version", context)?,
        patch_id: expect_string(map, "patch_id", context)?,
        sequence: expect_u64(map, "sequence", context)?,
        workspace_id: expect_string(map, "workspace_id", context)?,
        base_locale: expect_string(map, "base_locale", context)?,
        protected_key_prefixes,
        base_revision: expect_u64(map, "base_revision", context)?,
        target_revision: expect_u64(map, "target_revision", context)?,
        base_snapshot_blake3_hex: expect_string(map, "base_snapshot_blake3_hex", context)?,
        target_snapshot_blake3_hex: expect_string(map, "target_snapshot_blake3_hex", context)?,
        prev_audit_hash: expect_optional_string(map, "prev_audit_hash", context)?,
        author: expect_string(map, "author", context)?,
        reason: expect_string(map, "reason", context)?,
        base_locale_delta,
        protected_prefix_deltas,
        locale_rule_deltas,
        placeholder_contract_deltas,
        metadata_deltas,
        approval_notes,
        stats,
        preflight_audit: I18nPluralRuleDeltaPreflightAudit { verdict, findings },
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
        audit_hash: expect_string(map, "audit_hash", context)?,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn en_us_rule() -> I18nLocalePluralRuleSet {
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
            protected: true,
            custom_overrides: BTreeMap::from([(String::from("zero_label"), String::from("none"))]),
            notes: Some(String::from("English cardinal")),
        }
    }

    fn ru_ru_rule() -> I18nLocalePluralRuleSet {
        I18nLocalePluralRuleSet {
            locale: String::from("ru-RU"),
            branches: vec![
                I18nPluralRuleBranch::new(
                    I18nPluralCategory::One,
                    vec![I18nPluralPredicateClause::all_of(vec![
                        I18nPluralModuloCondition::mod_in(10, vec![I18nPluralIntRange::single(1)]),
                        I18nPluralModuloCondition::mod_not_in(
                            100,
                            vec![I18nPluralIntRange::single(11)],
                        ),
                    ])],
                ),
                I18nPluralRuleBranch::new(
                    I18nPluralCategory::Few,
                    vec![I18nPluralPredicateClause::all_of(vec![
                        I18nPluralModuloCondition::mod_in(
                            10,
                            vec![I18nPluralIntRange::inclusive(2, 4)],
                        ),
                        I18nPluralModuloCondition::mod_not_in(
                            100,
                            vec![I18nPluralIntRange::inclusive(12, 14)],
                        ),
                    ])],
                ),
                I18nPluralRuleBranch::other_fallback(),
            ],
            protected: false,
            custom_overrides: BTreeMap::new(),
            notes: Some(String::from("Russian cardinal")),
        }
    }

    fn make_contract(message_key: &str, protected: bool) -> I18nPluralPlaceholderContract {
        let mut slots = BTreeMap::new();
        slots.insert(
            String::from("count"),
            I18nPluralPlaceholderSlotSpec {
                name: String::from("count"),
                value_type: I18nPluralPlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: Some(String::from("uint")),
            },
        );
        I18nPluralPlaceholderContract {
            message_key: message_key.to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected,
            custom_overrides: BTreeMap::new(),
            tags: BTreeSet::from([String::from("hud")]),
        }
    }

    fn sample_baseline(revision: u64) -> I18nPluralRuleBaselineSnapshot {
        I18nPluralRuleBaselineSnapshot {
            workspace_id: String::from("ws.i18n_plural"),
            revision,
            base_locale: String::from("en-US"),
            protected_key_prefixes: BTreeSet::from([String::from("core.")]),
            plural_rules: BTreeMap::from([(String::from("en-US"), en_us_rule())]),
            placeholder_contracts: BTreeMap::from([
                (
                    String::from("core.hud.kills"),
                    make_contract("core.hud.kills", true),
                ),
                (
                    String::from("ui.bag.items"),
                    make_contract("ui.bag.items", false),
                ),
            ]),
            metadata: BTreeMap::from([(String::from("cldr"), String::from("46"))]),
        }
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_dual_layer_digest() {
        let base = sample_baseline(1);
        assert_eq!(en_us_rule().classify(1), I18nPluralCategory::One);
        assert_eq!(ru_ru_rule().classify(23), I18nPluralCategory::Few);
        assert_eq!(ru_ru_rule().classify(13), I18nPluralCategory::Other);

        let mut target = base.clone();
        target.revision = 2;
        target
            .plural_rules
            .insert(String::from("ru-RU"), ru_ru_rule());
        target
            .metadata
            .insert(String::from("channel"), String::from("beta"));

        let snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "plural-patch-001",
            1,
            "loc-bot",
            "add Russian plural rules",
            None,
            &base,
            &target,
            BTreeMap::from([(String::from("spec"), String::from("297"))]),
        )
        .expect("build patch");
        assert_eq!(snap.stats.locales_added, 1);
        assert_eq!(snap.stats.metadata_changes, 1);
        assert_eq!(snap.stats.total_changes, 2);
        assert_eq!(
            snap.preflight_audit.verdict,
            I18nPluralRuleDeltaPreflightVerdict::Approved
        );
        assert_eq!(snap.content_blake3_hex.len(), 64);
        assert_eq!(snap.audit_hash.len(), 64);
        assert_ne!(snap.content_blake3_hex, snap.audit_hash);

        let ron_a = snap.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty");
        snap.to_canonical_ron_into(&mut ron_buf).expect("ron into");
        assert_eq!(ron_a, ron_buf);
        let parsed_ron =
            parse_i18n_plural_rule_delta_patch_ron_str(&ron_a.replace('\n', "\r\n"), "crlf")
                .expect("parse crlf ron");
        assert_eq!(parsed_ron, snap);

        let json_a = snap.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty");
        snap.to_canonical_json_into(&mut json_buf)
            .expect("json into");
        assert_eq!(json_a, json_buf);
        let parsed_json =
            parse_i18n_plural_rule_delta_patch_json_str(&json_a, "json_rt").expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_tampering_and_protected_mutations_with_zero_side_effects() {
        let dir = TempDir::new().expect("tempdir");
        let store = I18nPluralRuleDeltaPatchStore::open(dir.path()).expect("open");

        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        target.protected_key_prefixes.remove("core.");
        target.placeholder_contracts.remove("core.hud.kills");

        let blocked = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "plural-patch-blocked",
            1,
            "operator",
            "remove protected prefix and core key",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build blocked patch");
        assert_eq!(
            blocked.preflight_audit.verdict,
            I18nPluralRuleDeltaPreflightVerdict::Blocked
        );

        // Saving without approval must fail with zero side effects (no active file written).
        let err = store
            .save_snapshot(&blocked)
            .expect_err("must reject unapproved protected save");
        assert!(matches!(
            err,
            I18nPluralRuleDeltaPatchStoreError::ApprovalRejected { .. }
        ));
        assert!(store.load_active().expect("active").is_none());

        // Saving with valid approval token succeeds.
        let ok_opts = I18nPluralRuleDeltaApprovalOptions::default()
            .with_approval_token("APPROVE-I18N-2026-001");
        let saved = store
            .save_snapshot_with_options(&blocked, &ok_opts)
            .expect("approved save");
        assert_eq!(saved.saved_sequence, 1);

        // Tampering content or audit hash is detected.
        let mut tampered = blocked.clone();
        tampered.reason = String::from("tampered reason");
        assert!(matches!(
            tampered.validate(),
            Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn fault_injection_recovery_and_audit_chain_verification() {
        let dir = TempDir::new().expect("tempdir");
        let store = I18nPluralRuleDeltaPatchStore::open_with_config(
            dir.path(),
            I18nPluralRuleDeltaPatchStoreConfig {
                max_history: 4,
                max_quarantine: 2,
                max_payload_bytes: I18N_PLURAL_RULE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            },
        )
        .expect("open");

        let b1 = sample_baseline(1);
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.plural_rules.insert(String::from("ru-RU"), ru_ru_rule());
        let mut b3 = b2.clone();
        b3.revision = 3;
        b3.metadata
            .insert(String::from("release"), String::from("v1"));

        let p1 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "plural-seq-1",
            1,
            "tester",
            "add ru-RU",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("p1");
        store.save_snapshot(&p1).expect("save p1");

        let p2 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "plural-seq-2",
            2,
            "tester",
            "add release meta",
            Some(p1.audit_hash.clone()),
            &b2,
            &b3,
            BTreeMap::new(),
        )
        .expect("p2");

        for fault in [
            I18nPluralRuleDeltaPatchFaultInjection::FailBeforeWrite,
            I18nPluralRuleDeltaPatchFaultInjection::FailAfterTempSync,
            I18nPluralRuleDeltaPatchFaultInjection::FailDuringBackupSwap,
            I18nPluralRuleDeltaPatchFaultInjection::FailReadbackVerify,
        ] {
            assert!(matches!(
                store.save_snapshot_with_fault(&p2, fault),
                Err(I18nPluralRuleDeltaPatchStoreError::RolledBack { .. })
            ));
            assert_eq!(store.load_active().expect("active").as_ref(), Some(&p1));
        }

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                I18nPluralRuleDeltaPatchFaultInjection::SimulateHalfWriteCrash
            ),
            Err(I18nPluralRuleDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        let safe = store.load_active_safe().expect("safe load");
        assert_eq!(safe.snapshot.as_ref(), Some(&p1));
        assert_eq!(
            safe.source,
            Some(I18nPluralRuleDeltaPatchRecoverySource::Backup)
        );
        assert_eq!(safe.recovery.quarantined_files.len(), 1);

        store.save_snapshot(&p2).expect("save p2");
        let chain = store.verify_audit_chain().expect("verify audit chain");
        assert_eq!(chain.verified_sequences, vec![1, 2]);
        assert_eq!(
            chain.head_audit_hash.as_deref(),
            Some(p2.audit_hash.as_str())
        );

        let replay = store
            .replay_history_onto_baseline(&b1, None, &I18nPluralRuleDeltaApprovalOptions::default())
            .expect("replay");
        assert_eq!(replay.applied_sequences, vec![1, 2]);
        assert_eq!(replay.resulting_snapshot, b3);
    }
}

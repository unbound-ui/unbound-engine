//! 本地化复数规则与占位符格式契约增量补丁与安全合并校验引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟/随机）的
//! 复数分类规则（CLDR 整数区间与取模条件）与具名占位符格式契约增量补丁系统：
//! - 双层域分离 BLAKE3 摘要（内层 `payload_digest_blake3` + 外层 `patch_digest_blake3`）与快照/报告摘要
//! - 增量规划、单步可逆回滚计划与并发补丁冲突检测
//! - 离线预检与安全门禁（基线漂移、摘要篡改、修订号冲突、缺失 `other` 兜底、占位符非法/类型失配、受保护基础区域与核心键前缀越权保护、幂等重放检测）
//! - 原子安全合并与单步可逆回滚（拒绝路径零副作用）
//! - 规范 LF RON 与严格确定性 JSON 双向编解码（含 `*_into(&mut String)` 缓冲复用，拒绝未知字段、重复键与浮点数）

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

pub const I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_I18N_PLURAL_RULE_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PLURAL_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_PLURAL_LOCALE_LEN: usize = 32;
pub const MAX_PLURAL_LOCALES: usize = 256;
pub const MAX_PLURAL_PREDICATES_PER_BRANCH: usize = 16;
pub const MAX_PLURAL_RANGES_PER_PREDICATE: usize = 32;
pub const MAX_PLACEHOLDER_CONTRACTS: usize = 4096;
pub const MAX_PLACEHOLDER_SLOTS_PER_CONTRACT: usize = 32;
pub const MAX_PLACEHOLDER_NAME_LEN: usize = 64;
pub const MAX_CONTRACT_KEY_LEN: usize = 160;
pub const MAX_PROTECTED_KEY_PREFIXES: usize = 128;
pub const MAX_PLURAL_APPROVAL_TOKEN_LEN: usize = 128;
pub const MAX_PLURAL_TAGS: usize = 32;
pub const MAX_PLURAL_TAG_LEN: usize = 64;
pub const MAX_PLURAL_METADATA_ENTRIES: usize = 32;
pub const MAX_PLURAL_METADATA_KEY_LEN: usize = 64;
pub const MAX_PLURAL_METADATA_VALUE_LEN: usize = 256;
pub const MAX_PLURAL_FORMAT_HINT_LEN: usize = 64;
pub const MAX_PLURAL_NOTES_LEN: usize = 256;

pub const I18N_PLURAL_RULE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-snapshot::v1";
pub const I18N_PLURAL_RULE_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-delta-payload::v1";
pub const I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-delta-patch::v1";
pub const I18N_PLURAL_RULE_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-delta-rollback::v1";
pub const I18N_PLURAL_RULE_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-delta-verification::v1";
pub const I18N_PLURAL_RULE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-delta-diagnostic::v1";
pub const I18N_PLURAL_RULE_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets::i18n-plural-rule-conflict-report::v1";

const MAX_JSON_NESTING_DEPTH: usize = 32;
const ROLLBACK_INTERNAL_APPROVAL_TOKEN: &str = "rollback-authorized-plan";

// ============================================================================
// Hex, BLAKE3 & Canonical RON Utilities
// ============================================================================

fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 64 {
        return Err(format!(
            "expected 64-char hex digest, got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex character byte 0x{b:02x}")),
    }
}

fn blake3_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0u8]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .new_line("\n")
        .indentor("  ")
        .depth_limit(64)
        .struct_names(false)
}

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), I18nPluralRuleDeltaError> {
    out.clear();
    let encoded = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        I18nPluralRuleDeltaError::SerializeRon {
            reason: err.to_string(),
        }
    })?;
    if encoded.len() > MAX_I18N_PLURAL_RULE_DELTA_BYTES {
        return Err(I18nPluralRuleDeltaError::InputTooLarge {
            actual_bytes: encoded.len(),
            max_bytes: MAX_I18N_PLURAL_RULE_DELTA_BYTES,
        });
    }
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn check_input_size(input: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if input.len() > MAX_I18N_PLURAL_RULE_DELTA_BYTES {
        return Err(I18nPluralRuleDeltaError::InputTooLarge {
            actual_bytes: input.len(),
            max_bytes: MAX_I18N_PLURAL_RULE_DELTA_BYTES,
        });
    }
    Ok(())
}

// ============================================================================
// Public Validators & Placeholder Template Parser
// ============================================================================

/// 校验工作区标识符。
pub fn validate_plural_workspace_id(workspace_id: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if workspace_id.is_empty() || workspace_id.len() > MAX_PLURAL_WORKSPACE_ID_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "workspace_id".to_owned(),
            reason: format!(
                "length must be in 1..={MAX_PLURAL_WORKSPACE_ID_LEN}, got {}",
                workspace_id.len()
            ),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "workspace_id".to_owned(),
            reason: "must contain only ASCII alphanumeric, '-', '_', '.', or '/'".to_owned(),
        });
    }
    Ok(())
}

/// 校验并规范化 BCP-47 区域标签（如 `en-us` -> `en-US`，`zh-hans-cn` -> `zh-Hans-CN`）。
pub fn validate_plural_locale_tag(raw: &str) -> Result<String, I18nPluralRuleDeltaError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PLURAL_LOCALE_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
            locale: raw.to_owned(),
            reason: format!(
                "length must be in 1..={MAX_PLURAL_LOCALE_LEN}, got {}",
                trimmed.len()
            ),
        });
    }
    let normalized_sep = trimmed.replace('_', "-");
    let parts: Vec<&str> = normalized_sep.split('-').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
            locale: raw.to_owned(),
            reason: "must contain 1 to 4 hyphen-separated subtags".to_owned(),
        });
    }
    let lang = parts[0];
    if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
            locale: raw.to_owned(),
            reason: "primary language subtag must be 2..=3 ASCII letters".to_owned(),
        });
    }
    let mut out = String::with_capacity(normalized_sep.len());
    out.push_str(&lang.to_ascii_lowercase());
    for subtag in &parts[1..] {
        if subtag.is_empty()
            || subtag.len() > 8
            || !subtag.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
                locale: raw.to_owned(),
                reason: format!("invalid subtag '{subtag}'"),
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

/// 校验具名占位符名称（ASCII 小写字母开头，仅含小写字母/数字/下划线）。
pub fn validate_placeholder_name(name: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if name.is_empty() || name.len() > MAX_PLACEHOLDER_NAME_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidPlaceholderName {
            name: name.to_owned(),
            reason: format!(
                "length must be in 1..={MAX_PLACEHOLDER_NAME_LEN}, got {}",
                name.len()
            ),
        });
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(I18nPluralRuleDeltaError::InvalidPlaceholderName {
            name: name.to_owned(),
            reason: "must start with an ASCII lowercase letter".to_owned(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(I18nPluralRuleDeltaError::InvalidPlaceholderName {
            name: name.to_owned(),
            reason: "must contain only ASCII lowercase letters, digits, or '_'".to_owned(),
        });
    }
    Ok(())
}

/// 校验本地化契约消息键（如 `ui.hud.kills`）。
pub fn validate_contract_message_key(key: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if key.is_empty() || key.len() > MAX_CONTRACT_KEY_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidContractKey {
            key: key.to_owned(),
            reason: format!(
                "length must be in 1..={MAX_CONTRACT_KEY_LEN}, got {}",
                key.len()
            ),
        });
    }
    if key.starts_with('.') || key.ends_with('.') || key.contains("..") {
        return Err(I18nPluralRuleDeltaError::InvalidContractKey {
            key: key.to_owned(),
            reason: "must not start/end with '.' or contain empty segments".to_owned(),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidContractKey {
            key: key.to_owned(),
            reason: "must contain only ASCII lowercase letters, digits, '.', '_', or '-'"
                .to_owned(),
        });
    }
    Ok(())
}

/// 校验受保护核心键前缀（如 `core.`、`ui.hud.`）。
pub fn validate_protected_key_prefix(prefix: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if prefix.is_empty() || prefix.len() > MAX_CONTRACT_KEY_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "protected_key_prefix".to_owned(),
            reason: format!(
                "length must be in 1..={MAX_CONTRACT_KEY_LEN}, got {}",
                prefix.len()
            ),
        });
    }
    if prefix.starts_with('.') || prefix.contains("..") {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "protected_key_prefix".to_owned(),
            reason: "must not start with '.' or contain '..'".to_owned(),
        });
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "protected_key_prefix".to_owned(),
            reason: "must contain only ASCII lowercase letters, digits, '.', '_', or '-'"
                .to_owned(),
        });
    }
    Ok(())
}

/// 校验受保护操作审批令牌。
pub fn validate_plural_approval_token(token: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if token.len() < 8 || token.len() > MAX_PLURAL_APPROVAL_TOKEN_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "approval_token".to_owned(),
            reason: format!(
                "length must be in 8..={MAX_PLURAL_APPROVAL_TOKEN_LEN}, got {}",
                token.len()
            ),
        });
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "approval_token".to_owned(),
            reason: "must contain only ASCII alphanumeric, '-', '_', ':', or '.'".to_owned(),
        });
    }
    Ok(())
}

/// 解析模板文本中的具名占位符（支持 `{var}` 与 `{count:int}`，以及 `{{`/`}}` 转义）。
pub fn parse_placeholder_tokens(
    template: &str,
) -> Result<Vec<(String, Option<String>)>, I18nPluralRuleDeltaError> {
    let bytes = template.as_bytes();
    let mut idx = 0usize;
    let mut tokens = Vec::new();
    while idx < bytes.len() {
        match bytes[idx] {
            b'{' => {
                if idx + 1 < bytes.len() && bytes[idx + 1] == b'{' {
                    idx += 2;
                    continue;
                }
                let start = idx + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                            reason: format!("nested '{{' at byte offset {end}"),
                        });
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                        reason: format!("unclosed '{{' starting at byte offset {idx}"),
                    });
                }
                let inner = &template[start..end];
                if inner.is_empty() {
                    return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                        reason: format!("empty placeholder '{{}}' at byte offset {idx}"),
                    });
                }
                let (name, spec) = match inner.split_once(':') {
                    Some((n, s)) => {
                        if s.is_empty() || s.contains(':') {
                            return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                                reason: format!("invalid format spec in '{{{inner}}}'"),
                            });
                        }
                        (n, Some(s.to_owned()))
                    }
                    None => (inner, None),
                };
                validate_placeholder_name(name)?;
                tokens.push((name.to_owned(), spec));
                idx = end + 1;
            }
            b'}' => {
                if idx + 1 < bytes.len() && bytes[idx + 1] == b'}' {
                    idx += 2;
                    continue;
                }
                return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                    reason: format!("unmatched '}}' at byte offset {idx}"),
                });
            }
            _ => {
                idx += 1;
            }
        }
    }
    Ok(tokens)
}

fn validate_tag(tag: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if tag.is_empty() || tag.len() > MAX_PLURAL_TAG_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "tag".to_owned(),
            reason: format!("length must be in 1..={MAX_PLURAL_TAG_LEN}"),
        });
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "tag".to_owned(),
            reason: "must contain only ASCII alphanumeric, '-', '_', '.', or ':'".to_owned(),
        });
    }
    Ok(())
}

fn validate_metadata_entry(key: &str, value: &str) -> Result<(), I18nPluralRuleDeltaError> {
    if key.is_empty() || key.len() > MAX_PLURAL_METADATA_KEY_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "metadata.key".to_owned(),
            reason: format!("length must be in 1..={MAX_PLURAL_METADATA_KEY_LEN}"),
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "metadata.key".to_owned(),
            reason: "must contain only ASCII alphanumeric, '-', '_', or '.'".to_owned(),
        });
    }
    if value.len() > MAX_PLURAL_METADATA_VALUE_LEN {
        return Err(I18nPluralRuleDeltaError::InvalidField {
            field: "metadata.value".to_owned(),
            reason: format!("length must be <= {MAX_PLURAL_METADATA_VALUE_LEN}"),
        });
    }
    Ok(())
}

fn validate_optional_ascii_text(
    field: &str,
    text: Option<&str>,
    max_len: usize,
) -> Result<(), I18nPluralRuleDeltaError> {
    if let Some(s) = text {
        if s.len() > max_len {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: field.to_owned(),
                reason: format!("length must be <= {max_len}, got {}", s.len()),
            });
        }
        if s.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: field.to_owned(),
                reason: "must not contain control characters".to_owned(),
            });
        }
    }
    Ok(())
}

// ============================================================================
// Domain Model: Plural Rules & Placeholder Format Contracts
// ============================================================================

/// CLDR 复数分类类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PluralRuleCategory {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

impl PluralRuleCategory {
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

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Few => 3,
            Self::Many => 4,
            Self::Other => 5,
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "zero" | "Zero" => Ok(Self::Zero),
            "one" | "One" => Ok(Self::One),
            "two" | "Two" => Ok(Self::Two),
            "few" | "Few" => Ok(Self::Few),
            "many" | "Many" => Ok(Self::Many),
            "other" | "Other" => Ok(Self::Other),
            _ => Err(format!("unknown plural rule category '{raw}'")),
        }
    }
}

/// 闭区间整型范围 `[min, max]`（确定性零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralIntRange {
    pub min: u64,
    pub max: u64,
}

impl PluralIntRange {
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

    pub fn validate(self) -> Result<(), I18nPluralRuleDeltaError> {
        if self.min > self.max {
            return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                reason: format!("range min {} exceeds max {}", self.min, self.max),
            });
        }
        Ok(())
    }
}

/// 确定性整型取模/区间条件（`divisor == None` 表示原值 `n`，`Some(d)` 表示 `n % d`）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralModuloCondition {
    pub divisor: Option<u64>,
    pub ranges: Vec<PluralIntRange>,
    pub negated: bool,
}

impl PluralModuloCondition {
    #[must_use]
    pub fn exact(value: u64) -> Self {
        Self {
            divisor: None,
            ranges: vec![PluralIntRange::single(value)],
            negated: false,
        }
    }

    #[must_use]
    pub fn mod_in(divisor: u64, ranges: Vec<PluralIntRange>) -> Self {
        Self {
            divisor: Some(divisor),
            ranges,
            negated: false,
        }
    }

    #[must_use]
    pub fn mod_not_in(divisor: u64, ranges: Vec<PluralIntRange>) -> Self {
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

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        if let Some(d) = self.divisor
            && d < 2
        {
            return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                reason: format!("modulo divisor must be >= 2, got {d}"),
            });
        }
        if self.ranges.is_empty() || self.ranges.len() > MAX_PLURAL_RANGES_PER_PREDICATE {
            return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                reason: format!(
                    "ranges count must be in 1..={MAX_PLURAL_RANGES_PER_PREDICATE}, got {}",
                    self.ranges.len()
                ),
            });
        }
        for r in &self.ranges {
            r.validate()?;
            if let Some(d) = self.divisor
                && r.max >= d
            {
                return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                    reason: format!("range max {} must be < modulo divisor {d}", r.max),
                });
            }
        }
        Ok(())
    }
}

/// 复数规则合取子句（所有条件均满足时为真）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralPredicateClause {
    pub conditions: Vec<PluralModuloCondition>,
}

impl PluralPredicateClause {
    #[must_use]
    pub fn all_of(conditions: Vec<PluralModuloCondition>) -> Self {
        Self { conditions }
    }

    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        !self.conditions.is_empty() && self.conditions.iter().all(|c| c.matches(n))
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        if self.conditions.is_empty() || self.conditions.len() > MAX_PLURAL_PREDICATES_PER_BRANCH {
            return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                reason: format!(
                    "clause conditions count must be in 1..={MAX_PLURAL_PREDICATES_PER_BRANCH}, got {}",
                    self.conditions.len()
                ),
            });
        }
        for c in &self.conditions {
            c.validate()?;
        }
        Ok(())
    }
}

/// 单个复数分类分支（子句析取：`Other` 必须无子句作为无条件兜底）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralRuleBranch {
    pub category: PluralRuleCategory,
    pub clauses: Vec<PluralPredicateClause>,
}

impl PluralRuleBranch {
    #[must_use]
    pub fn other_fallback() -> Self {
        Self {
            category: PluralRuleCategory::Other,
            clauses: Vec::new(),
        }
    }

    #[must_use]
    pub fn new(category: PluralRuleCategory, clauses: Vec<PluralPredicateClause>) -> Self {
        Self { category, clauses }
    }

    #[must_use]
    pub fn matches(&self, n: u64) -> bool {
        if self.category == PluralRuleCategory::Other {
            return true;
        }
        self.clauses.iter().any(|clause| clause.matches(n))
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        if self.category == PluralRuleCategory::Other {
            if !self.clauses.is_empty() {
                return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                    reason: "'other' fallback branch must not define predicate clauses".to_owned(),
                });
            }
            return Ok(());
        }
        if self.clauses.is_empty() || self.clauses.len() > MAX_PLURAL_PREDICATES_PER_BRANCH {
            return Err(I18nPluralRuleDeltaError::InvalidPluralCondition {
                reason: format!(
                    "non-other branch '{}' clauses count must be in 1..={MAX_PLURAL_PREDICATES_PER_BRANCH}, got {}",
                    self.category.as_str(),
                    self.clauses.len()
                ),
            });
        }
        for clause in &self.clauses {
            clause.validate()?;
        }
        Ok(())
    }
}

/// 单个区域的完整复数规则集。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePluralRuleSet {
    pub locale: String,
    pub branches: Vec<PluralRuleBranch>,
    pub protected: bool,
    pub notes: Option<String>,
}

impl LocalePluralRuleSet {
    #[must_use]
    pub fn has_other_fallback(&self) -> bool {
        self.branches
            .iter()
            .any(|b| b.category == PluralRuleCategory::Other)
    }

    /// 确定性分类：按非 `Other` 分支声明顺序求值，未命中时落入 `Other`。
    #[must_use]
    pub fn classify(&self, count: u64) -> PluralRuleCategory {
        for branch in &self.branches {
            if branch.category != PluralRuleCategory::Other && branch.matches(count) {
                return branch.category;
            }
        }
        PluralRuleCategory::Other
    }

    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        let canonical = validate_plural_locale_tag(&self.locale)?;
        if canonical != self.locale {
            return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
                locale: self.locale.clone(),
                reason: format!("locale tag must be canonicalized as '{canonical}'"),
            });
        }
        validate_optional_ascii_text("notes", self.notes.as_deref(), MAX_PLURAL_NOTES_LEN)?;
        let mut seen = BTreeSet::new();
        let mut has_other = false;
        for branch in &self.branches {
            if !seen.insert(branch.category) {
                return Err(I18nPluralRuleDeltaError::DuplicatePluralCategory {
                    locale: self.locale.clone(),
                    category: branch.category,
                });
            }
            if branch.category == PluralRuleCategory::Other {
                has_other = true;
            }
            branch.validate()?;
        }
        if !has_other {
            return Err(I18nPluralRuleDeltaError::MissingOtherFallback {
                locale: self.locale.clone(),
            });
        }
        Ok(())
    }
}

/// 具名占位符值类型约束。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PlaceholderValueType {
    String,
    Int,
    Uint,
    FixedDecimal,
    Identifier,
    LocaleTag,
}

impl PlaceholderValueType {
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
    pub const fn format_spec_alias(self) -> &'static str {
        match self {
            Self::String => "str",
            Self::Int => "int",
            Self::Uint => "uint",
            Self::FixedDecimal => "decimal",
            Self::Identifier => "id",
            Self::LocaleTag => "locale",
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::String => 0,
            Self::Int => 1,
            Self::Uint => 2,
            Self::FixedDecimal => 3,
            Self::Identifier => 4,
            Self::LocaleTag => 5,
        }
    }

    #[must_use]
    pub const fn is_plural_compatible(self) -> bool {
        matches!(self, Self::Int | Self::Uint)
    }

    #[must_use]
    pub fn matches_format_spec(self, spec: &str) -> bool {
        spec == self.format_spec_alias()
            || spec == self.as_str()
            || (matches!(self, Self::Int | Self::Uint) && spec == "d")
            || (self == Self::String && spec == "s")
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "String" | "str" => Ok(Self::String),
            "Int" | "int" => Ok(Self::Int),
            "Uint" | "uint" => Ok(Self::Uint),
            "FixedDecimal" | "decimal" => Ok(Self::FixedDecimal),
            "Identifier" | "id" => Ok(Self::Identifier),
            "LocaleTag" | "locale" => Ok(Self::LocaleTag),
            _ => Err(format!("unknown placeholder value type '{raw}'")),
        }
    }
}

/// 单个具名占位符槽位契约。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderSlotSpec {
    pub name: String,
    pub value_type: PlaceholderValueType,
    pub required: bool,
    pub plural_driver: bool,
    pub format_hint: Option<String>,
}

impl PlaceholderSlotSpec {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        validate_placeholder_name(&self.name)?;
        if self.plural_driver && !self.value_type.is_plural_compatible() {
            return Err(I18nPluralRuleDeltaError::PlaceholderTypeMismatch {
                slot: self.name.clone(),
                reason: format!(
                    "plural_driver slot requires Int or Uint, got {}",
                    self.value_type.as_str()
                ),
            });
        }
        validate_optional_ascii_text(
            "format_hint",
            self.format_hint.as_deref(),
            MAX_PLURAL_FORMAT_HINT_LEN,
        )?;
        Ok(())
    }
}

/// 单条本地化消息键的占位符格式契约。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderFormatContract {
    pub message_key: String,
    pub slots: BTreeMap<String, PlaceholderSlotSpec>,
    pub plural_required: bool,
    pub allow_extra_placeholders: bool,
    pub protected: bool,
    pub tags: BTreeSet<String>,
}

impl PlaceholderFormatContract {
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaError> {
        validate_contract_message_key(&self.message_key)?;
        if self.slots.len() > MAX_PLACEHOLDER_SLOTS_PER_CONTRACT {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "slots".to_owned(),
                reason: format!(
                    "slot count {} exceeds max {MAX_PLACEHOLDER_SLOTS_PER_CONTRACT}",
                    self.slots.len()
                ),
            });
        }
        let mut plural_driver_count = 0usize;
        for (slot_key, spec) in &self.slots {
            validate_placeholder_name(slot_key)?;
            if slot_key != &spec.name {
                return Err(I18nPluralRuleDeltaError::InvalidPlaceholderName {
                    name: spec.name.clone(),
                    reason: format!("slot map key '{slot_key}' does not match spec.name"),
                });
            }
            spec.validate()?;
            if spec.plural_driver {
                plural_driver_count += 1;
            }
        }
        if self.plural_required && plural_driver_count == 0 {
            return Err(I18nPluralRuleDeltaError::PlaceholderTypeMismatch {
                slot: self.message_key.clone(),
                reason: "plural_required contract must declare at least one plural_driver slot"
                    .to_owned(),
            });
        }
        if self.tags.len() > MAX_PLURAL_TAGS {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "tags".to_owned(),
                reason: format!(
                    "tag count {} exceeds max {MAX_PLURAL_TAGS}",
                    self.tags.len()
                ),
            });
        }
        for tag in &self.tags {
            validate_tag(tag)?;
        }
        Ok(())
    }

    /// 校验模板字符串是否满足当前占位符格式契约。
    pub fn validate_template(&self, template: &str) -> Result<(), I18nPluralRuleDeltaError> {
        let parsed = parse_placeholder_tokens(template)?;
        let mut seen = BTreeSet::new();
        for (name, spec) in &parsed {
            if let Some(slot) = self.slots.get(name) {
                if let Some(spec_str) = spec
                    && !slot.value_type.matches_format_spec(spec_str)
                {
                    return Err(I18nPluralRuleDeltaError::PlaceholderTypeMismatch {
                        slot: name.clone(),
                        reason: format!(
                            "format spec ':{spec_str}' does not match expected type {}",
                            slot.value_type.as_str()
                        ),
                    });
                }
                seen.insert(name.as_str());
            } else if !self.allow_extra_placeholders {
                return Err(I18nPluralRuleDeltaError::InvalidPlaceholderName {
                    name: name.clone(),
                    reason: format!(
                        "undeclared placeholder '{{{name}}}' for key '{}'",
                        self.message_key
                    ),
                });
            }
        }
        for (slot_name, slot) in &self.slots {
            if slot.required && !seen.contains(slot_name.as_str()) {
                return Err(I18nPluralRuleDeltaError::InvalidPlaceholderTemplate {
                    reason: format!(
                        "missing required placeholder '{{{slot_name}}}' for key '{}'",
                        self.message_key
                    ),
                });
            }
        }
        Ok(())
    }
}

// ============================================================================
// Snapshot, Audit Summary & Builder
// ============================================================================

/// 本地化复数规则与占位符格式契约快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub base_locale: String,
    pub protected_key_prefixes: BTreeSet<String>,
    pub plural_rules: BTreeMap<String, LocalePluralRuleSet>,
    pub placeholder_contracts: BTreeMap<String, PlaceholderFormatContract>,
    pub metadata: BTreeMap<String, String>,
    pub snapshot_digest_blake3: [u8; 32],
}

/// 快照结构化审计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleAuditSummary {
    pub workspace_id: String,
    pub revision: u64,
    pub base_locale: String,
    pub locale_count: u64,
    pub protected_locale_count: u64,
    pub contract_count: u64,
    pub protected_contract_count: u64,
    pub plural_required_contract_count: u64,
    pub protected_prefix_count: u64,
    pub snapshot_digest_blake3: [u8; 32],
}

/// 快照流式构造器。
#[derive(Debug, Clone)]
pub struct I18nPluralRuleSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    base_locale: String,
    protected_key_prefixes: BTreeSet<String>,
    plural_rules: BTreeMap<String, LocalePluralRuleSet>,
    placeholder_contracts: BTreeMap<String, PlaceholderFormatContract>,
    metadata: BTreeMap<String, String>,
}

impl I18nPluralRuleSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>, base_locale: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision: 0,
            base_locale: base_locale.into(),
            protected_key_prefixes: BTreeSet::new(),
            plural_rules: BTreeMap::new(),
            placeholder_contracts: BTreeMap::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    #[must_use]
    pub fn with_protected_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.protected_key_prefixes.insert(prefix.into());
        self
    }

    #[must_use]
    pub fn with_plural_rule_set(mut self, rule_set: LocalePluralRuleSet) -> Self {
        self.plural_rules.insert(rule_set.locale.clone(), rule_set);
        self
    }

    #[must_use]
    pub fn with_placeholder_contract(mut self, contract: PlaceholderFormatContract) -> Self {
        self.placeholder_contracts
            .insert(contract.message_key.clone(), contract);
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn build(self) -> Result<I18nPluralRuleSnapshot, I18nPluralRuleDeltaError> {
        let mut snapshot = I18nPluralRuleSnapshot {
            schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            base_locale: validate_plural_locale_tag(&self.base_locale)?,
            protected_key_prefixes: self.protected_key_prefixes,
            plural_rules: self.plural_rules,
            placeholder_contracts: self.placeholder_contracts,
            metadata: self.metadata,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.validate_structure()?;
        snapshot.recompute_digest();
        Ok(snapshot)
    }
}

impl I18nPluralRuleSnapshot {
    #[must_use]
    pub fn builder(
        workspace_id: impl Into<String>,
        base_locale: impl Into<String>,
    ) -> I18nPluralRuleSnapshotBuilder {
        I18nPluralRuleSnapshotBuilder::new(workspace_id, base_locale)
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
        self.protected_key_prefixes
            .iter()
            .any(|prefix| message_key.starts_with(prefix.as_str()))
    }

    #[must_use]
    pub fn is_locale_protected(&self, locale: &str) -> bool {
        if locale == self.base_locale {
            return true;
        }
        self.plural_rules.get(locale).is_some_and(|r| r.protected)
    }

    #[must_use]
    pub fn audit_summary(&self) -> I18nPluralRuleAuditSummary {
        let protected_locale_count = self
            .plural_rules
            .iter()
            .filter(|(loc, rule)| rule.protected || loc.as_str() == self.base_locale)
            .count() as u64;
        let protected_contract_count = self
            .placeholder_contracts
            .keys()
            .filter(|key| self.is_key_protected(key))
            .count() as u64;
        let plural_required_contract_count = self
            .placeholder_contracts
            .values()
            .filter(|c| c.plural_required)
            .count() as u64;
        I18nPluralRuleAuditSummary {
            workspace_id: self.workspace_id.clone(),
            revision: self.revision,
            base_locale: self.base_locale.clone(),
            locale_count: self.plural_rules.len() as u64,
            protected_locale_count,
            contract_count: self.placeholder_contracts.len() as u64,
            protected_contract_count,
            plural_required_contract_count,
            protected_prefix_count: self.protected_key_prefixes.len() as u64,
            snapshot_digest_blake3: self.snapshot_digest_blake3,
        }
    }

    pub fn validate_structure(&self) -> Result<(), I18nPluralRuleDeltaError> {
        if self.schema_version != I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION {
            return Err(I18nPluralRuleDeltaError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
            });
        }
        validate_plural_workspace_id(&self.workspace_id)?;
        let canonical_base = validate_plural_locale_tag(&self.base_locale)?;
        if canonical_base != self.base_locale {
            return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
                locale: self.base_locale.clone(),
                reason: format!("base_locale must be canonicalized as '{canonical_base}'"),
            });
        }
        if self.protected_key_prefixes.len() > MAX_PROTECTED_KEY_PREFIXES {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "protected_key_prefixes".to_owned(),
                reason: format!(
                    "count {} exceeds max {MAX_PROTECTED_KEY_PREFIXES}",
                    self.protected_key_prefixes.len()
                ),
            });
        }
        for prefix in &self.protected_key_prefixes {
            validate_protected_key_prefix(prefix)?;
        }
        if self.plural_rules.len() > MAX_PLURAL_LOCALES {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "plural_rules".to_owned(),
                reason: format!(
                    "locale count {} exceeds max {MAX_PLURAL_LOCALES}",
                    self.plural_rules.len()
                ),
            });
        }
        for (locale_key, rule_set) in &self.plural_rules {
            if locale_key != &rule_set.locale {
                return Err(I18nPluralRuleDeltaError::InvalidLocaleTag {
                    locale: rule_set.locale.clone(),
                    reason: format!("map key '{locale_key}' does not match rule_set.locale"),
                });
            }
            rule_set.validate()?;
        }
        if !self.plural_rules.contains_key(&self.base_locale) {
            return Err(I18nPluralRuleDeltaError::MissingBaseLocaleRule {
                base_locale: self.base_locale.clone(),
            });
        }
        if self.placeholder_contracts.len() > MAX_PLACEHOLDER_CONTRACTS {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "placeholder_contracts".to_owned(),
                reason: format!(
                    "contract count {} exceeds max {MAX_PLACEHOLDER_CONTRACTS}",
                    self.placeholder_contracts.len()
                ),
            });
        }
        for (msg_key, contract) in &self.placeholder_contracts {
            if msg_key != &contract.message_key {
                return Err(I18nPluralRuleDeltaError::InvalidContractKey {
                    key: contract.message_key.clone(),
                    reason: format!("map key '{msg_key}' does not match contract.message_key"),
                });
            }
            contract.validate()?;
        }
        if self.metadata.len() > MAX_PLURAL_METADATA_ENTRIES {
            return Err(I18nPluralRuleDeltaError::InvalidField {
                field: "metadata".to_owned(),
                reason: format!(
                    "entry count {} exceeds max {MAX_PLURAL_METADATA_ENTRIES}",
                    self.metadata.len()
                ),
            });
        }
        for (k, v) in &self.metadata {
            validate_metadata_entry(k, v)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_snapshot_body(scratch, self);
        blake3_domain_digest(I18N_PLURAL_RULE_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::new();
        self.compute_digest_blake3_into(&mut scratch)
    }

    pub fn recompute_digest(&mut self) {
        self.snapshot_digest_blake3 = self.compute_digest_blake3();
    }

    pub fn verify_self_digest(&self) -> Result<(), I18nPluralRuleDeltaError> {
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(I18nPluralRuleDeltaError::DigestMismatch {
                subject: "snapshot_digest_blake3".to_owned(),
                expected: encode_hex32(&self.snapshot_digest_blake3),
                computed: encode_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_ron_pretty_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_ron_pretty(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_ron_pretty_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        let snapshot: Self =
            ron::from_str(raw).map_err(|err| I18nPluralRuleDeltaError::DeserializeRon {
                reason: err.to_string(),
            })?;
        snapshot.validate_structure()?;
        snapshot.verify_self_digest()?;
        Ok(snapshot)
    }

    pub fn to_json_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_snapshot(self);
        if out.len() > MAX_I18N_PLURAL_RULE_DELTA_BYTES {
            return Err(I18nPluralRuleDeltaError::InputTooLarge {
                actual_bytes: out.len(),
                max_bytes: MAX_I18N_PLURAL_RULE_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_json_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_root()?;
        let snapshot = parse_snapshot_from_json(&value)?;
        snapshot.validate_structure()?;
        snapshot.verify_self_digest()?;
        Ok(snapshot)
    }
}

// ============================================================================
// Delta Patch, Rollback Plan & Preflight Options
// ============================================================================

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Update => 1,
            Self::Remove => 2,
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            _ => Err(format!("unknown delta op kind '{raw}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralBaseLocaleDelta {
    pub previous: String,
    pub next: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedKeyPrefixDelta {
    pub op: I18nPluralRuleDeltaOpKind,
    pub prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePluralRuleDelta {
    pub op: I18nPluralRuleDeltaOpKind,
    pub locale: String,
    pub previous: Option<LocalePluralRuleSet>,
    pub next: Option<LocalePluralRuleSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderContractDelta {
    pub op: I18nPluralRuleDeltaOpKind,
    pub message_key: String,
    pub previous: Option<PlaceholderFormatContract>,
    pub next: Option<PlaceholderFormatContract>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluralMetadataDelta {
    pub op: I18nPluralRuleDeltaOpKind,
    pub key: String,
    pub previous: Option<String>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaStats {
    pub base_locale_changed: bool,
    pub added_locales: u64,
    pub updated_locales: u64,
    pub removed_locales: u64,
    pub added_contracts: u64,
    pub updated_contracts: u64,
    pub removed_contracts: u64,
    pub added_protected_prefixes: u64,
    pub removed_protected_prefixes: u64,
    pub metadata_changes: u64,
}

impl I18nPluralRuleDeltaStats {
    #[must_use]
    pub const fn total_changes(&self) -> u64 {
        (self.base_locale_changed as u64)
            + self.added_locales
            + self.updated_locales
            + self.removed_locales
            + self.added_contracts
            + self.updated_contracts
            + self.removed_contracts
            + self.added_protected_prefixes
            + self.removed_protected_prefixes
            + self.metadata_changes
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_changes() == 0
    }
}

/// 复数规则与占位符格式契约增量补丁（双层 BLAKE3 摘要封装）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_digest_blake3: [u8; 32],
    pub target_digest_blake3: [u8; 32],
    pub base_locale_delta: Option<PluralBaseLocaleDelta>,
    pub protected_prefix_deltas: Vec<ProtectedKeyPrefixDelta>,
    pub locale_rule_deltas: Vec<LocalePluralRuleDelta>,
    pub placeholder_contract_deltas: Vec<PlaceholderContractDelta>,
    pub metadata_deltas: Vec<PluralMetadataDelta>,
    pub stats: I18nPluralRuleDeltaStats,
    pub payload_digest_blake3: [u8; 32],
    pub patch_digest_blake3: [u8; 32],
}

impl I18nPluralRuleDeltaPatch {
    #[must_use]
    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_payload(scratch, self);
        blake3_domain_digest(I18N_PLURAL_RULE_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn compute_payload_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::new();
        self.compute_payload_digest_blake3_into(&mut scratch)
    }

    #[must_use]
    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_envelope(scratch, self);
        blake3_domain_digest(I18N_PLURAL_RULE_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn compute_patch_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::new();
        self.compute_patch_digest_blake3_into(&mut scratch)
    }

    pub fn recompute_digests(&mut self) {
        let mut scratch = Vec::new();
        self.payload_digest_blake3 = self.compute_payload_digest_blake3_into(&mut scratch);
        self.patch_digest_blake3 = self.compute_patch_digest_blake3_into(&mut scratch);
    }

    #[must_use]
    pub fn compute_expected_stats(&self) -> I18nPluralRuleDeltaStats {
        let mut stats = I18nPluralRuleDeltaStats {
            base_locale_changed: self.base_locale_delta.is_some(),
            ..I18nPluralRuleDeltaStats::default()
        };
        for d in &self.locale_rule_deltas {
            match d.op {
                I18nPluralRuleDeltaOpKind::Add => stats.added_locales += 1,
                I18nPluralRuleDeltaOpKind::Update => stats.updated_locales += 1,
                I18nPluralRuleDeltaOpKind::Remove => stats.removed_locales += 1,
            }
        }
        for d in &self.placeholder_contract_deltas {
            match d.op {
                I18nPluralRuleDeltaOpKind::Add => stats.added_contracts += 1,
                I18nPluralRuleDeltaOpKind::Update => stats.updated_contracts += 1,
                I18nPluralRuleDeltaOpKind::Remove => stats.removed_contracts += 1,
            }
        }
        for d in &self.protected_prefix_deltas {
            match d.op {
                I18nPluralRuleDeltaOpKind::Add => stats.added_protected_prefixes += 1,
                I18nPluralRuleDeltaOpKind::Remove => stats.removed_protected_prefixes += 1,
                I18nPluralRuleDeltaOpKind::Update => {}
            }
        }
        stats.metadata_changes = self.metadata_deltas.len() as u64;
        stats
    }

    pub fn to_ron_pretty_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_ron_pretty(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_ron_pretty_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        ron::from_str(raw).map_err(|err| I18nPluralRuleDeltaError::DeserializeRon {
            reason: err.to_string(),
        })
    }

    pub fn to_json_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_patch(self);
        if out.len() > MAX_I18N_PLURAL_RULE_DELTA_BYTES {
            return Err(I18nPluralRuleDeltaError::InputTooLarge {
                actual_bytes: out.len(),
                max_bytes: MAX_I18N_PLURAL_RULE_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_json_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_root()?;
        parse_patch_from_json(&value)
    }
}

/// 单步可逆回滚计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub forward_patch_digest_blake3: [u8; 32],
    pub rollback_patch: I18nPluralRuleDeltaPatch,
    pub rollback_digest_blake3: [u8; 32],
}

impl I18nPluralRuleDeltaRollbackPlan {
    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(&self.schema_version.to_le_bytes());
        encode_str(scratch, &self.workspace_id);
        scratch.extend_from_slice(&self.forward_patch_digest_blake3);
        scratch.extend_from_slice(&self.rollback_patch.patch_digest_blake3);
        blake3_domain_digest(I18N_PLURAL_RULE_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::new();
        self.compute_digest_blake3_into(&mut scratch)
    }

    pub fn verify_self_digest(&self) -> Result<(), I18nPluralRuleDeltaError> {
        let computed = self.compute_digest_blake3();
        if computed != self.rollback_digest_blake3 {
            return Err(I18nPluralRuleDeltaError::DigestMismatch {
                subject: "rollback_digest_blake3".to_owned(),
                expected: encode_hex32(&self.rollback_digest_blake3),
                computed: encode_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_ron_pretty_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_ron_pretty(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_ron_pretty_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        ron::from_str(raw).map_err(|err| I18nPluralRuleDeltaError::DeserializeRon {
            reason: err.to_string(),
        })
    }

    pub fn to_json_into(&self, out: &mut String) -> Result<(), I18nPluralRuleDeltaError> {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_rollback_plan(self);
        if out.len() > MAX_I18N_PLURAL_RULE_DELTA_BYTES {
            return Err(I18nPluralRuleDeltaError::InputTooLarge {
                actual_bytes: out.len(),
                max_bytes: MAX_I18N_PLURAL_RULE_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, I18nPluralRuleDeltaError> {
        let mut out = String::new();
        self.to_json_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_root()?;
        parse_rollback_plan_from_json(&value)
    }
}

/// 预检与安全门禁选项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPreflightOptions {
    pub allow_noop_replay: bool,
    pub allow_protected_mutation: bool,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub strict_revision_step: bool,
    pub disallow_downgrade_required_slots: bool,
}

impl Default for I18nPluralRuleDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_noop_replay: true,
            allow_protected_mutation: false,
            approval_token: None,
            required_approval_token: None,
            strict_revision_step: true,
            disallow_downgrade_required_slots: true,
        }
    }
}

// ============================================================================
// Diagnostics, Verification, Conflict & Apply Outcome Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nPluralRuleDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaDiagnosticCode {
    SchemaVersionMismatch,
    WorkspaceIdMismatch,
    SnapshotDigestTampered,
    PayloadDigestTampered,
    PatchDigestTampered,
    BaseDigestDrift,
    RevisionConflict,
    TargetDigestMismatch,
    MissingOtherFallbackBranch,
    DuplicatePluralCategory,
    InvalidPluralCondition,
    InvalidLocaleTag,
    MissingBaseLocaleRule,
    InvalidPlaceholderName,
    DuplicatePlaceholderSlot,
    PlaceholderTypeMismatch,
    InvalidContractKey,
    ProtectedBaseLocaleViolation,
    ProtectedLocaleViolation,
    ProtectedContractViolation,
    ProtectedPrefixViolation,
    ApprovalTokenInvalid,
    DeltaPreconditionMismatch,
    StatsMismatch,
    IdempotentReplayDetected,
}

impl I18nPluralRuleDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaVersionMismatch => "SchemaVersionMismatch",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::SnapshotDigestTampered => "SnapshotDigestTampered",
            Self::PayloadDigestTampered => "PayloadDigestTampered",
            Self::PatchDigestTampered => "PatchDigestTampered",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::RevisionConflict => "RevisionConflict",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::MissingOtherFallbackBranch => "MissingOtherFallbackBranch",
            Self::DuplicatePluralCategory => "DuplicatePluralCategory",
            Self::InvalidPluralCondition => "InvalidPluralCondition",
            Self::InvalidLocaleTag => "InvalidLocaleTag",
            Self::MissingBaseLocaleRule => "MissingBaseLocaleRule",
            Self::InvalidPlaceholderName => "InvalidPlaceholderName",
            Self::DuplicatePlaceholderSlot => "DuplicatePlaceholderSlot",
            Self::PlaceholderTypeMismatch => "PlaceholderTypeMismatch",
            Self::InvalidContractKey => "InvalidContractKey",
            Self::ProtectedBaseLocaleViolation => "ProtectedBaseLocaleViolation",
            Self::ProtectedLocaleViolation => "ProtectedLocaleViolation",
            Self::ProtectedContractViolation => "ProtectedContractViolation",
            Self::ProtectedPrefixViolation => "ProtectedPrefixViolation",
            Self::ApprovalTokenInvalid => "ApprovalTokenInvalid",
            Self::DeltaPreconditionMismatch => "DeltaPreconditionMismatch",
            Self::StatsMismatch => "StatsMismatch",
            Self::IdempotentReplayDetected => "IdempotentReplayDetected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaDiagnostic {
    pub severity: I18nPluralRuleDeltaDiagnosticSeverity,
    pub code: I18nPluralRuleDeltaDiagnosticCode,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaDiagnosticSummary {
    pub info_count: u64,
    pub warning_count: u64,
    pub error_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub patch_digest_blake3: [u8; 32],
    pub summary: I18nPluralRuleDeltaDiagnosticSummary,
    pub diagnostics: Vec<I18nPluralRuleDeltaDiagnostic>,
    pub report_digest_blake3: [u8; 32],
}

impl I18nPluralRuleDeltaDiagnosticReport {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.summary.error_count > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub verified: bool,
    pub is_noop_replay: bool,
    pub base_digest_blake3: [u8; 32],
    pub expected_target_digest_blake3: [u8; 32],
    pub patch_digest_blake3: [u8; 32],
    pub error_count: u64,
    pub warning_count: u64,
    pub info_count: u64,
    pub diagnostic_report: I18nPluralRuleDeltaDiagnosticReport,
    pub verification_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleConflictKind {
    BaseDigestMismatch,
    BaseLocaleConflict,
    ProtectedPrefixConflict,
    LocalePluralRuleConflict,
    PlaceholderContractConflict,
    MetadataKeyConflict,
}

impl I18nPluralRuleConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::BaseLocaleConflict => "BaseLocaleConflict",
            Self::ProtectedPrefixConflict => "ProtectedPrefixConflict",
            Self::LocalePluralRuleConflict => "LocalePluralRuleConflict",
            Self::PlaceholderContractConflict => "PlaceholderContractConflict",
            Self::MetadataKeyConflict => "MetadataKeyConflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleConflictItem {
    pub kind: I18nPluralRuleConflictKind,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleConflictReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub left_patch_digest_blake3: [u8; 32],
    pub right_patch_digest_blake3: [u8; 32],
    pub has_conflicts: bool,
    pub conflicts: Vec<I18nPluralRuleConflictItem>,
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaApplyOutcome {
    pub applied: bool,
    pub was_noop_replay: bool,
    pub previous_revision: u64,
    pub new_revision: u64,
    pub previous_digest_blake3: [u8; 32],
    pub new_digest_blake3: [u8; 32],
    pub patch_digest_blake3: [u8; 32],
    pub audit_summary: I18nPluralRuleAuditSummary,
}

// ============================================================================
// Error Type
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaError {
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    InputTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    InvalidField {
        field: String,
        reason: String,
    },
    InvalidLocaleTag {
        locale: String,
        reason: String,
    },
    MissingBaseLocaleRule {
        base_locale: String,
    },
    MissingOtherFallback {
        locale: String,
    },
    DuplicatePluralCategory {
        locale: String,
        category: PluralRuleCategory,
    },
    InvalidPluralCondition {
        reason: String,
    },
    InvalidPlaceholderName {
        name: String,
        reason: String,
    },
    PlaceholderTypeMismatch {
        slot: String,
        reason: String,
    },
    InvalidPlaceholderTemplate {
        reason: String,
    },
    InvalidContractKey {
        key: String,
        reason: String,
    },
    WorkspaceMismatch {
        left: String,
        right: String,
    },
    DigestMismatch {
        subject: String,
        expected: String,
        computed: String,
    },
    PreflightRejected {
        report: Box<I18nPluralRuleDeltaVerificationReport>,
    },
    RollbackMismatch {
        reason: String,
    },
    SerializeRon {
        reason: String,
    },
    DeserializeRon {
        reason: String,
    },
    DeserializeJson {
        reason: String,
    },
}

impl fmt::Display for I18nPluralRuleDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::InputTooLarge {
                actual_bytes,
                max_bytes,
            } => {
                write!(f, "input size {actual_bytes} exceeds max {max_bytes} bytes")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid field '{field}': {reason}"),
            Self::InvalidLocaleTag { locale, reason } => {
                write!(f, "invalid locale tag '{locale}': {reason}")
            }
            Self::MissingBaseLocaleRule { base_locale } => {
                write!(f, "missing plural rule set for base_locale '{base_locale}'")
            }
            Self::MissingOtherFallback { locale } => {
                write!(
                    f,
                    "locale '{locale}' plural rule set is missing mandatory 'other' fallback branch"
                )
            }
            Self::DuplicatePluralCategory { locale, category } => {
                write!(
                    f,
                    "locale '{locale}' defines duplicate plural category '{}'",
                    category.as_str()
                )
            }
            Self::InvalidPluralCondition { reason } => {
                write!(f, "invalid plural condition: {reason}")
            }
            Self::InvalidPlaceholderName { name, reason } => {
                write!(f, "invalid placeholder name '{name}': {reason}")
            }
            Self::PlaceholderTypeMismatch { slot, reason } => {
                write!(f, "placeholder type mismatch for '{slot}': {reason}")
            }
            Self::InvalidPlaceholderTemplate { reason } => {
                write!(f, "invalid placeholder template: {reason}")
            }
            Self::InvalidContractKey { key, reason } => {
                write!(f, "invalid contract message key '{key}': {reason}")
            }
            Self::WorkspaceMismatch { left, right } => {
                write!(f, "workspace mismatch: '{left}' vs '{right}'")
            }
            Self::DigestMismatch {
                subject,
                expected,
                computed,
            } => {
                write!(
                    f,
                    "digest mismatch for {subject}: expected {expected}, computed {computed}"
                )
            }
            Self::PreflightRejected { report } => {
                write!(f, "preflight rejected with {} error(s)", report.error_count)
            }
            Self::RollbackMismatch { reason } => write!(f, "rollback plan mismatch: {reason}"),
            Self::SerializeRon { reason } => write!(f, "RON serialize error: {reason}"),
            Self::DeserializeRon { reason } => write!(f, "RON deserialize error: {reason}"),
            Self::DeserializeJson { reason } => write!(f, "JSON deserialize error: {reason}"),
        }
    }
}

impl std::error::Error for I18nPluralRuleDeltaError {}

// ============================================================================
// Public Planning, Rollback, Conflict Detection, Preflight & Apply APIs
// ============================================================================

/// 规划从 `base` 到 `target` 的确定性增量补丁。
pub fn plan_i18n_plural_rule_delta(
    base: &I18nPluralRuleSnapshot,
    target: &I18nPluralRuleSnapshot,
) -> Result<I18nPluralRuleDeltaPatch, I18nPluralRuleDeltaError> {
    base.validate_structure()?;
    base.verify_self_digest()?;
    target.validate_structure()?;
    target.verify_self_digest()?;

    if base.workspace_id != target.workspace_id {
        return Err(I18nPluralRuleDeltaError::WorkspaceMismatch {
            left: base.workspace_id.clone(),
            right: target.workspace_id.clone(),
        });
    }

    let base_locale_delta = if base.base_locale != target.base_locale {
        Some(PluralBaseLocaleDelta {
            previous: base.base_locale.clone(),
            next: target.base_locale.clone(),
        })
    } else {
        None
    };

    let mut protected_prefix_deltas = Vec::new();
    for prefix in &base.protected_key_prefixes {
        if !target.protected_key_prefixes.contains(prefix) {
            protected_prefix_deltas.push(ProtectedKeyPrefixDelta {
                op: I18nPluralRuleDeltaOpKind::Remove,
                prefix: prefix.clone(),
            });
        }
    }
    for prefix in &target.protected_key_prefixes {
        if !base.protected_key_prefixes.contains(prefix) {
            protected_prefix_deltas.push(ProtectedKeyPrefixDelta {
                op: I18nPluralRuleDeltaOpKind::Add,
                prefix: prefix.clone(),
            });
        }
    }
    protected_prefix_deltas.sort_by(|a, b| a.prefix.cmp(&b.prefix).then(a.op.cmp(&b.op)));

    let mut locale_rule_deltas = Vec::new();
    for (locale, old_rule) in &base.plural_rules {
        match target.plural_rules.get(locale) {
            None => locale_rule_deltas.push(LocalePluralRuleDelta {
                op: I18nPluralRuleDeltaOpKind::Remove,
                locale: locale.clone(),
                previous: Some(old_rule.clone()),
                next: None,
            }),
            Some(new_rule) if new_rule != old_rule => {
                locale_rule_deltas.push(LocalePluralRuleDelta {
                    op: I18nPluralRuleDeltaOpKind::Update,
                    locale: locale.clone(),
                    previous: Some(old_rule.clone()),
                    next: Some(new_rule.clone()),
                });
            }
            Some(_) => {}
        }
    }
    for (locale, new_rule) in &target.plural_rules {
        if !base.plural_rules.contains_key(locale) {
            locale_rule_deltas.push(LocalePluralRuleDelta {
                op: I18nPluralRuleDeltaOpKind::Add,
                locale: locale.clone(),
                previous: None,
                next: Some(new_rule.clone()),
            });
        }
    }
    locale_rule_deltas.sort_by(|a, b| a.locale.cmp(&b.locale).then(a.op.cmp(&b.op)));

    let mut placeholder_contract_deltas = Vec::new();
    for (key, old_contract) in &base.placeholder_contracts {
        match target.placeholder_contracts.get(key) {
            None => placeholder_contract_deltas.push(PlaceholderContractDelta {
                op: I18nPluralRuleDeltaOpKind::Remove,
                message_key: key.clone(),
                previous: Some(old_contract.clone()),
                next: None,
            }),
            Some(new_contract) if new_contract != old_contract => {
                placeholder_contract_deltas.push(PlaceholderContractDelta {
                    op: I18nPluralRuleDeltaOpKind::Update,
                    message_key: key.clone(),
                    previous: Some(old_contract.clone()),
                    next: Some(new_contract.clone()),
                });
            }
            Some(_) => {}
        }
    }
    for (key, new_contract) in &target.placeholder_contracts {
        if !base.placeholder_contracts.contains_key(key) {
            placeholder_contract_deltas.push(PlaceholderContractDelta {
                op: I18nPluralRuleDeltaOpKind::Add,
                message_key: key.clone(),
                previous: None,
                next: Some(new_contract.clone()),
            });
        }
    }
    placeholder_contract_deltas
        .sort_by(|a, b| a.message_key.cmp(&b.message_key).then(a.op.cmp(&b.op)));

    let mut metadata_deltas = Vec::new();
    for (k, old_v) in &base.metadata {
        match target.metadata.get(k) {
            None => metadata_deltas.push(PluralMetadataDelta {
                op: I18nPluralRuleDeltaOpKind::Remove,
                key: k.clone(),
                previous: Some(old_v.clone()),
                next: None,
            }),
            Some(new_v) if new_v != old_v => metadata_deltas.push(PluralMetadataDelta {
                op: I18nPluralRuleDeltaOpKind::Update,
                key: k.clone(),
                previous: Some(old_v.clone()),
                next: Some(new_v.clone()),
            }),
            Some(_) => {}
        }
    }
    for (k, new_v) in &target.metadata {
        if !base.metadata.contains_key(k) {
            metadata_deltas.push(PluralMetadataDelta {
                op: I18nPluralRuleDeltaOpKind::Add,
                key: k.clone(),
                previous: None,
                next: Some(new_v.clone()),
            });
        }
    }
    metadata_deltas.sort_by(|a, b| a.key.cmp(&b.key).then(a.op.cmp(&b.op)));

    let mut patch = I18nPluralRuleDeltaPatch {
        schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        base_locale_delta,
        protected_prefix_deltas,
        locale_rule_deltas,
        placeholder_contract_deltas,
        metadata_deltas,
        stats: I18nPluralRuleDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    patch.stats = patch.compute_expected_stats();
    patch.recompute_digests();
    Ok(patch)
}

/// 基于前向补丁构造单步可逆回滚计划（从 `target` 精确恢复至 `base`）。
pub fn build_i18n_plural_rule_rollback_plan(
    base: &I18nPluralRuleSnapshot,
    target: &I18nPluralRuleSnapshot,
    forward_patch: &I18nPluralRuleDeltaPatch,
) -> Result<I18nPluralRuleDeltaRollbackPlan, I18nPluralRuleDeltaError> {
    if forward_patch.base_digest_blake3 != base.snapshot_digest_blake3
        || forward_patch.target_digest_blake3 != target.snapshot_digest_blake3
    {
        return Err(I18nPluralRuleDeltaError::RollbackMismatch {
            reason: "forward patch base/target digests do not match provided snapshots".to_owned(),
        });
    }
    let mut scratch = Vec::new();
    let expected_payload = forward_patch.compute_payload_digest_blake3_into(&mut scratch);
    let expected_patch = forward_patch.compute_patch_digest_blake3_into(&mut scratch);
    if expected_payload != forward_patch.payload_digest_blake3
        || expected_patch != forward_patch.patch_digest_blake3
    {
        return Err(I18nPluralRuleDeltaError::RollbackMismatch {
            reason: "forward patch digests are tampered".to_owned(),
        });
    }

    let rollback_patch = plan_i18n_plural_rule_delta(target, base)?;
    let mut plan = I18nPluralRuleDeltaRollbackPlan {
        schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        forward_patch_digest_blake3: forward_patch.patch_digest_blake3,
        rollback_patch,
        rollback_digest_blake3: [0u8; 32],
    };
    plan.rollback_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    Ok(plan)
}

/// 一步规划增量补丁与对应的单步可逆回滚计划。
pub fn plan_i18n_plural_rule_delta_with_rollback(
    base: &I18nPluralRuleSnapshot,
    target: &I18nPluralRuleSnapshot,
) -> Result<(I18nPluralRuleDeltaPatch, I18nPluralRuleDeltaRollbackPlan), I18nPluralRuleDeltaError> {
    let forward = plan_i18n_plural_rule_delta(base, target)?;
    let rollback = build_i18n_plural_rule_rollback_plan(base, target, &forward)?;
    Ok((forward, rollback))
}

/// 检测两份并发增量补丁之间的冲突（基线分叉、基础区域、受保护前缀、区域复数规则、占位符契约、元数据）。
pub fn detect_i18n_plural_rule_patch_conflicts(
    left: &I18nPluralRuleDeltaPatch,
    right: &I18nPluralRuleDeltaPatch,
) -> Result<I18nPluralRuleConflictReport, I18nPluralRuleDeltaError> {
    if left.workspace_id != right.workspace_id {
        return Err(I18nPluralRuleDeltaError::WorkspaceMismatch {
            left: left.workspace_id.clone(),
            right: right.workspace_id.clone(),
        });
    }
    let mut conflicts = Vec::new();
    if left.base_digest_blake3 != right.base_digest_blake3 {
        conflicts.push(I18nPluralRuleConflictItem {
            kind: I18nPluralRuleConflictKind::BaseDigestMismatch,
            subject: "base_digest_blake3".to_owned(),
            message: format!(
                "patches target different bases: left={}, right={}",
                encode_hex32(&left.base_digest_blake3),
                encode_hex32(&right.base_digest_blake3)
            ),
        });
    }
    if let (Some(l), Some(r)) = (&left.base_locale_delta, &right.base_locale_delta)
        && l != r
    {
        conflicts.push(I18nPluralRuleConflictItem {
            kind: I18nPluralRuleConflictKind::BaseLocaleConflict,
            subject: "base_locale".to_owned(),
            message: format!(
                "concurrent base_locale change: left '{}' vs right '{}'",
                l.next, r.next
            ),
        });
    }

    let left_prefixes: BTreeMap<&str, I18nPluralRuleDeltaOpKind> = left
        .protected_prefix_deltas
        .iter()
        .map(|d| (d.prefix.as_str(), d.op))
        .collect();
    for r in &right.protected_prefix_deltas {
        if let Some(&l_op) = left_prefixes.get(r.prefix.as_str())
            && l_op != r.op
        {
            conflicts.push(I18nPluralRuleConflictItem {
                kind: I18nPluralRuleConflictKind::ProtectedPrefixConflict,
                subject: r.prefix.clone(),
                message: format!(
                    "conflicting protected prefix ops: left {}, right {}",
                    l_op.as_str(),
                    r.op.as_str()
                ),
            });
        }
    }

    let left_locales: BTreeMap<&str, &LocalePluralRuleDelta> = left
        .locale_rule_deltas
        .iter()
        .map(|d| (d.locale.as_str(), d))
        .collect();
    for r in &right.locale_rule_deltas {
        if let Some(&l) = left_locales.get(r.locale.as_str())
            && l != r
        {
            conflicts.push(I18nPluralRuleConflictItem {
                kind: I18nPluralRuleConflictKind::LocalePluralRuleConflict,
                subject: r.locale.clone(),
                message: format!(
                    "concurrent plural rule delta on locale '{}': left {}, right {}",
                    r.locale,
                    l.op.as_str(),
                    r.op.as_str()
                ),
            });
        }
    }

    let left_contracts: BTreeMap<&str, &PlaceholderContractDelta> = left
        .placeholder_contract_deltas
        .iter()
        .map(|d| (d.message_key.as_str(), d))
        .collect();
    for r in &right.placeholder_contract_deltas {
        if let Some(&l) = left_contracts.get(r.message_key.as_str())
            && l != r
        {
            conflicts.push(I18nPluralRuleConflictItem {
                kind: I18nPluralRuleConflictKind::PlaceholderContractConflict,
                subject: r.message_key.clone(),
                message: format!(
                    "concurrent placeholder contract delta on '{}': left {}, right {}",
                    r.message_key,
                    l.op.as_str(),
                    r.op.as_str()
                ),
            });
        }
    }

    let left_meta: BTreeMap<&str, &PluralMetadataDelta> = left
        .metadata_deltas
        .iter()
        .map(|d| (d.key.as_str(), d))
        .collect();
    for r in &right.metadata_deltas {
        if let Some(&l) = left_meta.get(r.key.as_str())
            && l != r
        {
            conflicts.push(I18nPluralRuleConflictItem {
                kind: I18nPluralRuleConflictKind::MetadataKeyConflict,
                subject: r.key.clone(),
                message: format!(
                    "concurrent metadata delta on '{}': left {}, right {}",
                    r.key,
                    l.op.as_str(),
                    r.op.as_str()
                ),
            });
        }
    }

    conflicts.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.subject.cmp(&b.subject)));
    let mut report = I18nPluralRuleConflictReport {
        schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: left.workspace_id.clone(),
        left_patch_digest_blake3: left.patch_digest_blake3,
        right_patch_digest_blake3: right.patch_digest_blake3,
        has_conflicts: !conflicts.is_empty(),
        conflicts,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_conflict_report(&mut scratch, &report);
    report.report_digest_blake3 =
        blake3_domain_digest(I18N_PLURAL_RULE_CONFLICT_REPORT_DIGEST_DOMAIN, &scratch);
    Ok(report)
}

#[must_use]
pub fn preflight_i18n_plural_rule_delta(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
) -> I18nPluralRuleDeltaVerificationReport {
    preflight_i18n_plural_rule_delta_with_options(
        current,
        patch,
        &I18nPluralRuleDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn preflight_i18n_plural_rule_delta_with_options(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> I18nPluralRuleDeltaVerificationReport {
    verify_i18n_plural_rule_delta_with_options(current, patch, options)
}

#[must_use]
pub fn diagnose_i18n_plural_rule_delta(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
) -> I18nPluralRuleDeltaDiagnosticReport {
    diagnose_i18n_plural_rule_delta_with_options(
        current,
        patch,
        &I18nPluralRuleDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn diagnose_i18n_plural_rule_delta_with_options(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> I18nPluralRuleDeltaDiagnosticReport {
    let (report, _, _) = evaluate_preflight(current, patch, options);
    report
}

#[must_use]
pub fn verify_i18n_plural_rule_delta(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
) -> I18nPluralRuleDeltaVerificationReport {
    verify_i18n_plural_rule_delta_with_options(
        current,
        patch,
        &I18nPluralRuleDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn verify_i18n_plural_rule_delta_with_options(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> I18nPluralRuleDeltaVerificationReport {
    let (diagnostic_report, candidate, is_noop_replay) =
        evaluate_preflight(current, patch, options);
    let verified = !diagnostic_report.has_errors() && (candidate.is_some() || is_noop_replay);
    let mut report = I18nPluralRuleDeltaVerificationReport {
        schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: current.workspace_id.clone(),
        verified,
        is_noop_replay,
        base_digest_blake3: current.snapshot_digest_blake3,
        expected_target_digest_blake3: patch.target_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        error_count: diagnostic_report.summary.error_count,
        warning_count: diagnostic_report.summary.warning_count,
        info_count: diagnostic_report.summary.info_count,
        diagnostic_report,
        verification_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_verification_report(&mut scratch, &report);
    report.verification_digest_blake3 =
        blake3_domain_digest(I18N_PLURAL_RULE_DELTA_VERIFICATION_DIGEST_DOMAIN, &scratch);
    report
}

/// 原子应用增量补丁（默认安全门禁，拒绝路径零副作用）。
pub fn apply_i18n_plural_rule_delta(
    current: &mut I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
) -> Result<I18nPluralRuleDeltaApplyOutcome, I18nPluralRuleDeltaError> {
    apply_i18n_plural_rule_delta_with_options(
        current,
        patch,
        &I18nPluralRuleDeltaPreflightOptions::default(),
    )
}

/// 按显式预检选项原子应用增量补丁（拒绝路径零副作用）。
pub fn apply_i18n_plural_rule_delta_with_options(
    current: &mut I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> Result<I18nPluralRuleDeltaApplyOutcome, I18nPluralRuleDeltaError> {
    let (diagnostic_report, candidate, is_noop_replay) =
        evaluate_preflight(current, patch, options);
    let verified = !diagnostic_report.has_errors() && (candidate.is_some() || is_noop_replay);
    if !verified {
        let mut verification = I18nPluralRuleDeltaVerificationReport {
            schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
            workspace_id: current.workspace_id.clone(),
            verified: false,
            is_noop_replay,
            base_digest_blake3: current.snapshot_digest_blake3,
            expected_target_digest_blake3: patch.target_digest_blake3,
            patch_digest_blake3: patch.patch_digest_blake3,
            error_count: diagnostic_report.summary.error_count,
            warning_count: diagnostic_report.summary.warning_count,
            info_count: diagnostic_report.summary.info_count,
            diagnostic_report,
            verification_digest_blake3: [0u8; 32],
        };
        let mut scratch = Vec::new();
        encode_verification_report(&mut scratch, &verification);
        verification.verification_digest_blake3 =
            blake3_domain_digest(I18N_PLURAL_RULE_DELTA_VERIFICATION_DIGEST_DOMAIN, &scratch);
        return Err(I18nPluralRuleDeltaError::PreflightRejected {
            report: Box::new(verification),
        });
    }

    let previous_revision = current.revision;
    let previous_digest_blake3 = current.snapshot_digest_blake3;

    if is_noop_replay {
        return Ok(I18nPluralRuleDeltaApplyOutcome {
            applied: false,
            was_noop_replay: true,
            previous_revision,
            new_revision: current.revision,
            previous_digest_blake3,
            new_digest_blake3: current.snapshot_digest_blake3,
            patch_digest_blake3: patch.patch_digest_blake3,
            audit_summary: current.audit_summary(),
        });
    }

    if let Some(next_snapshot) = candidate {
        *current = next_snapshot;
    }

    Ok(I18nPluralRuleDeltaApplyOutcome {
        applied: true,
        was_noop_replay: false,
        previous_revision,
        new_revision: current.revision,
        previous_digest_blake3,
        new_digest_blake3: current.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        audit_summary: current.audit_summary(),
    })
}

pub fn apply_i18n_plural_rule_delta_cloned(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
) -> Result<(I18nPluralRuleSnapshot, I18nPluralRuleDeltaApplyOutcome), I18nPluralRuleDeltaError> {
    apply_i18n_plural_rule_delta_cloned_with_options(
        current,
        patch,
        &I18nPluralRuleDeltaPreflightOptions::default(),
    )
}

pub fn apply_i18n_plural_rule_delta_cloned_with_options(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> Result<(I18nPluralRuleSnapshot, I18nPluralRuleDeltaApplyOutcome), I18nPluralRuleDeltaError> {
    let mut cloned = current.clone();
    let outcome = apply_i18n_plural_rule_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

/// 原子执行单步可逆回滚计划（拒绝路径零副作用）。
pub fn apply_i18n_plural_rule_delta_rollback(
    current: &mut I18nPluralRuleSnapshot,
    rollback_plan: &I18nPluralRuleDeltaRollbackPlan,
) -> Result<I18nPluralRuleDeltaApplyOutcome, I18nPluralRuleDeltaError> {
    if rollback_plan.schema_version != I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION {
        return Err(I18nPluralRuleDeltaError::UnsupportedSchemaVersion {
            found: rollback_plan.schema_version,
            expected: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        });
    }
    if rollback_plan.workspace_id != current.workspace_id {
        return Err(I18nPluralRuleDeltaError::WorkspaceMismatch {
            left: current.workspace_id.clone(),
            right: rollback_plan.workspace_id.clone(),
        });
    }
    rollback_plan.verify_self_digest()?;

    let rollback_options = I18nPluralRuleDeltaPreflightOptions {
        allow_noop_replay: true,
        allow_protected_mutation: true,
        approval_token: Some(ROLLBACK_INTERNAL_APPROVAL_TOKEN.to_owned()),
        required_approval_token: None,
        strict_revision_step: false,
        disallow_downgrade_required_slots: false,
    };
    apply_i18n_plural_rule_delta_with_options(
        current,
        &rollback_plan.rollback_patch,
        &rollback_options,
    )
}

pub fn apply_i18n_plural_rule_delta_rollback_cloned(
    current: &I18nPluralRuleSnapshot,
    rollback_plan: &I18nPluralRuleDeltaRollbackPlan,
) -> Result<(I18nPluralRuleSnapshot, I18nPluralRuleDeltaApplyOutcome), I18nPluralRuleDeltaError> {
    let mut cloned = current.clone();
    let outcome = apply_i18n_plural_rule_delta_rollback(&mut cloned, rollback_plan)?;
    Ok((cloned, outcome))
}

// ============================================================================
// Internal Preflight Evaluation Engine
// ============================================================================

fn evaluate_preflight(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> (
    I18nPluralRuleDeltaDiagnosticReport,
    Option<I18nPluralRuleSnapshot>,
    bool,
) {
    let mut diagnostics = Vec::new();

    if current.schema_version != I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION
        || patch.schema_version != I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION
    {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::SchemaVersionMismatch,
            subject: "schema_version".to_owned(),
            message: format!(
                "schema version mismatch (snapshot={}, patch={}, expected={})",
                current.schema_version, patch.schema_version, I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION
            ),
        });
    }

    if current.workspace_id != patch.workspace_id {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::WorkspaceIdMismatch,
            subject: "workspace_id".to_owned(),
            message: format!(
                "workspace mismatch: snapshot '{}', patch '{}'",
                current.workspace_id, patch.workspace_id
            ),
        });
    }

    if let Err(err) = current.verify_self_digest() {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::SnapshotDigestTampered,
            subject: "snapshot_digest_blake3".to_owned(),
            message: err.to_string(),
        });
    }

    let mut scratch = Vec::new();
    let actual_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
    if actual_payload != patch.payload_digest_blake3 {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::PayloadDigestTampered,
            subject: "payload_digest_blake3".to_owned(),
            message: format!(
                "payload digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&actual_payload)
            ),
        });
    }

    let actual_patch = patch.compute_patch_digest_blake3_into(&mut scratch);
    if actual_patch != patch.patch_digest_blake3 {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::PatchDigestTampered,
            subject: "patch_digest_blake3".to_owned(),
            message: format!(
                "patch envelope digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&actual_patch)
            ),
        });
    }

    if patch.compute_expected_stats() != patch.stats {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::StatsMismatch,
            subject: "stats".to_owned(),
            message: "patch stats do not match delta vector counts".to_owned(),
        });
    }

    validate_patch_payload_integrity(patch, &mut diagnostics);

    let has_integrity_errors = diagnostics
        .iter()
        .any(|d| d.severity == I18nPluralRuleDeltaDiagnosticSeverity::Error);

    // 幂等重放检测：当前快照已处于补丁目标摘要与目标修订号
    if !has_integrity_errors
        && current.snapshot_digest_blake3 == patch.target_digest_blake3
        && current.revision == patch.target_revision
    {
        if options.allow_noop_replay {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Info,
                code: I18nPluralRuleDeltaDiagnosticCode::IdempotentReplayDetected,
                subject: "snapshot_digest_blake3".to_owned(),
                message: "snapshot already matches patch target digest and revision; no-op replay"
                    .to_owned(),
            });
            let report = build_diagnostic_report(current, patch, diagnostics);
            return (report, None, true);
        }
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::IdempotentReplayDetected,
            subject: "snapshot_digest_blake3".to_owned(),
            message: "idempotent replay is disallowed by preflight options".to_owned(),
        });
        let report = build_diagnostic_report(current, patch, diagnostics);
        return (report, None, false);
    }

    if current.snapshot_digest_blake3 != patch.base_digest_blake3 {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::BaseDigestDrift,
            subject: "base_digest_blake3".to_owned(),
            message: format!(
                "base digest drift: current {}, patch expects {}",
                encode_hex32(&current.snapshot_digest_blake3),
                encode_hex32(&patch.base_digest_blake3)
            ),
        });
    }

    if current.revision != patch.base_revision {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::RevisionConflict,
            subject: "base_revision".to_owned(),
            message: format!(
                "revision conflict: current revision {}, patch expects {}",
                current.revision, patch.base_revision
            ),
        });
    } else if options.strict_revision_step {
        let valid_step = if patch.stats.is_empty() {
            patch.target_revision >= patch.base_revision
        } else {
            patch.target_revision == patch.base_revision.saturating_add(1)
        };
        if !valid_step {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::RevisionConflict,
                subject: "target_revision".to_owned(),
                message: format!(
                    "strict revision step violated: base {}, target {}",
                    patch.base_revision, patch.target_revision
                ),
            });
        }
    }

    // 校验保护策略与显式审批令牌
    let approval_ok = check_approval_authorization(options, &mut diagnostics);

    if let Some(delta) = &patch.base_locale_delta {
        if delta.previous != current.base_locale {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                subject: "base_locale".to_owned(),
                message: format!(
                    "base_locale precondition mismatch: current '{}', patch previous '{}'",
                    current.base_locale, delta.previous
                ),
            });
        }
        if !approval_ok {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation,
                subject: "base_locale".to_owned(),
                message: format!(
                    "changing base_locale '{}' -> '{}' requires allow_protected_mutation and valid approval_token",
                    delta.previous, delta.next
                ),
            });
        }
    }

    for delta in &patch.protected_prefix_deltas {
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add => {
                if current.protected_key_prefixes.contains(&delta.prefix) {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.prefix.clone(),
                        message: format!(
                            "cannot Add protected prefix '{}' because it already exists",
                            delta.prefix
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                if !current.protected_key_prefixes.contains(&delta.prefix) {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.prefix.clone(),
                        message: format!(
                            "cannot Remove protected prefix '{}' because it does not exist",
                            delta.prefix
                        ),
                    });
                } else if !approval_ok {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::ProtectedPrefixViolation,
                        subject: delta.prefix.clone(),
                        message: format!(
                            "removing protected key prefix '{}' requires approval",
                            delta.prefix
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                    severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                    code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                    subject: delta.prefix.clone(),
                    message: "Update op is invalid for protected_prefix_deltas".to_owned(),
                });
            }
        }
    }

    for delta in &patch.locale_rule_deltas {
        let existing = current.plural_rules.get(&delta.locale);
        let is_base = delta.locale == current.base_locale;
        let is_protected = current.is_locale_protected(&delta.locale);
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add => {
                if existing.is_some() || delta.previous.is_some() || delta.next.is_none() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.locale.clone(),
                        message: format!("invalid Add precondition for locale '{}'", delta.locale),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                if existing != delta.previous.as_ref() || delta.next.is_none() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.locale.clone(),
                        message: format!(
                            "Update precondition mismatch for locale '{}'",
                            delta.locale
                        ),
                    });
                } else if is_protected && !approval_ok {
                    let code = if is_base {
                        I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation
                    } else {
                        I18nPluralRuleDeltaDiagnosticCode::ProtectedLocaleViolation
                    };
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code,
                        subject: delta.locale.clone(),
                        message: format!(
                            "mutating protected locale '{}' plural rules requires approval",
                            delta.locale
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                if existing != delta.previous.as_ref() || delta.next.is_some() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.locale.clone(),
                        message: format!(
                            "Remove precondition mismatch for locale '{}'",
                            delta.locale
                        ),
                    });
                } else if is_protected && !approval_ok {
                    let code = if is_base {
                        I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation
                    } else {
                        I18nPluralRuleDeltaDiagnosticCode::ProtectedLocaleViolation
                    };
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code,
                        subject: delta.locale.clone(),
                        message: format!(
                            "removing protected locale '{}' plural rules requires approval",
                            delta.locale
                        ),
                    });
                }
            }
        }
    }

    for delta in &patch.placeholder_contract_deltas {
        let existing = current.placeholder_contracts.get(&delta.message_key);
        let is_protected = current.is_key_protected(&delta.message_key);
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add => {
                if existing.is_some() || delta.previous.is_some() || delta.next.is_none() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.message_key.clone(),
                        message: format!(
                            "invalid Add precondition for contract '{}'",
                            delta.message_key
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Update => {
                if existing != delta.previous.as_ref() || delta.next.is_none() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.message_key.clone(),
                        message: format!(
                            "Update precondition mismatch for contract '{}'",
                            delta.message_key
                        ),
                    });
                } else if is_protected
                    && let (Some(prev), Some(next)) = (&delta.previous, &delta.next)
                    && is_contract_downgrade(prev, next, options.disallow_downgrade_required_slots)
                    && !approval_ok
                {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::ProtectedContractViolation,
                        subject: delta.message_key.clone(),
                        message: format!(
                            "downgrading protected placeholder contract '{}' requires approval",
                            delta.message_key
                        ),
                    });
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                if existing != delta.previous.as_ref() || delta.next.is_some() {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                        subject: delta.message_key.clone(),
                        message: format!(
                            "Remove precondition mismatch for contract '{}'",
                            delta.message_key
                        ),
                    });
                } else if is_protected && !approval_ok {
                    diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                        severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                        code: I18nPluralRuleDeltaDiagnosticCode::ProtectedContractViolation,
                        subject: delta.message_key.clone(),
                        message: format!(
                            "removing protected placeholder contract '{}' requires approval",
                            delta.message_key
                        ),
                    });
                }
            }
        }
    }

    for delta in &patch.metadata_deltas {
        let existing = current.metadata.get(&delta.key);
        let ok = match delta.op {
            I18nPluralRuleDeltaOpKind::Add => {
                existing.is_none() && delta.previous.is_none() && delta.next.is_some()
            }
            I18nPluralRuleDeltaOpKind::Update => {
                existing == delta.previous.as_ref() && delta.next.is_some()
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                existing == delta.previous.as_ref() && delta.next.is_none()
            }
        };
        if !ok {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                subject: format!("metadata.{}", delta.key),
                message: format!("metadata delta precondition mismatch for '{}'", delta.key),
            });
        }
    }

    if diagnostics
        .iter()
        .any(|d| d.severity == I18nPluralRuleDeltaDiagnosticSeverity::Error)
    {
        let report = build_diagnostic_report(current, patch, diagnostics);
        return (report, None, false);
    }

    // 在克隆副本上试算合并结果，验证后置结构不变式与目标摘要
    let mut candidate = current.clone();
    candidate.revision = patch.target_revision;
    if let Some(delta) = &patch.base_locale_delta {
        candidate.base_locale = delta.next.clone();
    }
    for delta in &patch.protected_prefix_deltas {
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add => {
                candidate
                    .protected_key_prefixes
                    .insert(delta.prefix.clone());
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                candidate.protected_key_prefixes.remove(&delta.prefix);
            }
            I18nPluralRuleDeltaOpKind::Update => {}
        }
    }
    for delta in &patch.locale_rule_deltas {
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add | I18nPluralRuleDeltaOpKind::Update => {
                if let Some(next) = &delta.next {
                    candidate
                        .plural_rules
                        .insert(delta.locale.clone(), next.clone());
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                candidate.plural_rules.remove(&delta.locale);
            }
        }
    }
    for delta in &patch.placeholder_contract_deltas {
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add | I18nPluralRuleDeltaOpKind::Update => {
                if let Some(next) = &delta.next {
                    candidate
                        .placeholder_contracts
                        .insert(delta.message_key.clone(), next.clone());
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                candidate.placeholder_contracts.remove(&delta.message_key);
            }
        }
    }
    for delta in &patch.metadata_deltas {
        match delta.op {
            I18nPluralRuleDeltaOpKind::Add | I18nPluralRuleDeltaOpKind::Update => {
                if let Some(next) = &delta.next {
                    candidate.metadata.insert(delta.key.clone(), next.clone());
                }
            }
            I18nPluralRuleDeltaOpKind::Remove => {
                candidate.metadata.remove(&delta.key);
            }
        }
    }

    if let Err(err) = candidate.validate_structure() {
        let code = map_error_to_diagnostic_code(&err);
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code,
            subject: "post_merge_snapshot".to_owned(),
            message: err.to_string(),
        });
        let report = build_diagnostic_report(current, patch, diagnostics);
        return (report, None, false);
    }

    candidate.recompute_digest();
    if candidate.snapshot_digest_blake3 != patch.target_digest_blake3 {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::TargetDigestMismatch,
            subject: "target_digest_blake3".to_owned(),
            message: format!(
                "post-merge digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.target_digest_blake3),
                encode_hex32(&candidate.snapshot_digest_blake3)
            ),
        });
        let report = build_diagnostic_report(current, patch, diagnostics);
        return (report, None, false);
    }

    let report = build_diagnostic_report(current, patch, diagnostics);
    (report, Some(candidate), false)
}

fn check_approval_authorization(
    options: &I18nPluralRuleDeltaPreflightOptions,
    diagnostics: &mut Vec<I18nPluralRuleDeltaDiagnostic>,
) -> bool {
    if !options.allow_protected_mutation {
        return false;
    }
    let Some(token) = options.approval_token.as_deref() else {
        return false;
    };
    if let Err(err) = validate_plural_approval_token(token) {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::ApprovalTokenInvalid,
            subject: "approval_token".to_owned(),
            message: err.to_string(),
        });
        return false;
    }
    if let Some(required) = options.required_approval_token.as_deref()
        && token != required
    {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::ApprovalTokenInvalid,
            subject: "approval_token".to_owned(),
            message: "approval_token does not match required_approval_token".to_owned(),
        });
        return false;
    }
    true
}

fn is_contract_downgrade(
    prev: &PlaceholderFormatContract,
    next: &PlaceholderFormatContract,
    disallow_downgrade_required_slots: bool,
) -> bool {
    if prev.protected && !next.protected {
        return true;
    }
    if prev.plural_required && !next.plural_required {
        return true;
    }
    if !prev.allow_extra_placeholders && next.allow_extra_placeholders {
        return true;
    }
    for (slot_name, prev_slot) in &prev.slots {
        let Some(next_slot) = next.slots.get(slot_name) else {
            return true;
        };
        if next_slot.value_type != prev_slot.value_type {
            return true;
        }
        if prev_slot.plural_driver && !next_slot.plural_driver {
            return true;
        }
        if disallow_downgrade_required_slots && prev_slot.required && !next_slot.required {
            return true;
        }
    }
    false
}

fn validate_patch_payload_integrity(
    patch: &I18nPluralRuleDeltaPatch,
    diagnostics: &mut Vec<I18nPluralRuleDeltaDiagnostic>,
) {
    if let Some(delta) = &patch.base_locale_delta
        && let Err(err) = validate_plural_locale_tag(&delta.next)
    {
        diagnostics.push(I18nPluralRuleDeltaDiagnostic {
            severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code: I18nPluralRuleDeltaDiagnosticCode::InvalidLocaleTag,
            subject: "base_locale".to_owned(),
            message: err.to_string(),
        });
    }
    for delta in &patch.protected_prefix_deltas {
        if let Err(err) = validate_protected_key_prefix(&delta.prefix) {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::InvalidContractKey,
                subject: delta.prefix.clone(),
                message: err.to_string(),
            });
        }
    }
    let mut seen_locales = BTreeSet::new();
    for delta in &patch.locale_rule_deltas {
        if !seen_locales.insert(delta.locale.as_str()) {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                subject: delta.locale.clone(),
                message: format!("duplicate locale delta entry for '{}'", delta.locale),
            });
        }
        if let Some(next_rule) = &delta.next {
            if next_rule.locale != delta.locale {
                diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                    severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                    code: I18nPluralRuleDeltaDiagnosticCode::InvalidLocaleTag,
                    subject: delta.locale.clone(),
                    message: format!(
                        "locale delta key '{}' mismatches rule.locale '{}'",
                        delta.locale, next_rule.locale
                    ),
                });
            }
            if let Err(err) = next_rule.validate() {
                diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                    severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                    code: map_error_to_diagnostic_code(&err),
                    subject: delta.locale.clone(),
                    message: err.to_string(),
                });
            }
        }
    }
    let mut seen_keys = BTreeSet::new();
    for delta in &patch.placeholder_contract_deltas {
        if !seen_keys.insert(delta.message_key.as_str()) {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::DuplicatePlaceholderSlot,
                subject: delta.message_key.clone(),
                message: format!(
                    "duplicate placeholder contract delta for '{}'",
                    delta.message_key
                ),
            });
        }
        if let Some(next_contract) = &delta.next {
            if next_contract.message_key != delta.message_key {
                diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                    severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                    code: I18nPluralRuleDeltaDiagnosticCode::InvalidContractKey,
                    subject: delta.message_key.clone(),
                    message: format!(
                        "contract delta key '{}' mismatches contract.message_key '{}'",
                        delta.message_key, next_contract.message_key
                    ),
                });
            }
            if let Err(err) = next_contract.validate() {
                diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                    severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                    code: map_error_to_diagnostic_code(&err),
                    subject: delta.message_key.clone(),
                    message: err.to_string(),
                });
            }
        }
    }
    for delta in &patch.metadata_deltas {
        if let Some(next_val) = &delta.next
            && let Err(err) = validate_metadata_entry(&delta.key, next_val)
        {
            diagnostics.push(I18nPluralRuleDeltaDiagnostic {
                severity: I18nPluralRuleDeltaDiagnosticSeverity::Error,
                code: I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
                subject: format!("metadata.{}", delta.key),
                message: err.to_string(),
            });
        }
    }
}

fn map_error_to_diagnostic_code(
    err: &I18nPluralRuleDeltaError,
) -> I18nPluralRuleDeltaDiagnosticCode {
    match err {
        I18nPluralRuleDeltaError::UnsupportedSchemaVersion { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::SchemaVersionMismatch
        }
        I18nPluralRuleDeltaError::InvalidLocaleTag { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::InvalidLocaleTag
        }
        I18nPluralRuleDeltaError::MissingBaseLocaleRule { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::MissingBaseLocaleRule
        }
        I18nPluralRuleDeltaError::MissingOtherFallback { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::MissingOtherFallbackBranch
        }
        I18nPluralRuleDeltaError::DuplicatePluralCategory { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::DuplicatePluralCategory
        }
        I18nPluralRuleDeltaError::InvalidPluralCondition { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::InvalidPluralCondition
        }
        I18nPluralRuleDeltaError::InvalidPlaceholderName { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::InvalidPlaceholderName
        }
        I18nPluralRuleDeltaError::PlaceholderTypeMismatch { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::PlaceholderTypeMismatch
        }
        I18nPluralRuleDeltaError::InvalidContractKey { .. } => {
            I18nPluralRuleDeltaDiagnosticCode::InvalidContractKey
        }
        _ => I18nPluralRuleDeltaDiagnosticCode::DeltaPreconditionMismatch,
    }
}

fn build_diagnostic_report(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    diagnostics: Vec<I18nPluralRuleDeltaDiagnostic>,
) -> I18nPluralRuleDeltaDiagnosticReport {
    let mut summary = I18nPluralRuleDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            I18nPluralRuleDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            I18nPluralRuleDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            I18nPluralRuleDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }
    let mut report = I18nPluralRuleDeltaDiagnosticReport {
        schema_version: I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: current.workspace_id.clone(),
        patch_digest_blake3: patch.patch_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_diagnostic_report(&mut scratch, &report);
    report.report_digest_blake3 =
        blake3_domain_digest(I18N_PLURAL_RULE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, &scratch);
    report
}

// ============================================================================
// Deterministic Binary Encoding for BLAKE3 Digests
// ============================================================================

fn encode_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_plural_rule_set(out: &mut Vec<u8>, rule: &LocalePluralRuleSet) {
    encode_str(out, &rule.locale);
    out.push(u8::from(rule.protected));
    encode_opt_str(out, rule.notes.as_deref());
    out.extend_from_slice(&(rule.branches.len() as u64).to_le_bytes());
    for branch in &rule.branches {
        out.push(branch.category.tag());
        out.extend_from_slice(&(branch.clauses.len() as u64).to_le_bytes());
        for clause in &branch.clauses {
            out.extend_from_slice(&(clause.conditions.len() as u64).to_le_bytes());
            for cond in &clause.conditions {
                match cond.divisor {
                    Some(d) => {
                        out.push(1);
                        out.extend_from_slice(&d.to_le_bytes());
                    }
                    None => out.push(0),
                }
                out.push(u8::from(cond.negated));
                out.extend_from_slice(&(cond.ranges.len() as u64).to_le_bytes());
                for r in &cond.ranges {
                    out.extend_from_slice(&r.min.to_le_bytes());
                    out.extend_from_slice(&r.max.to_le_bytes());
                }
            }
        }
    }
}

fn encode_opt_plural_rule_set(out: &mut Vec<u8>, opt: Option<&LocalePluralRuleSet>) {
    match opt {
        Some(r) => {
            out.push(1);
            encode_plural_rule_set(out, r);
        }
        None => out.push(0),
    }
}

fn encode_placeholder_contract(out: &mut Vec<u8>, contract: &PlaceholderFormatContract) {
    encode_str(out, &contract.message_key);
    out.push(u8::from(contract.plural_required));
    out.push(u8::from(contract.allow_extra_placeholders));
    out.push(u8::from(contract.protected));
    out.extend_from_slice(&(contract.slots.len() as u64).to_le_bytes());
    for (k, slot) in &contract.slots {
        encode_str(out, k);
        encode_str(out, &slot.name);
        out.push(slot.value_type.tag());
        out.push(u8::from(slot.required));
        out.push(u8::from(slot.plural_driver));
        encode_opt_str(out, slot.format_hint.as_deref());
    }
    out.extend_from_slice(&(contract.tags.len() as u64).to_le_bytes());
    for tag in &contract.tags {
        encode_str(out, tag);
    }
}

fn encode_opt_placeholder_contract(out: &mut Vec<u8>, opt: Option<&PlaceholderFormatContract>) {
    match opt {
        Some(c) => {
            out.push(1);
            encode_placeholder_contract(out, c);
        }
        None => out.push(0),
    }
}

fn encode_snapshot_body(out: &mut Vec<u8>, snapshot: &I18nPluralRuleSnapshot) {
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    encode_str(out, &snapshot.workspace_id);
    out.extend_from_slice(&snapshot.revision.to_le_bytes());
    encode_str(out, &snapshot.base_locale);
    out.extend_from_slice(&(snapshot.protected_key_prefixes.len() as u64).to_le_bytes());
    for prefix in &snapshot.protected_key_prefixes {
        encode_str(out, prefix);
    }
    out.extend_from_slice(&(snapshot.plural_rules.len() as u64).to_le_bytes());
    for (loc, rule) in &snapshot.plural_rules {
        encode_str(out, loc);
        encode_plural_rule_set(out, rule);
    }
    out.extend_from_slice(&(snapshot.placeholder_contracts.len() as u64).to_le_bytes());
    for (key, contract) in &snapshot.placeholder_contracts {
        encode_str(out, key);
        encode_placeholder_contract(out, contract);
    }
    out.extend_from_slice(&(snapshot.metadata.len() as u64).to_le_bytes());
    for (k, v) in &snapshot.metadata {
        encode_str(out, k);
        encode_str(out, v);
    }
}

fn encode_patch_payload(out: &mut Vec<u8>, patch: &I18nPluralRuleDeltaPatch) {
    match &patch.base_locale_delta {
        Some(d) => {
            out.push(1);
            encode_str(out, &d.previous);
            encode_str(out, &d.next);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(patch.protected_prefix_deltas.len() as u64).to_le_bytes());
    for d in &patch.protected_prefix_deltas {
        out.push(d.op.tag());
        encode_str(out, &d.prefix);
    }
    out.extend_from_slice(&(patch.locale_rule_deltas.len() as u64).to_le_bytes());
    for d in &patch.locale_rule_deltas {
        out.push(d.op.tag());
        encode_str(out, &d.locale);
        encode_opt_plural_rule_set(out, d.previous.as_ref());
        encode_opt_plural_rule_set(out, d.next.as_ref());
    }
    out.extend_from_slice(&(patch.placeholder_contract_deltas.len() as u64).to_le_bytes());
    for d in &patch.placeholder_contract_deltas {
        out.push(d.op.tag());
        encode_str(out, &d.message_key);
        encode_opt_placeholder_contract(out, d.previous.as_ref());
        encode_opt_placeholder_contract(out, d.next.as_ref());
    }
    out.extend_from_slice(&(patch.metadata_deltas.len() as u64).to_le_bytes());
    for d in &patch.metadata_deltas {
        out.push(d.op.tag());
        encode_str(out, &d.key);
        encode_opt_str(out, d.previous.as_deref());
        encode_opt_str(out, d.next.as_deref());
    }
    out.push(u8::from(patch.stats.base_locale_changed));
    out.extend_from_slice(&patch.stats.added_locales.to_le_bytes());
    out.extend_from_slice(&patch.stats.updated_locales.to_le_bytes());
    out.extend_from_slice(&patch.stats.removed_locales.to_le_bytes());
    out.extend_from_slice(&patch.stats.added_contracts.to_le_bytes());
    out.extend_from_slice(&patch.stats.updated_contracts.to_le_bytes());
    out.extend_from_slice(&patch.stats.removed_contracts.to_le_bytes());
    out.extend_from_slice(&patch.stats.added_protected_prefixes.to_le_bytes());
    out.extend_from_slice(&patch.stats.removed_protected_prefixes.to_le_bytes());
    out.extend_from_slice(&patch.stats.metadata_changes.to_le_bytes());
}

fn encode_patch_envelope(out: &mut Vec<u8>, patch: &I18nPluralRuleDeltaPatch) {
    out.extend_from_slice(&patch.schema_version.to_le_bytes());
    encode_str(out, &patch.workspace_id);
    out.extend_from_slice(&patch.base_revision.to_le_bytes());
    out.extend_from_slice(&patch.target_revision.to_le_bytes());
    out.extend_from_slice(&patch.base_digest_blake3);
    out.extend_from_slice(&patch.target_digest_blake3);
    out.extend_from_slice(&patch.payload_digest_blake3);
}

fn encode_diagnostic_report(out: &mut Vec<u8>, report: &I18nPluralRuleDeltaDiagnosticReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.extend_from_slice(&report.patch_digest_blake3);
    out.extend_from_slice(&report.summary.info_count.to_le_bytes());
    out.extend_from_slice(&report.summary.warning_count.to_le_bytes());
    out.extend_from_slice(&report.summary.error_count.to_le_bytes());
    out.extend_from_slice(&(report.diagnostics.len() as u64).to_le_bytes());
    for d in &report.diagnostics {
        out.push(d.severity.tag());
        encode_str(out, d.code.as_str());
        encode_str(out, &d.subject);
        encode_str(out, &d.message);
    }
}

fn encode_verification_report(out: &mut Vec<u8>, report: &I18nPluralRuleDeltaVerificationReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.push(u8::from(report.verified));
    out.push(u8::from(report.is_noop_replay));
    out.extend_from_slice(&report.base_digest_blake3);
    out.extend_from_slice(&report.expected_target_digest_blake3);
    out.extend_from_slice(&report.patch_digest_blake3);
    out.extend_from_slice(&report.error_count.to_le_bytes());
    out.extend_from_slice(&report.warning_count.to_le_bytes());
    out.extend_from_slice(&report.info_count.to_le_bytes());
    out.extend_from_slice(&report.diagnostic_report.report_digest_blake3);
}

fn encode_conflict_report(out: &mut Vec<u8>, report: &I18nPluralRuleConflictReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.extend_from_slice(&report.left_patch_digest_blake3);
    out.extend_from_slice(&report.right_patch_digest_blake3);
    out.push(u8::from(report.has_conflicts));
    out.extend_from_slice(&(report.conflicts.len() as u64).to_le_bytes());
    for item in &report.conflicts {
        encode_str(out, item.kind.as_str());
        encode_str(out, &item.subject);
        encode_str(out, &item.message);
    }
}

// ============================================================================
// Deterministic Strict JSON Writer (Zero External Dependencies)
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let code = c as u32;
                    let _ = fmt::Write::write_fmt(self.out, format_args!("\\u{code:04x}"));
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push_str(if v { "true" } else { "false" });
    }

    fn write_u64(&mut self, v: u64) {
        let _ = fmt::Write::write_fmt(self.out, format_args!("{v}"));
    }

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => self.write_str(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_opt_u64(&mut self, opt: Option<u64>) {
        match opt {
            Some(v) => self.write_u64(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_hex32(&mut self, digest: &[u8; 32]) {
        self.write_str(&encode_hex32(digest));
    }

    fn write_plural_rule_set(&mut self, rule: &LocalePluralRuleSet) {
        self.out.push_str("{\"branches\":[");
        for (i, branch) in rule.branches.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"category\":");
            self.write_str(branch.category.as_str());
            self.out.push_str(",\"clauses\":[");
            for (j, clause) in branch.clauses.iter().enumerate() {
                if j > 0 {
                    self.out.push(',');
                }
                self.out.push_str("{\"conditions\":[");
                for (k, cond) in clause.conditions.iter().enumerate() {
                    if k > 0 {
                        self.out.push(',');
                    }
                    self.out.push_str("{\"divisor\":");
                    self.write_opt_u64(cond.divisor);
                    self.out.push_str(",\"negated\":");
                    self.write_bool(cond.negated);
                    self.out.push_str(",\"ranges\":[");
                    for (m, r) in cond.ranges.iter().enumerate() {
                        if m > 0 {
                            self.out.push(',');
                        }
                        self.out.push_str("{\"max\":");
                        self.write_u64(r.max);
                        self.out.push_str(",\"min\":");
                        self.write_u64(r.min);
                        self.out.push('}');
                    }
                    self.out.push_str("]}");
                }
                self.out.push_str("]}");
            }
            self.out.push_str("]}");
        }
        self.out.push_str("],\"locale\":");
        self.write_str(&rule.locale);
        self.out.push_str(",\"notes\":");
        self.write_opt_str(rule.notes.as_deref());
        self.out.push_str(",\"protected\":");
        self.write_bool(rule.protected);
        self.out.push('}');
    }

    fn write_placeholder_contract(&mut self, contract: &PlaceholderFormatContract) {
        self.out.push_str("{\"allow_extra_placeholders\":");
        self.write_bool(contract.allow_extra_placeholders);
        self.out.push_str(",\"message_key\":");
        self.write_str(&contract.message_key);
        self.out.push_str(",\"plural_required\":");
        self.write_bool(contract.plural_required);
        self.out.push_str(",\"protected\":");
        self.write_bool(contract.protected);
        self.out.push_str(",\"slots\":{");
        for (i, (k, slot)) in contract.slots.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push_str(":{\"format_hint\":");
            self.write_opt_str(slot.format_hint.as_deref());
            self.out.push_str(",\"name\":");
            self.write_str(&slot.name);
            self.out.push_str(",\"plural_driver\":");
            self.write_bool(slot.plural_driver);
            self.out.push_str(",\"required\":");
            self.write_bool(slot.required);
            self.out.push_str(",\"value_type\":");
            self.write_str(slot.value_type.as_str());
            self.out.push('}');
        }
        self.out.push_str("},\"tags\":[");
        for (i, tag) in contract.tags.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(tag);
        }
        self.out.push_str("]}");
    }

    fn write_snapshot(&mut self, snapshot: &I18nPluralRuleSnapshot) {
        self.out.push_str("{\"base_locale\":");
        self.write_str(&snapshot.base_locale);
        self.out.push_str(",\"metadata\":{");
        for (i, (k, v)) in snapshot.metadata.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_str(v);
        }
        self.out.push_str("},\"placeholder_contracts\":{");
        for (i, (k, c)) in snapshot.placeholder_contracts.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_placeholder_contract(c);
        }
        self.out.push_str("},\"plural_rules\":{");
        for (i, (k, r)) in snapshot.plural_rules.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_plural_rule_set(r);
        }
        self.out.push_str("},\"protected_key_prefixes\":[");
        for (i, p) in snapshot.protected_key_prefixes.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(p);
        }
        self.out.push_str("],\"revision\":");
        self.write_u64(snapshot.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(snapshot.schema_version));
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&snapshot.snapshot_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&snapshot.workspace_id);
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &I18nPluralRuleDeltaPatch) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"base_locale_delta\":");
        match &patch.base_locale_delta {
            Some(d) => {
                self.out.push_str("{\"next\":");
                self.write_str(&d.next);
                self.out.push_str(",\"previous\":");
                self.write_str(&d.previous);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"locale_rule_deltas\":[");
        for (i, d) in patch.locale_rule_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"locale\":");
            self.write_str(&d.locale);
            self.out.push_str(",\"next\":");
            match &d.next {
                Some(r) => self.write_plural_rule_set(r),
                None => self.out.push_str("null"),
            }
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"previous\":");
            match &d.previous {
                Some(r) => self.write_plural_rule_set(r),
                None => self.out.push_str("null"),
            }
            self.out.push('}');
        }
        self.out.push_str("],\"metadata_deltas\":[");
        for (i, d) in patch.metadata_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"key\":");
            self.write_str(&d.key);
            self.out.push_str(",\"next\":");
            self.write_opt_str(d.next.as_deref());
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"previous\":");
            self.write_opt_str(d.previous.as_deref());
            self.out.push('}');
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"placeholder_contract_deltas\":[");
        for (i, d) in patch.placeholder_contract_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"message_key\":");
            self.write_str(&d.message_key);
            self.out.push_str(",\"next\":");
            match &d.next {
                Some(c) => self.write_placeholder_contract(c),
                None => self.out.push_str("null"),
            }
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"previous\":");
            match &d.previous {
                Some(c) => self.write_placeholder_contract(c),
                None => self.out.push_str("null"),
            }
            self.out.push('}');
        }
        self.out.push_str("],\"protected_prefix_deltas\":[");
        for (i, d) in patch.protected_prefix_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"op\":");
            self.write_str(d.op.as_str());
            self.out.push_str(",\"prefix\":");
            self.write_str(&d.prefix);
            self.out.push('}');
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u64(u64::from(patch.schema_version));
        self.out.push_str(",\"stats\":{\"added_contracts\":");
        self.write_u64(patch.stats.added_contracts);
        self.out.push_str(",\"added_locales\":");
        self.write_u64(patch.stats.added_locales);
        self.out.push_str(",\"added_protected_prefixes\":");
        self.write_u64(patch.stats.added_protected_prefixes);
        self.out.push_str(",\"base_locale_changed\":");
        self.write_bool(patch.stats.base_locale_changed);
        self.out.push_str(",\"metadata_changes\":");
        self.write_u64(patch.stats.metadata_changes);
        self.out.push_str(",\"removed_contracts\":");
        self.write_u64(patch.stats.removed_contracts);
        self.out.push_str(",\"removed_locales\":");
        self.write_u64(patch.stats.removed_locales);
        self.out.push_str(",\"removed_protected_prefixes\":");
        self.write_u64(patch.stats.removed_protected_prefixes);
        self.out.push_str(",\"updated_contracts\":");
        self.write_u64(patch.stats.updated_contracts);
        self.out.push_str(",\"updated_locales\":");
        self.write_u64(patch.stats.updated_locales);
        self.out.push_str("},\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&patch.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &I18nPluralRuleDeltaRollbackPlan) {
        self.out.push_str("{\"forward_patch_digest_blake3\":");
        self.write_hex32(&plan.forward_patch_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&plan.rollback_digest_blake3);
        self.out.push_str(",\"rollback_patch\":");
        self.write_patch(&plan.rollback_patch);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(plan.schema_version));
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&plan.workspace_id);
        self.out.push('}');
    }
}

// ============================================================================
// Strict Deterministic JSON Parser (Rejects Floats, Duplicate Keys, Unknown Fields)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    String(String),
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

    fn err(&self, reason: impl Into<String>) -> I18nPluralRuleDeltaError {
        I18nPluralRuleDeltaError::DeserializeJson {
            reason: format!("at byte {}: {}", self.pos, reason.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaError> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters"));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.err("unexpected end of JSON"))?;
        match b {
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'0'..=b'9' => Ok(JsonValue::Uint(self.parse_uint()?)),
            b'-' => Err(self.err("negative or floating-point numbers are not permitted")),
            _ => Err(self.err(format!("unexpected byte 0x{b:02x}"))),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), I18nPluralRuleDeltaError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nPluralRuleDeltaError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if let Some(next) = self.peek() {
                if next.is_ascii_digit() {
                    return Err(self.err("leading zeros are not permitted"));
                }
                if matches!(next, b'.' | b'e' | b'E') {
                    return Err(self.err("floating-point numbers are strictly forbidden"));
                }
            }
            return Ok(0);
        }
        let mut acc: u64 = 0;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                let digit = u64::from(b - b'0');
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(digit))
                    .ok_or_else(|| self.err("u64 overflow"))?;
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point numbers are strictly forbidden"));
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected unsigned integer"));
        }
        Ok(acc)
    }

    fn parse_string(&mut self) -> Result<String, I18nPluralRuleDeltaError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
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
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex_u16()?;
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| self.err("invalid unicode scalar in \\uXXXX"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("invalid string escape")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected EOF in string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, I18nPluralRuleDeltaError> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
        let mut val: u16 = 0;
        for &b in slice {
            let nib = hex_nibble(b).map_err(|e| self.err(e))?;
            val = (val << 4) | u16::from(nib);
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaError> {
        if self.depth >= MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, I18nPluralRuleDeltaError> {
        if self.depth >= MAX_JSON_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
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
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

// ============================================================================
// JSON Deserialization Helpers (Deny Unknown Fields)
// ============================================================================

fn json_err(reason: impl Into<String>) -> I18nPluralRuleDeltaError {
    I18nPluralRuleDeltaError::DeserializeJson {
        reason: reason.into(),
    }
}

fn expect_obj<'a>(
    v: &'a JsonValue,
    allowed_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, I18nPluralRuleDeltaError> {
    let JsonValue::Object(map) = v else {
        return Err(json_err("expected JSON object"));
    };
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(json_err(format!("unknown JSON field '{key}'")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a JsonValue, I18nPluralRuleDeltaError> {
    map.get(key)
        .ok_or_else(|| json_err(format!("missing required field '{key}'")))
}

fn as_str(v: &JsonValue, field: &str) -> Result<String, I18nPluralRuleDeltaError> {
    match v {
        JsonValue::String(s) => Ok(s.clone()),
        _ => Err(json_err(format!("field '{field}' must be a string"))),
    }
}

fn as_opt_str(v: &JsonValue, field: &str) -> Result<Option<String>, I18nPluralRuleDeltaError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!("field '{field}' must be string or null"))),
    }
}

fn as_bool(v: &JsonValue, field: &str) -> Result<bool, I18nPluralRuleDeltaError> {
    match v {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("field '{field}' must be a bool"))),
    }
}

fn as_u64(v: &JsonValue, field: &str) -> Result<u64, I18nPluralRuleDeltaError> {
    match v {
        JsonValue::Uint(n) => Ok(*n),
        _ => Err(json_err(format!("field '{field}' must be an unsigned int"))),
    }
}

fn as_u32(v: &JsonValue, field: &str) -> Result<u32, I18nPluralRuleDeltaError> {
    let n = as_u64(v, field)?;
    u32::try_from(n).map_err(|_| json_err(format!("field '{field}' overflows u32")))
}

fn as_opt_u64(v: &JsonValue, field: &str) -> Result<Option<u64>, I18nPluralRuleDeltaError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::Uint(n) => Ok(Some(*n)),
        _ => Err(json_err(format!("field '{field}' must be u64 or null"))),
    }
}

fn as_hex32(v: &JsonValue, field: &str) -> Result<[u8; 32], I18nPluralRuleDeltaError> {
    let s = as_str(v, field)?;
    decode_hex32(&s).map_err(|e| json_err(format!("invalid hex digest '{field}': {e}")))
}

fn as_array<'a>(
    v: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], I18nPluralRuleDeltaError> {
    match v {
        JsonValue::Array(arr) => Ok(arr.as_slice()),
        _ => Err(json_err(format!("field '{field}' must be an array"))),
    }
}

fn parse_plural_rule_set_from_json(
    v: &JsonValue,
) -> Result<LocalePluralRuleSet, I18nPluralRuleDeltaError> {
    let map = expect_obj(v, &["locale", "branches", "protected", "notes"])?;
    let locale = as_str(req_field(map, "locale")?, "locale")?;
    let protected = as_bool(req_field(map, "protected")?, "protected")?;
    let notes = as_opt_str(req_field(map, "notes")?, "notes")?;
    let mut branches = Vec::new();
    for b_val in as_array(req_field(map, "branches")?, "branches")? {
        let b_map = expect_obj(b_val, &["category", "clauses"])?;
        let cat_str = as_str(req_field(b_map, "category")?, "category")?;
        let category = PluralRuleCategory::parse_str(&cat_str).map_err(json_err)?;
        let mut clauses = Vec::new();
        for c_val in as_array(req_field(b_map, "clauses")?, "clauses")? {
            let c_map = expect_obj(c_val, &["conditions"])?;
            let mut conditions = Vec::new();
            for cond_val in as_array(req_field(c_map, "conditions")?, "conditions")? {
                let cond_map = expect_obj(cond_val, &["divisor", "ranges", "negated"])?;
                let divisor = as_opt_u64(req_field(cond_map, "divisor")?, "divisor")?;
                let negated = as_bool(req_field(cond_map, "negated")?, "negated")?;
                let mut ranges = Vec::new();
                for r_val in as_array(req_field(cond_map, "ranges")?, "ranges")? {
                    let r_map = expect_obj(r_val, &["min", "max"])?;
                    ranges.push(PluralIntRange {
                        min: as_u64(req_field(r_map, "min")?, "min")?,
                        max: as_u64(req_field(r_map, "max")?, "max")?,
                    });
                }
                conditions.push(PluralModuloCondition {
                    divisor,
                    ranges,
                    negated,
                });
            }
            clauses.push(PluralPredicateClause { conditions });
        }
        branches.push(PluralRuleBranch { category, clauses });
    }
    Ok(LocalePluralRuleSet {
        locale,
        branches,
        protected,
        notes,
    })
}

fn parse_placeholder_contract_from_json(
    v: &JsonValue,
) -> Result<PlaceholderFormatContract, I18nPluralRuleDeltaError> {
    let map = expect_obj(
        v,
        &[
            "message_key",
            "slots",
            "plural_required",
            "allow_extra_placeholders",
            "protected",
            "tags",
        ],
    )?;
    let message_key = as_str(req_field(map, "message_key")?, "message_key")?;
    let plural_required = as_bool(req_field(map, "plural_required")?, "plural_required")?;
    let allow_extra_placeholders = as_bool(
        req_field(map, "allow_extra_placeholders")?,
        "allow_extra_placeholders",
    )?;
    let protected = as_bool(req_field(map, "protected")?, "protected")?;
    let JsonValue::Object(slots_obj) = req_field(map, "slots")? else {
        return Err(json_err("field 'slots' must be an object"));
    };
    let mut slots = BTreeMap::new();
    for (k, s_val) in slots_obj {
        let s_map = expect_obj(
            s_val,
            &[
                "name",
                "value_type",
                "required",
                "plural_driver",
                "format_hint",
            ],
        )?;
        let vt_str = as_str(req_field(s_map, "value_type")?, "value_type")?;
        let value_type = PlaceholderValueType::parse_str(&vt_str).map_err(json_err)?;
        slots.insert(
            k.clone(),
            PlaceholderSlotSpec {
                name: as_str(req_field(s_map, "name")?, "name")?,
                value_type,
                required: as_bool(req_field(s_map, "required")?, "required")?,
                plural_driver: as_bool(req_field(s_map, "plural_driver")?, "plural_driver")?,
                format_hint: as_opt_str(req_field(s_map, "format_hint")?, "format_hint")?,
            },
        );
    }
    let mut tags = BTreeSet::new();
    for t_val in as_array(req_field(map, "tags")?, "tags")? {
        tags.insert(as_str(t_val, "tags[]")?);
    }
    Ok(PlaceholderFormatContract {
        message_key,
        slots,
        plural_required,
        allow_extra_placeholders,
        protected,
        tags,
    })
}

fn parse_snapshot_from_json(
    v: &JsonValue,
) -> Result<I18nPluralRuleSnapshot, I18nPluralRuleDeltaError> {
    let map = expect_obj(
        v,
        &[
            "schema_version",
            "workspace_id",
            "revision",
            "base_locale",
            "protected_key_prefixes",
            "plural_rules",
            "placeholder_contracts",
            "metadata",
            "snapshot_digest_blake3",
        ],
    )?;
    let schema_version = as_u32(req_field(map, "schema_version")?, "schema_version")?;
    let workspace_id = as_str(req_field(map, "workspace_id")?, "workspace_id")?;
    let revision = as_u64(req_field(map, "revision")?, "revision")?;
    let base_locale = as_str(req_field(map, "base_locale")?, "base_locale")?;
    let mut protected_key_prefixes = BTreeSet::new();
    for p_val in as_array(
        req_field(map, "protected_key_prefixes")?,
        "protected_key_prefixes",
    )? {
        protected_key_prefixes.insert(as_str(p_val, "protected_key_prefixes[]")?);
    }
    let JsonValue::Object(rules_obj) = req_field(map, "plural_rules")? else {
        return Err(json_err("field 'plural_rules' must be an object"));
    };
    let mut plural_rules = BTreeMap::new();
    for (k, r_val) in rules_obj {
        plural_rules.insert(k.clone(), parse_plural_rule_set_from_json(r_val)?);
    }
    let JsonValue::Object(contracts_obj) = req_field(map, "placeholder_contracts")? else {
        return Err(json_err("field 'placeholder_contracts' must be an object"));
    };
    let mut placeholder_contracts = BTreeMap::new();
    for (k, c_val) in contracts_obj {
        placeholder_contracts.insert(k.clone(), parse_placeholder_contract_from_json(c_val)?);
    }
    let JsonValue::Object(meta_obj) = req_field(map, "metadata")? else {
        return Err(json_err("field 'metadata' must be an object"));
    };
    let mut metadata = BTreeMap::new();
    for (k, m_val) in meta_obj {
        metadata.insert(k.clone(), as_str(m_val, k)?);
    }
    let snapshot_digest_blake3 = as_hex32(
        req_field(map, "snapshot_digest_blake3")?,
        "snapshot_digest_blake3",
    )?;
    Ok(I18nPluralRuleSnapshot {
        schema_version,
        workspace_id,
        revision,
        base_locale,
        protected_key_prefixes,
        plural_rules,
        placeholder_contracts,
        metadata,
        snapshot_digest_blake3,
    })
}

fn parse_patch_from_json(
    v: &JsonValue,
) -> Result<I18nPluralRuleDeltaPatch, I18nPluralRuleDeltaError> {
    let map = expect_obj(
        v,
        &[
            "schema_version",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_digest_blake3",
            "target_digest_blake3",
            "base_locale_delta",
            "protected_prefix_deltas",
            "locale_rule_deltas",
            "placeholder_contract_deltas",
            "metadata_deltas",
            "stats",
            "payload_digest_blake3",
            "patch_digest_blake3",
        ],
    )?;
    let schema_version = as_u32(req_field(map, "schema_version")?, "schema_version")?;
    let workspace_id = as_str(req_field(map, "workspace_id")?, "workspace_id")?;
    let base_revision = as_u64(req_field(map, "base_revision")?, "base_revision")?;
    let target_revision = as_u64(req_field(map, "target_revision")?, "target_revision")?;
    let base_digest_blake3 = as_hex32(req_field(map, "base_digest_blake3")?, "base_digest_blake3")?;
    let target_digest_blake3 = as_hex32(
        req_field(map, "target_digest_blake3")?,
        "target_digest_blake3",
    )?;
    let base_locale_delta = match req_field(map, "base_locale_delta")? {
        JsonValue::Null => None,
        other => {
            let d_map = expect_obj(other, &["previous", "next"])?;
            Some(PluralBaseLocaleDelta {
                previous: as_str(req_field(d_map, "previous")?, "previous")?,
                next: as_str(req_field(d_map, "next")?, "next")?,
            })
        }
    };
    let mut protected_prefix_deltas = Vec::new();
    for item in as_array(
        req_field(map, "protected_prefix_deltas")?,
        "protected_prefix_deltas",
    )? {
        let d_map = expect_obj(item, &["op", "prefix"])?;
        let op = I18nPluralRuleDeltaOpKind::parse_str(&as_str(req_field(d_map, "op")?, "op")?)
            .map_err(json_err)?;
        protected_prefix_deltas.push(ProtectedKeyPrefixDelta {
            op,
            prefix: as_str(req_field(d_map, "prefix")?, "prefix")?,
        });
    }
    let mut locale_rule_deltas = Vec::new();
    for item in as_array(req_field(map, "locale_rule_deltas")?, "locale_rule_deltas")? {
        let d_map = expect_obj(item, &["op", "locale", "previous", "next"])?;
        let op = I18nPluralRuleDeltaOpKind::parse_str(&as_str(req_field(d_map, "op")?, "op")?)
            .map_err(json_err)?;
        let previous = match req_field(d_map, "previous")? {
            JsonValue::Null => None,
            other => Some(parse_plural_rule_set_from_json(other)?),
        };
        let next = match req_field(d_map, "next")? {
            JsonValue::Null => None,
            other => Some(parse_plural_rule_set_from_json(other)?),
        };
        locale_rule_deltas.push(LocalePluralRuleDelta {
            op,
            locale: as_str(req_field(d_map, "locale")?, "locale")?,
            previous,
            next,
        });
    }
    let mut placeholder_contract_deltas = Vec::new();
    for item in as_array(
        req_field(map, "placeholder_contract_deltas")?,
        "placeholder_contract_deltas",
    )? {
        let d_map = expect_obj(item, &["op", "message_key", "previous", "next"])?;
        let op = I18nPluralRuleDeltaOpKind::parse_str(&as_str(req_field(d_map, "op")?, "op")?)
            .map_err(json_err)?;
        let previous = match req_field(d_map, "previous")? {
            JsonValue::Null => None,
            other => Some(parse_placeholder_contract_from_json(other)?),
        };
        let next = match req_field(d_map, "next")? {
            JsonValue::Null => None,
            other => Some(parse_placeholder_contract_from_json(other)?),
        };
        placeholder_contract_deltas.push(PlaceholderContractDelta {
            op,
            message_key: as_str(req_field(d_map, "message_key")?, "message_key")?,
            previous,
            next,
        });
    }
    let mut metadata_deltas = Vec::new();
    for item in as_array(req_field(map, "metadata_deltas")?, "metadata_deltas")? {
        let d_map = expect_obj(item, &["op", "key", "previous", "next"])?;
        let op = I18nPluralRuleDeltaOpKind::parse_str(&as_str(req_field(d_map, "op")?, "op")?)
            .map_err(json_err)?;
        metadata_deltas.push(PluralMetadataDelta {
            op,
            key: as_str(req_field(d_map, "key")?, "key")?,
            previous: as_opt_str(req_field(d_map, "previous")?, "previous")?,
            next: as_opt_str(req_field(d_map, "next")?, "next")?,
        });
    }
    let s_map = expect_obj(
        req_field(map, "stats")?,
        &[
            "base_locale_changed",
            "added_locales",
            "updated_locales",
            "removed_locales",
            "added_contracts",
            "updated_contracts",
            "removed_contracts",
            "added_protected_prefixes",
            "removed_protected_prefixes",
            "metadata_changes",
        ],
    )?;
    let stats = I18nPluralRuleDeltaStats {
        base_locale_changed: as_bool(
            req_field(s_map, "base_locale_changed")?,
            "base_locale_changed",
        )?,
        added_locales: as_u64(req_field(s_map, "added_locales")?, "added_locales")?,
        updated_locales: as_u64(req_field(s_map, "updated_locales")?, "updated_locales")?,
        removed_locales: as_u64(req_field(s_map, "removed_locales")?, "removed_locales")?,
        added_contracts: as_u64(req_field(s_map, "added_contracts")?, "added_contracts")?,
        updated_contracts: as_u64(req_field(s_map, "updated_contracts")?, "updated_contracts")?,
        removed_contracts: as_u64(req_field(s_map, "removed_contracts")?, "removed_contracts")?,
        added_protected_prefixes: as_u64(
            req_field(s_map, "added_protected_prefixes")?,
            "added_protected_prefixes",
        )?,
        removed_protected_prefixes: as_u64(
            req_field(s_map, "removed_protected_prefixes")?,
            "removed_protected_prefixes",
        )?,
        metadata_changes: as_u64(req_field(s_map, "metadata_changes")?, "metadata_changes")?,
    };
    let payload_digest_blake3 = as_hex32(
        req_field(map, "payload_digest_blake3")?,
        "payload_digest_blake3",
    )?;
    let patch_digest_blake3 = as_hex32(
        req_field(map, "patch_digest_blake3")?,
        "patch_digest_blake3",
    )?;
    Ok(I18nPluralRuleDeltaPatch {
        schema_version,
        workspace_id,
        base_revision,
        target_revision,
        base_digest_blake3,
        target_digest_blake3,
        base_locale_delta,
        protected_prefix_deltas,
        locale_rule_deltas,
        placeholder_contract_deltas,
        metadata_deltas,
        stats,
        payload_digest_blake3,
        patch_digest_blake3,
    })
}

fn parse_rollback_plan_from_json(
    v: &JsonValue,
) -> Result<I18nPluralRuleDeltaRollbackPlan, I18nPluralRuleDeltaError> {
    let map = expect_obj(
        v,
        &[
            "schema_version",
            "workspace_id",
            "forward_patch_digest_blake3",
            "rollback_patch",
            "rollback_digest_blake3",
        ],
    )?;
    Ok(I18nPluralRuleDeltaRollbackPlan {
        schema_version: as_u32(req_field(map, "schema_version")?, "schema_version")?,
        workspace_id: as_str(req_field(map, "workspace_id")?, "workspace_id")?,
        forward_patch_digest_blake3: as_hex32(
            req_field(map, "forward_patch_digest_blake3")?,
            "forward_patch_digest_blake3",
        )?,
        rollback_patch: parse_patch_from_json(req_field(map, "rollback_patch")?)?,
        rollback_digest_blake3: as_hex32(
            req_field(map, "rollback_digest_blake3")?,
            "rollback_digest_blake3",
        )?,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn en_us_rule() -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: "en-US".to_owned(),
            branches: vec![
                PluralRuleBranch::new(
                    PluralRuleCategory::One,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::exact(1),
                    ])],
                ),
                PluralRuleBranch::other_fallback(),
            ],
            protected: true,
            notes: Some("English cardinal".to_owned()),
        }
    }

    fn ru_ru_rule() -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: "ru-RU".to_owned(),
            branches: vec![
                PluralRuleBranch::new(
                    PluralRuleCategory::One,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::mod_in(10, vec![PluralIntRange::single(1)]),
                        PluralModuloCondition::mod_not_in(100, vec![PluralIntRange::single(11)]),
                    ])],
                ),
                PluralRuleBranch::new(
                    PluralRuleCategory::Few,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::mod_in(10, vec![PluralIntRange::inclusive(2, 4)]),
                        PluralModuloCondition::mod_not_in(
                            100,
                            vec![PluralIntRange::inclusive(12, 14)],
                        ),
                    ])],
                ),
                PluralRuleBranch::other_fallback(),
            ],
            protected: false,
            notes: Some("Russian cardinal".to_owned()),
        }
    }

    #[test]
    fn plural_rule_classification_is_deterministic() {
        let en = en_us_rule();
        assert_eq!(en.classify(0), PluralRuleCategory::Other);
        assert_eq!(en.classify(1), PluralRuleCategory::One);
        assert_eq!(en.classify(2), PluralRuleCategory::Other);

        let ru = ru_ru_rule();
        assert_eq!(ru.classify(1), PluralRuleCategory::One);
        assert_eq!(ru.classify(21), PluralRuleCategory::One);
        assert_eq!(ru.classify(11), PluralRuleCategory::Other);
        assert_eq!(ru.classify(2), PluralRuleCategory::Few);
        assert_eq!(ru.classify(24), PluralRuleCategory::Few);
        assert_eq!(ru.classify(12), PluralRuleCategory::Other);
        assert_eq!(ru.classify(5), PluralRuleCategory::Other);
    }

    #[test]
    fn placeholder_template_parser_and_validator() {
        let mut slots = BTreeMap::new();
        slots.insert(
            "count".to_owned(),
            PlaceholderSlotSpec {
                name: "count".to_owned(),
                value_type: PlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: Some("uint".to_owned()),
            },
        );
        slots.insert(
            "actor".to_owned(),
            PlaceholderSlotSpec {
                name: "actor".to_owned(),
                value_type: PlaceholderValueType::String,
                required: false,
                plural_driver: false,
                format_hint: None,
            },
        );
        let contract = PlaceholderFormatContract {
            message_key: "ui.hud.kills".to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected: true,
            tags: BTreeSet::new(),
        };
        assert!(contract.validate().is_ok());
        assert!(
            contract
                .validate_template("{actor} scored {count:uint} kills {{ok}}")
                .is_ok()
        );
        assert!(contract.validate_template("{count} kills").is_ok());
        assert!(contract.validate_template("{actor} scored kills").is_err());
        assert!(contract.validate_template("{count:str} kills").is_err());
        assert!(contract.validate_template("{count} {unknown}").is_err());
    }

    #[test]
    fn json_parser_rejects_floats_duplicate_keys_and_unknown_fields() {
        let snap = I18nPluralRuleSnapshot::builder("game-main", "en-us")
            .revision(1)
            .with_plural_rule_set(en_us_rule())
            .build()
            .expect("build snapshot");
        let json = snap.to_json().expect("to_json");
        let roundtrip = I18nPluralRuleSnapshot::from_json_str(&json).expect("from_json");
        assert_eq!(snap, roundtrip);

        let with_float = json.replace("\"revision\":1", "\"revision\":1.5");
        assert!(I18nPluralRuleSnapshot::from_json_str(&with_float).is_err());

        let with_dup = json.replace("\"revision\":1", "\"revision\":1,\"revision\":1");
        assert!(I18nPluralRuleSnapshot::from_json_str(&with_dup).is_err());

        let with_unknown = json.replace("\"revision\":1", "\"revision\":1,\"rogue\":true");
        assert!(I18nPluralRuleSnapshot::from_json_str(&with_unknown).is_err());
    }
}

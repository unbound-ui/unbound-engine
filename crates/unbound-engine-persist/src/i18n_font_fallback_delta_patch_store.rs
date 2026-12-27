//! 多语言字体回退链增量补丁原子存储引擎（Spec #297 Persist 轨道）。
//!
//! 本模块提供面向多语言字体回退链（locale / script / fallback chain）的确定性增量补丁原子存储引擎：
//! - **确定性铁律**：零浮点运算、零墙钟依赖，全量采用 `BTreeMap` / `BTreeSet` 与纯整数基点（bps），
//!   强制 `#[serde(deny_unknown_fields)]`，确保跨平台序列化与摘要逐字节一致。
//! - **双层 BLAKE3 摘要与两阶段审批门禁**：
//!   - 内层内容摘要（`content_blake3_hex`）：域分离覆盖基线引用、目标头部变更与四类增量表；
//!   - 外层状态链摘要（`state_chain_blake3_hex`）：域分离绑定前驱状态链摘要（`parent_state_chain_blake3_hex`）、
//!     单调逻辑序号 `seq`、`patch_id`、逻辑刻度 `logical_tick`、回滚审计溯源与内层内容摘要；
//!   - 两阶段审批令牌（[`I18nFontFallbackApprovalChallenge`] -> [`I18nFontFallbackApprovalToken`]）：
//!     审批令牌通过域分离 BLAKE3 强绑定双层摘要与前驱状态链，未批准或摘要不匹配的补丁无法提交落盘。
//! - **原子落盘、故障注入与崩溃恢复**：采用 `.tmp` 写入 + `sync_all` + `.bak` 轮转备份 + 原子替换 + 回读校验，
//!   提供可注入故障钩子（写临时文件失败、fsync 失败、替换前中断、替换失败回滚、主文件损坏/半写崩溃），
//!   支持 [`I18nFontFallbackLoadPolicy::SafeRecover`]（自动从 `.bak` / 有效历史恢复并记录诊断事件与隔离坏文件）
//!   与 [`I18nFontFallbackLoadPolicy::Strict`]（拒绝静默回退并显式报错）两种加载策略。
//! - **有界历史环与可审计回滚**：支持可配置上限的有界历史环形缓冲（超限时按最旧 `seq` 确定性裁剪），
//!   支持按 `seq` 或 `patch_id` 原子回滚，回滚本身生成带 `rollback_of_seq` / `rollback_of_patch_id` 溯源的新变更记录。
//! - **结构化 Diff**：支持基线与增量补丁合并前后的结构化 Diff（按 locale / script / fallback chain / font 条目精确展示增删改）
//!   以及历史环中任意两版记录的结构化差异比对。
//! - **规范序列化往返**：支持规范 LF 换行 RON 持久化与手写确定性 JSON 导出/导入往返（零额外依赖），
//!   二次往返逐字节一致，并严格拒绝 JSON 浮点、重复键与未知字段。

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
use crate::i18n_font_fallback_store::validate_i18n_font_virtual_path;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 多语言字体回退链增量补丁快照 Schema 版本号。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// 存储默认子目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_font_fallback_delta_patches";
/// 当前活跃增量补丁快照文件名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_font_fallback_delta_patch.ron";
/// 有界历史环子目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离区子目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 快照文件扩展名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 原子写入临时文件后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 活跃快照轮转备份后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 损坏文件隔离后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";
/// 默认历史环最大保留条数。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史环硬上限。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离区最大保留条数。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区硬上限。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单文件最大允许字节数（4 MiB）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单补丁最大变更条目总数。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单条回退链允许最大长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN: usize = 32;
/// 标识最小长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 标识最大长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 备注/原因最大字节长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN: usize = 256;
/// 纯整数基点满值（100.00% = 10_000 bps）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE: u32 = 10_000;
/// 创世前驱状态链摘要（64 位零十六进制）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
/// 基线快照 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_baseline.v1\0";
/// 增量补丁内层内容 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.content.v1\0";
/// 增量补丁外层状态链 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_STATE_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.state_chain.v1\0";
/// 两阶段审批令牌 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_APPROVAL_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.approval.v1\0";
/// 结构化差异 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.diff.v1\0";

const MIN_WEIGHT_CLASS: u16 = 1;
const MAX_WEIGHT_CLASS: u16 = 1000;
const MIN_SIZE_ADJUST_BPS: u32 = 5_000;
const MAX_SIZE_ADJUST_BPS: u32 = 20_000;
const MAX_FAMILY_NAME_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 多语言脚本类别（对齐上游 Assets `FontScript` 并补充 Emoji）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackDeltaScript {
    /// 拉丁文。
    Latin,
    /// 简体中文汉字。
    HanSimplified,
    /// 繁体中文汉字。
    HanTraditional,
    /// 日文假名与汉字。
    Japanese,
    /// 韩文谚文。
    Korean,
    /// 阿拉伯文（RTL）。
    Arabic,
    /// 希伯来文（RTL）。
    Hebrew,
    /// 西里尔文。
    Cyrillic,
    /// 希腊文。
    Greek,
    /// 天城文。
    Devanagari,
    /// 泰文。
    Thai,
    /// Emoji 表情符号。
    Emoji,
    /// 技术与数学符号。
    Symbols,
    /// 通用脚本。
    Common,
}

impl I18nFontFallbackDeltaScript {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "Latin",
            Self::HanSimplified => "HanSimplified",
            Self::HanTraditional => "HanTraditional",
            Self::Japanese => "Japanese",
            Self::Korean => "Korean",
            Self::Arabic => "Arabic",
            Self::Hebrew => "Hebrew",
            Self::Cyrillic => "Cyrillic",
            Self::Greek => "Greek",
            Self::Devanagari => "Devanagari",
            Self::Thai => "Thai",
            Self::Emoji => "Emoji",
            Self::Symbols => "Symbols",
            Self::Common => "Common",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Latin" => Some(Self::Latin),
            "HanSimplified" => Some(Self::HanSimplified),
            "HanTraditional" => Some(Self::HanTraditional),
            "Japanese" => Some(Self::Japanese),
            "Korean" => Some(Self::Korean),
            "Arabic" => Some(Self::Arabic),
            "Hebrew" => Some(Self::Hebrew),
            "Cyrillic" => Some(Self::Cyrillic),
            "Greek" => Some(Self::Greek),
            "Devanagari" => Some(Self::Devanagari),
            "Thai" => Some(Self::Thai),
            "Emoji" => Some(Self::Emoji),
            "Symbols" => Some(Self::Symbols),
            "Common" => Some(Self::Common),
            _ => None,
        }
    }
}

impl fmt::Display for I18nFontFallbackDeltaScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 字体在回退链中的角色定位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackDeltaRole {
    /// 首选主字体。
    Primary,
    /// 脚本回退字体。
    ScriptFallback,
    /// 符号/Emoji 回退字体。
    SymbolFallback,
    /// 最终兜底字体（Last Resort）。
    LastResort,
}

impl I18nFontFallbackDeltaRole {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::ScriptFallback => "ScriptFallback",
            Self::SymbolFallback => "SymbolFallback",
            Self::LastResort => "LastResort",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Primary" => Some(Self::Primary),
            "ScriptFallback" => Some(Self::ScriptFallback),
            "SymbolFallback" => Some(Self::SymbolFallback),
            "LastResort" => Some(Self::LastResort),
            _ => None,
        }
    }
}

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改既有条目。
    Modify,
    /// 移除既有条目。
    Remove,
}

impl I18nFontFallbackDeltaOpKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Modify" => Some(Self::Modify),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 字体注册条目（纯整数参数、规范虚拟路径与防篡改 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaFontEntry {
    /// 字体唯一标识（如 `noto-sans-cjk-sc`）。
    pub font_id: String,
    /// 字体族名称（如 `Noto Sans CJK SC`）。
    pub family_name: String,
    /// 规范化虚拟资产路径（如 `fonts/cjk/NotoSansCJKsc-Regular.otf`）。
    pub asset_virtual_path: String,
    /// 字体角色定位。
    pub role: I18nFontFallbackDeltaRole,
    /// 字重等级（`1..=1000`）。
    pub weight_class: u16,
    /// 是否斜体。
    pub italic: bool,
    /// 相对字号缩放基点（`5_000..=20_000`，`10_000` 为 100.00%）。
    pub size_adjust_bps: u32,
    /// 支持的脚本集合（确定性排序）。
    pub scripts: BTreeSet<I18nFontFallbackDeltaScript>,
    /// 优先服务的规范 BCP-47 区域语言集合（确定性排序）。
    pub locales: BTreeSet<String>,
    /// 最低字形覆盖率基点（`0..=10_000`）。
    pub min_coverage_bps: u32,
    /// 字体文件 64 位小写十六进制 BLAKE3 摘要。
    pub font_blake3_hex: String,
}

impl I18nFontFallbackDeltaFontEntry {
    /// 构造并校验一条字体注册条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        font_id: impl Into<String>,
        family_name: impl Into<String>,
        asset_virtual_path: impl AsRef<str>,
        role: I18nFontFallbackDeltaRole,
        weight_class: u16,
        italic: bool,
        size_adjust_bps: u32,
        scripts: BTreeSet<I18nFontFallbackDeltaScript>,
        locales: BTreeSet<String>,
        min_coverage_bps: u32,
        font_blake3_hex: impl Into<String>,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        let norm_path =
            validate_i18n_font_virtual_path(asset_virtual_path.as_ref()).map_err(|err| {
                I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("invalid asset_virtual_path: {err}"),
                }
            })?;
        let mut norm_locales = BTreeSet::new();
        for loc in locales {
            let canonical = validate_locale_field("font.locales", &loc)?;
            norm_locales.insert(canonical);
        }
        let entry = Self {
            font_id: font_id.into(),
            family_name: family_name.into(),
            asset_virtual_path: norm_path,
            role,
            weight_class,
            italic,
            size_adjust_bps,
            scripts,
            locales: norm_locales,
            min_coverage_bps,
            font_blake3_hex: font_blake3_hex.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验字体注册条目合法性。
    pub fn validate(&self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        validate_slug_id("font_id", &self.font_id)?;
        if self.family_name.is_empty()
            || self.family_name.len() > MAX_FAMILY_NAME_LEN
            || self.family_name.trim() != self.family_name
            || self.family_name.chars().any(char::is_control)
        {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "font '{}' has invalid family_name '{}'",
                    self.font_id, self.family_name
                ),
            });
        }
        let norm_path =
            validate_i18n_font_virtual_path(&self.asset_virtual_path).map_err(|err| {
                I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("font '{}' invalid asset_virtual_path: {err}", self.font_id),
                }
            })?;
        if norm_path != self.asset_virtual_path {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "font '{}' asset_virtual_path '{}' is not canonical '{}'",
                    self.font_id, self.asset_virtual_path, norm_path
                ),
            });
        }
        if !(MIN_WEIGHT_CLASS..=MAX_WEIGHT_CLASS).contains(&self.weight_class) {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "font '{}' weight_class {} out of range {}..={}",
                    self.font_id, self.weight_class, MIN_WEIGHT_CLASS, MAX_WEIGHT_CLASS
                ),
            });
        }
        if !(MIN_SIZE_ADJUST_BPS..=MAX_SIZE_ADJUST_BPS).contains(&self.size_adjust_bps) {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "font '{}' size_adjust_bps {} out of range {}..={}",
                    self.font_id, self.size_adjust_bps, MIN_SIZE_ADJUST_BPS, MAX_SIZE_ADJUST_BPS
                ),
            });
        }
        if self.min_coverage_bps > I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "font '{}' min_coverage_bps {} exceeds {}",
                    self.font_id, self.min_coverage_bps, I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE
                ),
            });
        }
        if self.scripts.is_empty() {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("font '{}' must declare at least one script", self.font_id),
            });
        }
        for loc in &self.locales {
            let canonical = validate_locale_field("font.locales", loc)?;
            if &canonical != loc {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "font '{}' locale '{}' is not canonical '{}'",
                        self.font_id, loc, canonical
                    ),
                });
            }
        }
        validate_digest_hex("font_blake3_hex", &self.font_blake3_hex)?;
        Ok(())
    }
}

/// 多语言字体回退链完整基线快照（增量补丁的应用目标与 Diff 基准）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackBaseline {
    /// 基线唯一标识。
    pub baseline_id: String,
    /// 基线单调逻辑序号。
    pub sequence: u64,
    /// 默认区域语言标签（规范化 BCP-47）。
    pub default_locale: String,
    /// 可选默认兜底字体 ID。
    pub default_fallback_font_id: Option<String>,
    /// 已注册字体表（按 `font_id` 确定性排序）。
    pub fonts: BTreeMap<String, I18nFontFallbackDeltaFontEntry>,
    /// 区域语言字体回退链（`locale -> [font_id]`）。
    pub locale_chains: BTreeMap<String, Vec<String>>,
    /// 脚本字体回退链（`script -> [font_id]`）。
    pub script_chains: BTreeMap<I18nFontFallbackDeltaScript, Vec<String>>,
    /// 区域语言间回退链（`locale -> [fallback_locale]`，无环、无自引用）。
    pub locale_fallback_chains: BTreeMap<String, Vec<String>>,
    /// 全局兜底字体链（`[font_id]`）。
    pub global_fallbacks: Vec<String>,
    /// 基线域分离 BLAKE3 摘要（64 位小写十六进制）。
    pub baseline_blake3_hex: String,
}

impl I18nFontFallbackBaseline {
    /// 构造并校验基线快照，自动规范化语言标签并计算 `baseline_blake3_hex`。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        baseline_id: impl Into<String>,
        sequence: u64,
        default_locale: impl AsRef<str>,
        default_fallback_font_id: Option<String>,
        fonts: BTreeMap<String, I18nFontFallbackDeltaFontEntry>,
        locale_chains: BTreeMap<String, Vec<String>>,
        script_chains: BTreeMap<I18nFontFallbackDeltaScript, Vec<String>>,
        locale_fallback_chains: BTreeMap<String, Vec<String>>,
        global_fallbacks: Vec<String>,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        let default_locale = validate_locale_field("default_locale", default_locale.as_ref())?;
        let mut norm_locale_chains = BTreeMap::new();
        for (loc, chain) in locale_chains {
            let canonical = validate_locale_field("locale_chains", &loc)?;
            if norm_locale_chains
                .insert(canonical.clone(), chain)
                .is_some()
            {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("duplicate canonical locale '{canonical}' in locale_chains"),
                });
            }
        }
        let mut norm_fallback_chains = BTreeMap::new();
        for (loc, chain) in locale_fallback_chains {
            let canonical = validate_locale_field("locale_fallback_chains", &loc)?;
            let mut norm_chain = Vec::with_capacity(chain.len());
            for target in chain {
                norm_chain.push(validate_locale_field("locale_fallback_chains[]", &target)?);
            }
            if norm_fallback_chains
                .insert(canonical.clone(), norm_chain)
                .is_some()
            {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "duplicate canonical locale '{canonical}' in locale_fallback_chains"
                    ),
                });
            }
        }

        let mut baseline = Self {
            baseline_id: baseline_id.into(),
            sequence,
            default_locale,
            default_fallback_font_id,
            fonts,
            locale_chains: norm_locale_chains,
            script_chains,
            locale_fallback_chains: norm_fallback_chains,
            global_fallbacks,
            baseline_blake3_hex: String::new(),
        };
        baseline.baseline_blake3_hex = baseline.compute_baseline_blake3_hex();
        baseline.validate()?;
        Ok(baseline)
    }

    /// 计算域分离基线 BLAKE3 摘要。
    #[must_use]
    pub fn compute_baseline_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_FONT_FALLBACK_DELTA_PATCH_BASELINE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.baseline_id);
        hasher.update(&self.sequence.to_le_bytes());
        hash_str(&mut hasher, &self.default_locale);
        hash_opt_str(&mut hasher, self.default_fallback_font_id.as_deref());

        hasher.update(&(self.fonts.len() as u64).to_le_bytes());
        for (k, font) in &self.fonts {
            hash_str(&mut hasher, k);
            hash_font_entry(&mut hasher, font);
        }

        hasher.update(&(self.locale_chains.len() as u64).to_le_bytes());
        for (loc, chain) in &self.locale_chains {
            hash_str(&mut hasher, loc);
            hash_str_slice(&mut hasher, chain);
        }

        hasher.update(&(self.script_chains.len() as u64).to_le_bytes());
        for (script, chain) in &self.script_chains {
            hash_str(&mut hasher, script.as_str());
            hash_str_slice(&mut hasher, chain);
        }

        hasher.update(&(self.locale_fallback_chains.len() as u64).to_le_bytes());
        for (loc, chain) in &self.locale_fallback_chains {
            hash_str(&mut hasher, loc);
            hash_str_slice(&mut hasher, chain);
        }

        hash_str_slice(&mut hasher, &self.global_fallbacks);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验基线结构合法性、引用完整性、无环约束与 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        validate_slug_id("baseline_id", &self.baseline_id)?;
        let norm_default = validate_locale_field("default_locale", &self.default_locale)?;
        if norm_default != self.default_locale {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "default_locale '{}' is not canonical '{}'",
                    self.default_locale, norm_default
                ),
            });
        }
        for (key, font) in &self.fonts {
            if key != &font.font_id {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "fonts map key '{key}' does not match font_id '{}'",
                        font.font_id
                    ),
                });
            }
            font.validate()?;
        }
        if let Some(default_font) = &self.default_fallback_font_id {
            validate_slug_id("default_fallback_font_id", default_font)?;
            if !self.fonts.contains_key(default_font) {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "default_fallback_font_id '{default_font}' not found in fonts registry"
                    ),
                });
            }
        }
        for (loc, chain) in &self.locale_chains {
            let norm = validate_locale_field("locale_chains", loc)?;
            if &norm != loc {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("locale_chains key '{loc}' is not canonical '{norm}'"),
                });
            }
            validate_font_id_chain("locale_chains", loc, chain, Some(&self.fonts))?;
        }
        for (script, chain) in &self.script_chains {
            validate_font_id_chain("script_chains", script.as_str(), chain, Some(&self.fonts))?;
        }
        validate_font_id_chain(
            "global_fallbacks",
            "global",
            &self.global_fallbacks,
            Some(&self.fonts),
        )?;
        validate_locale_fallback_chains_acyclic(&self.locale_fallback_chains)?;

        validate_digest_hex("baseline_blake3_hex", &self.baseline_blake3_hex)?;
        let expected = self.compute_baseline_blake3_hex();
        if self.baseline_blake3_hex != expected {
            return Err(
                I18nFontFallbackDeltaPatchStoreError::BaselineDigestMismatch {
                    expected,
                    actual: self.baseline_blake3_hex.clone(),
                },
            );
        }
        Ok(())
    }
}

/// 字体注册条目增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontEntryDelta {
    /// 目标字体 ID。
    pub font_id: String,
    /// 操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 变更前条目（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub before: Option<I18nFontFallbackDeltaFontEntry>,
    /// 变更后条目（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub after: Option<I18nFontFallbackDeltaFontEntry>,
    /// 变更原因。
    pub reason: String,
}

/// 区域语言字体回退链增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleChainDelta {
    /// 目标规范 BCP-47 区域语言标签。
    pub locale_tag: String,
    /// 操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 变更前回退链。
    pub before_chain: Option<Vec<String>>,
    /// 变更后回退链。
    pub after_chain: Option<Vec<String>>,
    /// 变更原因。
    pub reason: String,
}

/// 脚本字体回退链增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nScriptChainDelta {
    /// 目标脚本类别。
    pub script: I18nFontFallbackDeltaScript,
    /// 操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 变更前回退链。
    pub before_chain: Option<Vec<String>>,
    /// 变更后回退链。
    pub after_chain: Option<Vec<String>>,
    /// 变更原因。
    pub reason: String,
}

/// 区域语言间回退链增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleFallbackChainDelta {
    /// 源区域语言标签。
    pub locale_tag: String,
    /// 操作类型。
    pub op: I18nFontFallbackDeltaOpKind,
    /// 变更前语言回退链。
    pub before_locales: Option<Vec<String>>,
    /// 变更后语言回退链。
    pub after_locales: Option<Vec<String>>,
    /// 变更原因。
    pub reason: String,
}

/// 补丁增量统计计数（纯整数）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaStats {
    /// 新增字体数。
    pub fonts_added: u32,
    /// 修改字体数。
    pub fonts_modified: u32,
    /// 移除字体数。
    pub fonts_removed: u32,
    /// 新增区域字体链数。
    pub locale_chains_added: u32,
    /// 修改区域字体链数。
    pub locale_chains_modified: u32,
    /// 移除区域字体链数。
    pub locale_chains_removed: u32,
    /// 新增脚本字体链数。
    pub script_chains_added: u32,
    /// 修改脚本字体链数。
    pub script_chains_modified: u32,
    /// 移除脚本字体链数。
    pub script_chains_removed: u32,
    /// 新增区域语言回退链数。
    pub locale_fallback_chains_added: u32,
    /// 修改区域语言回退链数。
    pub locale_fallback_chains_modified: u32,
    /// 移除区域语言回退链数。
    pub locale_fallback_chains_removed: u32,
    /// 变更条目总数。
    pub total_deltas: u32,
}

/// 两阶段审批第一阶段：审批挑战（强绑定待提交记录的双层 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackApprovalChallenge {
    /// 目标补丁 ID。
    pub patch_id: String,
    /// 目标单调序号。
    pub seq: u64,
    /// 预期前驱状态链摘要。
    pub parent_state_chain_blake3_hex: String,
    /// 内层内容摘要。
    pub content_blake3_hex: String,
    /// 外层状态链摘要。
    pub state_chain_blake3_hex: String,
}

impl I18nFontFallbackApprovalChallenge {
    /// 从已校验的待提交补丁记录生成第一阶段审批挑战。
    pub fn from_record(
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        record.validate_without_approval()?;
        Ok(Self {
            patch_id: record.patch_id.clone(),
            seq: record.seq,
            parent_state_chain_blake3_hex: record.parent_state_chain_blake3_hex.clone(),
            content_blake3_hex: record.content_blake3_hex.clone(),
            state_chain_blake3_hex: record.state_chain_blake3_hex.clone(),
        })
    }
}

/// 两阶段审批第二阶段：审批令牌（域分离 BLAKE3 签名绑定双层摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackApprovalToken {
    /// 审批人/审批通道标识。
    pub approver_id: String,
    /// 审批逻辑刻度（零墙钟）。
    pub approved_tick: u64,
    /// 绑定的补丁 ID。
    pub patch_id: String,
    /// 绑定的逻辑序号。
    pub seq: u64,
    /// 绑定的前驱状态链摘要。
    pub parent_state_chain_blake3_hex: String,
    /// 绑定的内层内容摘要。
    pub content_blake3_hex: String,
    /// 绑定的外层状态链摘要。
    pub state_chain_blake3_hex: String,
    /// 审批意见/理由。
    pub reason: String,
    /// 域分离 BLAKE3 审批令牌摘要（64 位小写十六进制）。
    pub approval_blake3_hex: String,
}

impl I18nFontFallbackApprovalToken {
    /// 针对第一阶段审批挑战签发第二阶段审批令牌。
    pub fn issue(
        challenge: &I18nFontFallbackApprovalChallenge,
        approver_id: impl Into<String>,
        approved_tick: u64,
        reason: impl Into<String>,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        let mut token = Self {
            approver_id: approver_id.into(),
            approved_tick,
            patch_id: challenge.patch_id.clone(),
            seq: challenge.seq,
            parent_state_chain_blake3_hex: challenge.parent_state_chain_blake3_hex.clone(),
            content_blake3_hex: challenge.content_blake3_hex.clone(),
            state_chain_blake3_hex: challenge.state_chain_blake3_hex.clone(),
            reason: reason.into(),
            approval_blake3_hex: String::new(),
        };
        token.approval_blake3_hex = token.compute_approval_blake3_hex();
        token.validate()?;
        Ok(token)
    }

    /// 计算域分离审批令牌 BLAKE3 摘要。
    #[must_use]
    pub fn compute_approval_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_FONT_FALLBACK_DELTA_PATCH_APPROVAL_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.approver_id);
        hasher.update(&self.approved_tick.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.update(&self.seq.to_le_bytes());
        hash_str(&mut hasher, &self.parent_state_chain_blake3_hex);
        hash_str(&mut hasher, &self.content_blake3_hex);
        hash_str(&mut hasher, &self.state_chain_blake3_hex);
        hash_str(&mut hasher, &self.reason);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验审批令牌自身字段与摘要完整性。
    pub fn validate(&self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        validate_slug_id("approver_id", &self.approver_id)?;
        validate_slug_id("patch_id", &self.patch_id)?;
        if self.seq == 0 {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: String::from("approval token seq must be >= 1"),
            });
        }
        validate_digest_hex(
            "parent_state_chain_blake3_hex",
            &self.parent_state_chain_blake3_hex,
        )?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_digest_hex("state_chain_blake3_hex", &self.state_chain_blake3_hex)?;
        validate_bounded_text("approval.reason", &self.reason)?;
        validate_digest_hex("approval_blake3_hex", &self.approval_blake3_hex)?;
        let expected = self.compute_approval_blake3_hex();
        if self.approval_blake3_hex != expected {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: format!(
                    "approval_blake3_hex mismatch: expected {expected}, got {}",
                    self.approval_blake3_hex
                ),
            });
        }
        Ok(())
    }

    /// 校验该审批令牌是否精确匹配指定补丁记录的双层摘要与元数据。
    pub fn verify_for_record(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        self.validate()?;
        if self.patch_id != record.patch_id || self.seq != record.seq {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: format!(
                    "approval token target ({}, seq={}) does not match record ({}, seq={})",
                    self.patch_id, self.seq, record.patch_id, record.seq
                ),
            });
        }
        if self.content_blake3_hex != record.content_blake3_hex {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: format!(
                    "approval token content_blake3_hex {} does not match record {}",
                    self.content_blake3_hex, record.content_blake3_hex
                ),
            });
        }
        if self.parent_state_chain_blake3_hex != record.parent_state_chain_blake3_hex
            || self.state_chain_blake3_hex != record.state_chain_blake3_hex
        {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: format!(
                    "approval token state_chain_blake3_hex {} does not match record {}",
                    self.state_chain_blake3_hex, record.state_chain_blake3_hex
                ),
            });
        }
        Ok(())
    }
}

/// 构造多语言字体回退链增量补丁记录的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchBuildParams {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调逻辑序号（须 `>= 1`）。
    pub seq: u64,
    /// 确定性逻辑刻度（零墙钟）。
    pub logical_tick: u64,
    /// 前驱状态链摘要（创世记录填 [`I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX`]）。
    pub parent_state_chain_blake3_hex: String,
    /// 若为回滚生成记录，指向被回滚目标的逻辑序号。
    pub rollback_of_seq: Option<u64>,
    /// 若为回滚生成记录，指向被回滚目标的补丁 ID。
    pub rollback_of_patch_id: Option<String>,
    /// 基线标识。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 基线 BLAKE3 摘要。
    pub base_baseline_blake3_hex: String,
    /// 应用后目标基线序号。
    pub target_baseline_sequence: u64,
    /// 目标默认区域语言（规范化 BCP-47）。
    pub target_default_locale: String,
    /// 目标默认兜底字体 ID。
    pub target_default_fallback_font_id: Option<String>,
    /// 可选目标全局兜底字体链（`Some` 表示覆盖）。
    pub target_global_fallbacks: Option<Vec<String>>,
    /// 字体条目增量表。
    pub font_deltas: BTreeMap<String, I18nFontEntryDelta>,
    /// 区域语言字体回退链增量表。
    pub locale_chain_deltas: BTreeMap<String, I18nLocaleChainDelta>,
    /// 脚本字体回退链增量表。
    pub script_chain_deltas: BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    /// 区域语言间回退链增量表。
    pub locale_fallback_chain_deltas: BTreeMap<String, I18nLocaleFallbackChainDelta>,
    /// 确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 审计备注。
    pub notes: String,
}

/// 持久化的多语言字体回退链增量补丁记录（双层 BLAKE3 摘要 + 审批令牌绑定）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchRecord {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 单调递增逻辑序号（`>= 1`）。
    pub seq: u64,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 确定性逻辑刻度（零墙钟）。
    pub logical_tick: u64,
    /// 若由回滚生成，记录回滚目标序号。
    pub rollback_of_seq: Option<u64>,
    /// 若由回滚生成，记录回滚目标补丁 ID。
    pub rollback_of_patch_id: Option<String>,
    /// 基线标识。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 基线 BLAKE3 摘要。
    pub base_baseline_blake3_hex: String,
    /// 应用后目标基线序号。
    pub target_baseline_sequence: u64,
    /// 目标默认区域语言。
    pub target_default_locale: String,
    /// 目标默认兜底字体 ID。
    pub target_default_fallback_font_id: Option<String>,
    /// 可选目标全局兜底字体链。
    pub target_global_fallbacks: Option<Vec<String>>,
    /// 字体条目增量表。
    pub font_deltas: BTreeMap<String, I18nFontEntryDelta>,
    /// 区域语言字体回退链增量表。
    pub locale_chain_deltas: BTreeMap<String, I18nLocaleChainDelta>,
    /// 脚本字体回退链增量表。
    pub script_chain_deltas: BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    /// 区域语言间回退链增量表。
    pub locale_fallback_chain_deltas: BTreeMap<String, I18nLocaleFallbackChainDelta>,
    /// 增量统计。
    pub stats: I18nFontFallbackDeltaStats,
    /// 确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 审计备注。
    pub notes: String,
    /// 前驱状态链 BLAKE3 摘要。
    pub parent_state_chain_blake3_hex: String,
    /// 内层内容域分离 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 外层状态链域分离 BLAKE3 摘要。
    pub state_chain_blake3_hex: String,
    /// 两阶段审批令牌（提交落盘前必须已签发并通过双层摘要绑定校验）。
    pub approval: Option<I18nFontFallbackApprovalToken>,
}

impl I18nFontFallbackDeltaPatchRecord {
    /// 构造未审批的增量补丁记录（自动计算统计与双层 BLAKE3 摘要）。
    pub fn build_unapproved(
        params: I18nFontFallbackDeltaPatchBuildParams,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        let target_default_locale =
            validate_locale_field("target_default_locale", &params.target_default_locale)?;
        let stats = compute_delta_stats(
            &params.font_deltas,
            &params.locale_chain_deltas,
            &params.script_chain_deltas,
            &params.locale_fallback_chain_deltas,
        );
        let mut record = Self {
            schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION,
            seq: params.seq,
            patch_id: params.patch_id,
            logical_tick: params.logical_tick,
            rollback_of_seq: params.rollback_of_seq,
            rollback_of_patch_id: params.rollback_of_patch_id,
            base_baseline_id: params.base_baseline_id,
            base_baseline_sequence: params.base_baseline_sequence,
            base_baseline_blake3_hex: params.base_baseline_blake3_hex,
            target_baseline_sequence: params.target_baseline_sequence,
            target_default_locale,
            target_default_fallback_font_id: params.target_default_fallback_font_id,
            target_global_fallbacks: params.target_global_fallbacks,
            font_deltas: params.font_deltas,
            locale_chain_deltas: params.locale_chain_deltas,
            script_chain_deltas: params.script_chain_deltas,
            locale_fallback_chain_deltas: params.locale_fallback_chain_deltas,
            stats,
            tags: params.tags,
            notes: params.notes,
            parent_state_chain_blake3_hex: params.parent_state_chain_blake3_hex,
            content_blake3_hex: String::new(),
            state_chain_blake3_hex: String::new(),
            approval: None,
        };
        record.content_blake3_hex = record.compute_content_blake3_hex();
        record.state_chain_blake3_hex = record.compute_state_chain_blake3_hex();
        record.validate_without_approval()?;
        Ok(record)
    }

    /// 生成两阶段审批第一阶段挑战。
    pub fn approval_challenge(
        &self,
    ) -> Result<I18nFontFallbackApprovalChallenge, I18nFontFallbackDeltaPatchStoreError> {
        I18nFontFallbackApprovalChallenge::from_record(self)
    }

    /// 附加第二阶段审批令牌并校验绑定一致性，返回已批准记录副本。
    pub fn with_approval(
        &self,
        token: I18nFontFallbackApprovalToken,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        self.validate_without_approval()?;
        token.verify_for_record(self)?;
        let mut approved = self.clone();
        approved.approval = Some(token);
        approved.validate_approved()?;
        Ok(approved)
    }

    /// 计算内层业务内容域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_FONT_FALLBACK_DELTA_PATCH_CONTENT_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.base_baseline_id);
        hasher.update(&self.base_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.base_baseline_blake3_hex);
        hasher.update(&self.target_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.target_default_locale);
        hash_opt_str(&mut hasher, self.target_default_fallback_font_id.as_deref());
        match &self.target_global_fallbacks {
            Some(list) => {
                hasher.update(&[1]);
                hash_str_slice(&mut hasher, list);
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(&(self.font_deltas.len() as u64).to_le_bytes());
        for (k, delta) in &self.font_deltas {
            hash_str(&mut hasher, k);
            hash_font_delta(&mut hasher, delta);
        }

        hasher.update(&(self.locale_chain_deltas.len() as u64).to_le_bytes());
        for (k, delta) in &self.locale_chain_deltas {
            hash_str(&mut hasher, k);
            hash_locale_chain_delta(&mut hasher, delta);
        }

        hasher.update(&(self.script_chain_deltas.len() as u64).to_le_bytes());
        for (script, delta) in &self.script_chain_deltas {
            hash_str(&mut hasher, script.as_str());
            hash_script_chain_delta(&mut hasher, delta);
        }

        hasher.update(&(self.locale_fallback_chain_deltas.len() as u64).to_le_bytes());
        for (k, delta) in &self.locale_fallback_chain_deltas {
            hash_str(&mut hasher, k);
            hash_locale_fallback_chain_delta(&mut hasher, delta);
        }

        hash_delta_stats(&mut hasher, &self.stats);
        hash_str(&mut hasher, &self.notes);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算外层状态链域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_state_chain_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_FONT_FALLBACK_DELTA_PATCH_STATE_CHAIN_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.seq.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.update(&self.logical_tick.to_le_bytes());
        match self.rollback_of_seq {
            Some(s) => {
                hasher.update(&[1]);
                hasher.update(&s.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_opt_str(&mut hasher, self.rollback_of_patch_id.as_deref());
        hash_str(&mut hasher, &self.parent_state_chain_blake3_hex);
        hash_str(&mut hasher, &self.content_blake3_hex);
        hasher.update(&(self.tags.len() as u64).to_le_bytes());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验记录结构与双层 BLAKE3 摘要（不强制审批令牌存在）。
    pub fn validate_without_approval(&self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nFontFallbackDeltaPatchStoreError::UnsupportedSchemaVersion {
                    expected: I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        if self.seq == 0 {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: String::from("seq must be >= 1"),
            });
        }
        validate_slug_id("patch_id", &self.patch_id)?;
        match (self.rollback_of_seq, &self.rollback_of_patch_id) {
            (Some(rb_seq), Some(rb_pid)) => {
                if rb_seq == 0 {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: String::from("rollback_of_seq must be >= 1"),
                    });
                }
                validate_slug_id("rollback_of_patch_id", rb_pid)?;
            }
            (None, None) => {}
            _ => {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: String::from(
                        "rollback_of_seq and rollback_of_patch_id must be both Some or both None",
                    ),
                });
            }
        }
        validate_slug_id("base_baseline_id", &self.base_baseline_id)?;
        validate_digest_hex("base_baseline_blake3_hex", &self.base_baseline_blake3_hex)?;
        let norm_default =
            validate_locale_field("target_default_locale", &self.target_default_locale)?;
        if norm_default != self.target_default_locale {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "target_default_locale '{}' is not canonical '{}'",
                    self.target_default_locale, norm_default
                ),
            });
        }
        if let Some(default_font) = &self.target_default_fallback_font_id {
            validate_slug_id("target_default_fallback_font_id", default_font)?;
        }
        if let Some(global) = &self.target_global_fallbacks {
            validate_font_id_chain("target_global_fallbacks", "global", global, None)?;
        }

        let total_deltas = self
            .font_deltas
            .len()
            .saturating_add(self.locale_chain_deltas.len())
            .saturating_add(self.script_chain_deltas.len())
            .saturating_add(self.locale_fallback_chain_deltas.len());
        if total_deltas > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "total delta count {total_deltas} exceeds max {}",
                    I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS
                ),
            });
        }

        for (key, delta) in &self.font_deltas {
            if key != &delta.font_id {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "font_deltas key '{key}' does not match font_id '{}'",
                        delta.font_id
                    ),
                });
            }
            validate_font_delta(delta)?;
        }
        for (key, delta) in &self.locale_chain_deltas {
            if key != &delta.locale_tag {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "locale_chain_deltas key '{key}' does not match locale_tag '{}'",
                        delta.locale_tag
                    ),
                });
            }
            validate_locale_chain_delta(delta)?;
        }
        for (script, delta) in &self.script_chain_deltas {
            if script != &delta.script {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "script_chain_deltas key '{script}' does not match script '{}'",
                        delta.script
                    ),
                });
            }
            validate_script_chain_delta(delta)?;
        }
        for (key, delta) in &self.locale_fallback_chain_deltas {
            if key != &delta.locale_tag {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "locale_fallback_chain_deltas key '{key}' does not match locale_tag '{}'",
                        delta.locale_tag
                    ),
                });
            }
            validate_locale_fallback_chain_delta(delta)?;
        }

        let expected_stats = compute_delta_stats(
            &self.font_deltas,
            &self.locale_chain_deltas,
            &self.script_chain_deltas,
            &self.locale_fallback_chain_deltas,
        );
        if self.stats != expected_stats {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: String::from("stats does not match actual delta maps"),
            });
        }

        validate_tags(&self.tags)?;
        validate_bounded_text("notes", &self.notes)?;
        validate_digest_hex(
            "parent_state_chain_blake3_hex",
            &self.parent_state_chain_blake3_hex,
        )?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(
                I18nFontFallbackDeltaPatchStoreError::ContentDigestMismatch {
                    expected: expected_content,
                    actual: self.content_blake3_hex.clone(),
                },
            );
        }

        validate_digest_hex("state_chain_blake3_hex", &self.state_chain_blake3_hex)?;
        let expected_chain = self.compute_state_chain_blake3_hex();
        if self.state_chain_blake3_hex != expected_chain {
            return Err(
                I18nFontFallbackDeltaPatchStoreError::StateChainDigestMismatch {
                    expected: expected_chain,
                    actual: self.state_chain_blake3_hex.clone(),
                },
            );
        }

        if let Some(token) = &self.approval {
            token.verify_for_record(self)?;
        }
        Ok(())
    }

    /// 校验记录结构、双层摘要与有效审批令牌（提交落盘门禁）。
    pub fn validate_approved(&self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        self.validate_without_approval()?;
        let Some(token) = &self.approval else {
            return Err(I18nFontFallbackDeltaPatchStoreError::ApprovalRejected {
                reason: format!(
                    "patch '{}' (seq={}) has no approval token",
                    self.patch_id, self.seq
                ),
            });
        };
        token.verify_for_record(self)
    }

    /// 提取历史环轻量摘要。
    #[must_use]
    pub fn summary(&self) -> I18nFontFallbackDeltaPatchSummary {
        I18nFontFallbackDeltaPatchSummary {
            seq: self.seq,
            patch_id: self.patch_id.clone(),
            logical_tick: self.logical_tick,
            rollback_of_seq: self.rollback_of_seq,
            rollback_of_patch_id: self.rollback_of_patch_id.clone(),
            base_baseline_id: self.base_baseline_id.clone(),
            target_baseline_sequence: self.target_baseline_sequence,
            total_deltas: self.stats.total_deltas,
            approved: self.approval.is_some(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            state_chain_blake3_hex: self.state_chain_blake3_hex.clone(),
        }
    }
}

/// 历史环轻量摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchSummary {
    /// 逻辑序号。
    pub seq: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 逻辑刻度。
    pub logical_tick: u64,
    /// 若为回滚生成记录，回滚目标序号。
    pub rollback_of_seq: Option<u64>,
    /// 若为回滚生成记录，回滚目标补丁 ID。
    pub rollback_of_patch_id: Option<String>,
    /// 基线 ID。
    pub base_baseline_id: String,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 总变更数。
    pub total_deltas: u32,
    /// 是否携带有效审批令牌。
    pub approved: bool,
    /// 内层内容摘要。
    pub content_blake3_hex: String,
    /// 外层状态链摘要。
    pub state_chain_blake3_hex: String,
}

/// 结构化差异变化类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaDiffKind {
    /// 新增。
    Added,
    /// 修改。
    Modified,
    /// 移除。
    Removed,
}

impl I18nFontFallbackDeltaDiffKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Removed => "Removed",
        }
    }
}

/// 字体注册条目差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackFontDiffEntry {
    /// 字体 ID。
    pub font_id: String,
    /// 变化类型。
    pub kind: I18nFontFallbackDeltaDiffKind,
    /// 合并前字体条目。
    pub before: Option<I18nFontFallbackDeltaFontEntry>,
    /// 合并后字体条目。
    pub after: Option<I18nFontFallbackDeltaFontEntry>,
}

/// 区域语言字体回退链差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackLocaleChainDiffEntry {
    /// 区域语言标签。
    pub locale_tag: String,
    /// 变化类型。
    pub kind: I18nFontFallbackDeltaDiffKind,
    /// 合并前回退链。
    pub before_chain: Option<Vec<String>>,
    /// 合并后回退链。
    pub after_chain: Option<Vec<String>>,
    /// 新增字体 ID 集合。
    pub added_fonts: BTreeSet<String>,
    /// 移除字体 ID 集合。
    pub removed_fonts: BTreeSet<String>,
    /// 保留字体相对顺序是否改变。
    pub reordered: bool,
}

/// 脚本字体回退链差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackScriptChainDiffEntry {
    /// 脚本类别。
    pub script: I18nFontFallbackDeltaScript,
    /// 变化类型。
    pub kind: I18nFontFallbackDeltaDiffKind,
    /// 合并前回退链。
    pub before_chain: Option<Vec<String>>,
    /// 合并后回退链。
    pub after_chain: Option<Vec<String>>,
    /// 新增字体 ID 集合。
    pub added_fonts: BTreeSet<String>,
    /// 移除字体 ID 集合。
    pub removed_fonts: BTreeSet<String>,
    /// 保留字体相对顺序是否改变。
    pub reordered: bool,
}

/// 区域语言间回退链差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackLocaleFallbackChainDiffEntry {
    /// 源区域语言标签。
    pub locale_tag: String,
    /// 变化类型。
    pub kind: I18nFontFallbackDeltaDiffKind,
    /// 合并前语言回退链。
    pub before_locales: Option<Vec<String>>,
    /// 合并后语言回退链。
    pub after_locales: Option<Vec<String>>,
}

/// 基线合并前后的确定性结构化差异报告（按 locale / script / fallback chain / font 精确展示增删改）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackStructuredDiff {
    /// 基线 ID。
    pub baseline_id: String,
    /// 合并前基线序号。
    pub from_sequence: u64,
    /// 合并后基线序号。
    pub to_sequence: u64,
    /// 合并前基线摘要。
    pub from_baseline_blake3_hex: String,
    /// 合并后基线摘要。
    pub to_baseline_blake3_hex: String,
    /// 默认语言是否变更。
    pub default_locale_changed: bool,
    /// 默认兜底字体是否变更。
    pub default_fallback_font_changed: bool,
    /// 全局兜底字体链是否变更。
    pub global_fallbacks_changed: bool,
    /// 字体条目差异列表（按 `font_id` 确定性排序）。
    pub font_diffs: Vec<I18nFontFallbackFontDiffEntry>,
    /// 区域语言字体链差异列表（按 `locale_tag` 确定性排序）。
    pub locale_chain_diffs: Vec<I18nFontFallbackLocaleChainDiffEntry>,
    /// 脚本字体链差异列表（按 `script` 确定性排序）。
    pub script_chain_diffs: Vec<I18nFontFallbackScriptChainDiffEntry>,
    /// 区域语言间回退链差异列表（按 `locale_tag` 确定性排序）。
    pub locale_fallback_chain_diffs: Vec<I18nFontFallbackLocaleFallbackChainDiffEntry>,
    /// 结构化差异确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nFontFallbackStructuredDiff {
    /// 判断合并前后是否存在任何结构性变更。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.default_locale_changed
            && !self.default_fallback_font_changed
            && !self.global_fallbacks_changed
            && self.font_diffs.is_empty()
            && self.locale_chain_diffs.is_empty()
            && self.script_chain_diffs.is_empty()
            && self.locale_fallback_chain_diffs.is_empty()
    }
}

/// 加载策略：`SafeRecover` 自动隔离并从 `.bak`/历史恢复并记录诊断事件；`Strict` 拒绝静默回退并显式报错。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackLoadPolicy {
    /// 安全自愈模式：主文件损坏时自动隔离并尝试 `.bak` -> 有效历史环恢复，记录结构化诊断事件。
    SafeRecover,
    /// 严格模式：拒绝任何静默回退，主文件缺失、损坏或校验失败时直接返回显式错误。
    Strict,
}

/// 原子落盘可注入故障钩子（供集成测试完整覆盖崩溃与恢复路径）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaPatchFaultHook {
    /// 不注入故障。
    #[default]
    None,
    /// 写临时文件阶段失败。
    FailTempWrite,
    /// 临时文件 `sync_all`（fsync）阶段失败。
    FailFsync,
    /// 临时文件落盘并轮转 `.bak` 完成后、原子替换活跃文件前中断。
    FailBeforeReplace,
    /// 原子替换期间失败并立即从 `.bak` 回滚恢复旧活跃文件。
    FailDuringReplaceRollback,
    /// 模拟主文件半写损坏崩溃（保留有效 `.bak` 与残留 `.tmp` 供 `SafeRecover` / `Strict` 验证）。
    SimulatePrimaryCorruption,
}

/// 恢复数据来源层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaPatchRecoverySource {
    /// 活跃主文件完整有效。
    ActiveIntact,
    /// 从 `.bak` 轮转备份恢复。
    BackupFile,
    /// 从有界历史环最新有效记录恢复。
    LatestValidHistory,
    /// 空存储或全部层级损坏后安全降级为空。
    Empty,
}

/// 恢复诊断事件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackRecoveryDiagnosticEvent {
    /// 稳定诊断事件码。
    pub code: &'static str,
    /// 涉及文件路径。
    pub path: PathBuf,
    /// 详细说明。
    pub detail: String,
}

/// 损坏文件隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchQuarantineRecord {
    /// 原损坏路径。
    pub original_path: PathBuf,
    /// 隔离目标路径。
    pub quarantined_path: PathBuf,
    /// 原损坏文件 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离原因。
    pub reason: String,
}

/// 存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreConfig {
    /// 有界历史环最大保留条数。
    pub max_history: usize,
    /// 隔离区最大保留条数。
    pub max_quarantine: usize,
    /// 单文件最大载荷字节数。
    pub max_payload_bytes: usize,
}

impl Default for I18nFontFallbackDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

/// 原子提交报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchCommitReport {
    /// 提交的逻辑序号。
    pub seq: u64,
    /// 提交的补丁 ID。
    pub patch_id: String,
    /// 活跃文件路径。
    pub active_path: PathBuf,
    /// 备份文件路径。
    pub backup_path: PathBuf,
    /// 历史环归档路径。
    pub history_path: PathBuf,
    /// 写入字节数。
    pub bytes_written: usize,
    /// 超限时按最旧 `seq` 裁剪掉的历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 内层内容摘要。
    pub content_blake3_hex: String,
    /// 外层状态链摘要。
    pub state_chain_blake3_hex: String,
}

/// 加载与自愈恢复结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchLoadOutcome {
    /// 加载或恢复出的活跃记录（空库时为 `None`）。
    pub record: Option<I18nFontFallbackDeltaPatchRecord>,
    /// 恢复来源层级。
    pub source: I18nFontFallbackDeltaPatchRecoverySource,
    /// 清理的残留临时文件数。
    pub cleaned_temp_files: usize,
    /// 隔离的损坏文件清单。
    pub quarantined_files: Vec<I18nFontFallbackDeltaPatchQuarantineRecord>,
    /// 结构化诊断事件列表。
    pub diagnostic_events: Vec<I18nFontFallbackRecoveryDiagnosticEvent>,
}

/// 原子回滚报告（回滚本身产生新的可审计变更记录）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchRollbackReport {
    /// 回滚目标历史序号。
    pub target_seq: u64,
    /// 回滚目标历史补丁 ID。
    pub target_patch_id: String,
    /// 回滚前活跃序号。
    pub previous_active_seq: u64,
    /// 回滚生成的新可审计记录序号。
    pub new_seq: u64,
    /// 回滚生成的新可审计记录补丁 ID。
    pub new_patch_id: String,
    /// 新记录内层内容摘要。
    pub content_blake3_hex: String,
    /// 新记录外层状态链摘要。
    pub state_chain_blake3_hex: String,
    /// 因历史环超限被裁剪的最旧序号列表。
    pub pruned_sequences: Vec<u64>,
}

/// 存储引擎错误分层。
#[derive(Debug)]
pub enum I18nFontFallbackDeltaPatchStoreError {
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: PathBuf,
        /// 底层错误。
        source: std::io::Error,
    },
    /// 存储配置非法。
    InvalidConfig {
        /// 原因说明。
        reason: String,
    },
    /// 标识或语言标签格式非法。
    InvalidIdentifier {
        /// 字段名。
        field: &'static str,
        /// 非法值。
        value: String,
        /// 原因说明。
        reason: String,
    },
    /// 不支持的 Schema 版本。
    UnsupportedSchemaVersion {
        /// 期望版本。
        expected: u32,
        /// 实际版本。
        actual: u32,
    },
    /// 记录或基线语义校验失败。
    InvalidRecord {
        /// 原因说明。
        reason: String,
    },
    /// 逻辑序号未严格单调递增。
    NonMonotonicSequence {
        /// 当前活跃序号。
        current: u64,
        /// 提议序号。
        proposed: u64,
    },
    /// 前驱状态链摘要不匹配当前存储状态。
    StateChainMismatch {
        /// 当前存储期望的前驱状态链摘要。
        expected_parent: String,
        /// 补丁声明的前驱状态链摘要。
        actual_parent: String,
    },
    /// 基线摘要不匹配。
    BaselineDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 内层内容 BLAKE3 摘要不匹配。
    ContentDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 外层状态链 BLAKE3 摘要不匹配。
    StateChainDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 两阶段审批门禁拒绝（未审批、令牌篡改或双层摘要不匹配）。
    ApprovalRejected {
        /// 拒绝原因。
        reason: String,
    },
    /// 补丁应用到基线被拒绝。
    ApplyRejected {
        /// 拒绝原因。
        reason: String,
    },
    /// 载荷超过体积上限。
    PayloadTooLarge {
        /// 实际字节数。
        actual_bytes: usize,
        /// 最大字节数。
        max_bytes: usize,
    },
    /// RON 编解码或安全检查失败。
    RonCodec {
        /// 原因说明。
        reason: String,
    },
    /// JSON 编解码失败（含浮点、未知字段、重复键或超深嵌套拒绝）。
    JsonCodec {
        /// 原因说明。
        reason: String,
    },
    /// 活跃快照不存在（`Strict` 模式）。
    ActiveRecordNotFound {
        /// 活跃路径。
        path: PathBuf,
    },
    /// 历史环中未找到指定序号。
    HistorySequenceNotFound {
        /// 请求序号。
        seq: u64,
    },
    /// 历史环中未找到指定补丁 ID。
    PatchIdNotFound {
        /// 请求补丁 ID。
        patch_id: String,
    },
    /// 注入故障命中。
    FaultInjected {
        /// 注入钩子类型。
        hook: I18nFontFallbackDeltaPatchFaultHook,
        /// 详情说明。
        detail: String,
    },
}

impl fmt::Display for I18nFontFallbackDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => write!(
                f,
                "I/O error during {operation} at '{}': {source}",
                path.display()
            ),
            Self::InvalidConfig { reason } => write!(f, "invalid store config: {reason}"),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid {field} '{value}': {reason}"),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported schema version: expected {expected}, got {actual}"
            ),
            Self::InvalidRecord { reason } => write!(f, "invalid record: {reason}"),
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "sequence must strictly increase: current={current}, proposed={proposed}"
            ),
            Self::StateChainMismatch {
                expected_parent,
                actual_parent,
            } => write!(
                f,
                "state chain parent mismatch: expected {expected_parent}, got {actual_parent}"
            ),
            Self::BaselineDigestMismatch { expected, actual } => write!(
                f,
                "baseline digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ContentDigestMismatch { expected, actual } => write!(
                f,
                "content digest mismatch: expected {expected}, got {actual}"
            ),
            Self::StateChainDigestMismatch { expected, actual } => write!(
                f,
                "state chain digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ApprovalRejected { reason } => write!(f, "approval gate rejected: {reason}"),
            Self::ApplyRejected { reason } => write!(f, "delta patch apply rejected: {reason}"),
            Self::PayloadTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "payload size {actual_bytes} exceeds max {max_bytes} bytes"
            ),
            Self::RonCodec { reason } => write!(f, "RON codec error: {reason}"),
            Self::JsonCodec { reason } => write!(f, "JSON codec error: {reason}"),
            Self::ActiveRecordNotFound { path } => {
                write!(
                    f,
                    "active delta patch record not found at '{}'",
                    path.display()
                )
            }
            Self::HistorySequenceNotFound { seq } => {
                write!(f, "history record not found for seq {seq}")
            }
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "history record not found for patch_id '{patch_id}'")
            }
            Self::FaultInjected { hook, detail } => {
                write!(f, "fault hook injected ({hook:?}): {detail}")
            }
        }
    }
}

impl std::error::Error for I18nFontFallbackDeltaPatchStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// 将已校验的增量补丁应用到基线快照，返回合并后的新基线与精确结构化 Diff（零副作用）。
pub fn apply_i18n_font_fallback_delta_patch_to_baseline(
    baseline: &I18nFontFallbackBaseline,
    record: &I18nFontFallbackDeltaPatchRecord,
) -> Result<
    (I18nFontFallbackBaseline, I18nFontFallbackStructuredDiff),
    I18nFontFallbackDeltaPatchStoreError,
> {
    baseline.validate()?;
    record.validate_without_approval()?;

    if baseline.baseline_id != record.base_baseline_id {
        return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
            reason: format!(
                "baseline_id mismatch: baseline '{}' != patch '{}'",
                baseline.baseline_id, record.base_baseline_id
            ),
        });
    }
    if baseline.sequence != record.base_baseline_sequence {
        return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
            reason: format!(
                "baseline sequence mismatch: baseline {} != patch {}",
                baseline.sequence, record.base_baseline_sequence
            ),
        });
    }
    if baseline.baseline_blake3_hex != record.base_baseline_blake3_hex {
        return Err(
            I18nFontFallbackDeltaPatchStoreError::BaselineDigestMismatch {
                expected: record.base_baseline_blake3_hex.clone(),
                actual: baseline.baseline_blake3_hex.clone(),
            },
        );
    }

    let mut next_fonts = baseline.fonts.clone();
    for (font_id, delta) in &record.font_deltas {
        match delta.op {
            I18nFontFallbackDeltaOpKind::Add => {
                if next_fonts.contains_key(font_id) {
                    return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                        reason: format!("font '{font_id}' already exists in baseline"),
                    });
                }
                let Some(after) = &delta.after else {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: format!("font Add delta '{font_id}' missing after"),
                    });
                };
                next_fonts.insert(font_id.clone(), after.clone());
            }
            I18nFontFallbackDeltaOpKind::Modify => {
                let Some(current) = next_fonts.get(font_id) else {
                    return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                        reason: format!("font '{font_id}' not found for Modify"),
                    });
                };
                let (Some(before), Some(after)) = (&delta.before, &delta.after) else {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: format!("font Modify delta '{font_id}' missing before/after"),
                    });
                };
                if current != before {
                    return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                        reason: format!("font '{font_id}' before state mismatch"),
                    });
                }
                next_fonts.insert(font_id.clone(), after.clone());
            }
            I18nFontFallbackDeltaOpKind::Remove => {
                let Some(current) = next_fonts.get(font_id) else {
                    return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                        reason: format!("font '{font_id}' not found for Remove"),
                    });
                };
                let Some(before) = &delta.before else {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: format!("font Remove delta '{font_id}' missing before"),
                    });
                };
                if current != before {
                    return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                        reason: format!("font '{font_id}' before state mismatch"),
                    });
                }
                next_fonts.remove(font_id);
            }
        }
    }

    let mut next_locale_chains = baseline.locale_chains.clone();
    for (loc, delta) in &record.locale_chain_deltas {
        apply_chain_delta(
            &mut next_locale_chains,
            loc,
            delta.op,
            &delta.before_chain,
            &delta.after_chain,
            "locale_chain",
        )?;
    }

    let mut next_script_chains = baseline.script_chains.clone();
    for (script, delta) in &record.script_chain_deltas {
        apply_chain_delta(
            &mut next_script_chains,
            script,
            delta.op,
            &delta.before_chain,
            &delta.after_chain,
            "script_chain",
        )?;
    }

    let mut next_locale_fallback_chains = baseline.locale_fallback_chains.clone();
    for (loc, delta) in &record.locale_fallback_chain_deltas {
        apply_chain_delta(
            &mut next_locale_fallback_chains,
            loc,
            delta.op,
            &delta.before_locales,
            &delta.after_locales,
            "locale_fallback_chain",
        )?;
    }

    let next_global_fallbacks = record
        .target_global_fallbacks
        .clone()
        .unwrap_or_else(|| baseline.global_fallbacks.clone());

    let merged = I18nFontFallbackBaseline::new(
        baseline.baseline_id.clone(),
        record.target_baseline_sequence,
        &record.target_default_locale,
        record.target_default_fallback_font_id.clone(),
        next_fonts,
        next_locale_chains,
        next_script_chains,
        next_locale_fallback_chains,
        next_global_fallbacks,
    )?;

    let diff = diff_i18n_font_fallback_baselines(baseline, &merged)?;
    Ok((merged, diff))
}

fn apply_chain_delta<K: Ord + Clone + fmt::Display>(
    map: &mut BTreeMap<K, Vec<String>>,
    key: &K,
    op: I18nFontFallbackDeltaOpKind,
    before: &Option<Vec<String>>,
    after: &Option<Vec<String>>,
    domain: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    match op {
        I18nFontFallbackDeltaOpKind::Add => {
            if map.contains_key(key) {
                return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                    reason: format!("{domain} '{key}' already exists"),
                });
            }
            let Some(after_chain) = after else {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{domain} Add '{key}' missing after chain"),
                });
            };
            map.insert(key.clone(), after_chain.clone());
        }
        I18nFontFallbackDeltaOpKind::Modify => {
            let Some(current) = map.get(key) else {
                return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                    reason: format!("{domain} '{key}' not found for Modify"),
                });
            };
            let (Some(before_chain), Some(after_chain)) = (before, after) else {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{domain} Modify '{key}' missing before/after"),
                });
            };
            if current != before_chain {
                return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                    reason: format!("{domain} '{key}' before state mismatch"),
                });
            }
            map.insert(key.clone(), after_chain.clone());
        }
        I18nFontFallbackDeltaOpKind::Remove => {
            let Some(current) = map.get(key) else {
                return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                    reason: format!("{domain} '{key}' not found for Remove"),
                });
            };
            let Some(before_chain) = before else {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{domain} Remove '{key}' missing before"),
                });
            };
            if current != before_chain {
                return Err(I18nFontFallbackDeltaPatchStoreError::ApplyRejected {
                    reason: format!("{domain} '{key}' before state mismatch"),
                });
            }
            map.remove(key);
        }
    }
    Ok(())
}

/// 计算任意两份基线快照之间的结构化差异（精确按 font / locale / script / fallback chain 展示增删改）。
pub fn diff_i18n_font_fallback_baselines(
    before: &I18nFontFallbackBaseline,
    after: &I18nFontFallbackBaseline,
) -> Result<I18nFontFallbackStructuredDiff, I18nFontFallbackDeltaPatchStoreError> {
    before.validate()?;
    after.validate()?;

    let mut font_diffs = Vec::new();
    let mut font_keys = BTreeSet::new();
    font_keys.extend(before.fonts.keys().cloned());
    font_keys.extend(after.fonts.keys().cloned());
    for fid in font_keys {
        match (before.fonts.get(&fid), after.fonts.get(&fid)) {
            (None, Some(a)) => font_diffs.push(I18nFontFallbackFontDiffEntry {
                font_id: fid,
                kind: I18nFontFallbackDeltaDiffKind::Added,
                before: None,
                after: Some(a.clone()),
            }),
            (Some(b), None) => font_diffs.push(I18nFontFallbackFontDiffEntry {
                font_id: fid,
                kind: I18nFontFallbackDeltaDiffKind::Removed,
                before: Some(b.clone()),
                after: None,
            }),
            (Some(b), Some(a)) if b != a => font_diffs.push(I18nFontFallbackFontDiffEntry {
                font_id: fid,
                kind: I18nFontFallbackDeltaDiffKind::Modified,
                before: Some(b.clone()),
                after: Some(a.clone()),
            }),
            _ => {}
        }
    }

    let mut locale_chain_diffs = Vec::new();
    let mut loc_keys = BTreeSet::new();
    loc_keys.extend(before.locale_chains.keys().cloned());
    loc_keys.extend(after.locale_chains.keys().cloned());
    for loc in loc_keys {
        match (
            before.locale_chains.get(&loc),
            after.locale_chains.get(&loc),
        ) {
            (None, Some(a)) => locale_chain_diffs.push(I18nFontFallbackLocaleChainDiffEntry {
                locale_tag: loc,
                kind: I18nFontFallbackDeltaDiffKind::Added,
                before_chain: None,
                after_chain: Some(a.clone()),
                added_fonts: a.iter().cloned().collect(),
                removed_fonts: BTreeSet::new(),
                reordered: false,
            }),
            (Some(b), None) => locale_chain_diffs.push(I18nFontFallbackLocaleChainDiffEntry {
                locale_tag: loc,
                kind: I18nFontFallbackDeltaDiffKind::Removed,
                before_chain: Some(b.clone()),
                after_chain: None,
                added_fonts: BTreeSet::new(),
                removed_fonts: b.iter().cloned().collect(),
                reordered: false,
            }),
            (Some(b), Some(a)) if b != a => {
                let (added_fonts, removed_fonts, reordered) = compute_chain_changes(b, a);
                locale_chain_diffs.push(I18nFontFallbackLocaleChainDiffEntry {
                    locale_tag: loc,
                    kind: I18nFontFallbackDeltaDiffKind::Modified,
                    before_chain: Some(b.clone()),
                    after_chain: Some(a.clone()),
                    added_fonts,
                    removed_fonts,
                    reordered,
                });
            }
            _ => {}
        }
    }

    let mut script_chain_diffs = Vec::new();
    let mut script_keys = BTreeSet::new();
    script_keys.extend(before.script_chains.keys().copied());
    script_keys.extend(after.script_chains.keys().copied());
    for script in script_keys {
        match (
            before.script_chains.get(&script),
            after.script_chains.get(&script),
        ) {
            (None, Some(a)) => script_chain_diffs.push(I18nFontFallbackScriptChainDiffEntry {
                script,
                kind: I18nFontFallbackDeltaDiffKind::Added,
                before_chain: None,
                after_chain: Some(a.clone()),
                added_fonts: a.iter().cloned().collect(),
                removed_fonts: BTreeSet::new(),
                reordered: false,
            }),
            (Some(b), None) => script_chain_diffs.push(I18nFontFallbackScriptChainDiffEntry {
                script,
                kind: I18nFontFallbackDeltaDiffKind::Removed,
                before_chain: Some(b.clone()),
                after_chain: None,
                added_fonts: BTreeSet::new(),
                removed_fonts: b.iter().cloned().collect(),
                reordered: false,
            }),
            (Some(b), Some(a)) if b != a => {
                let (added_fonts, removed_fonts, reordered) = compute_chain_changes(b, a);
                script_chain_diffs.push(I18nFontFallbackScriptChainDiffEntry {
                    script,
                    kind: I18nFontFallbackDeltaDiffKind::Modified,
                    before_chain: Some(b.clone()),
                    after_chain: Some(a.clone()),
                    added_fonts,
                    removed_fonts,
                    reordered,
                });
            }
            _ => {}
        }
    }

    let mut locale_fallback_chain_diffs = Vec::new();
    let mut fb_keys = BTreeSet::new();
    fb_keys.extend(before.locale_fallback_chains.keys().cloned());
    fb_keys.extend(after.locale_fallback_chains.keys().cloned());
    for loc in fb_keys {
        match (
            before.locale_fallback_chains.get(&loc),
            after.locale_fallback_chains.get(&loc),
        ) {
            (None, Some(a)) => {
                locale_fallback_chain_diffs.push(I18nFontFallbackLocaleFallbackChainDiffEntry {
                    locale_tag: loc,
                    kind: I18nFontFallbackDeltaDiffKind::Added,
                    before_locales: None,
                    after_locales: Some(a.clone()),
                });
            }
            (Some(b), None) => {
                locale_fallback_chain_diffs.push(I18nFontFallbackLocaleFallbackChainDiffEntry {
                    locale_tag: loc,
                    kind: I18nFontFallbackDeltaDiffKind::Removed,
                    before_locales: Some(b.clone()),
                    after_locales: None,
                });
            }
            (Some(b), Some(a)) if b != a => {
                locale_fallback_chain_diffs.push(I18nFontFallbackLocaleFallbackChainDiffEntry {
                    locale_tag: loc,
                    kind: I18nFontFallbackDeltaDiffKind::Modified,
                    before_locales: Some(b.clone()),
                    after_locales: Some(a.clone()),
                });
            }
            _ => {}
        }
    }

    let default_locale_changed = before.default_locale != after.default_locale;
    let default_fallback_font_changed =
        before.default_fallback_font_id != after.default_fallback_font_id;
    let global_fallbacks_changed = before.global_fallbacks != after.global_fallbacks;

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &after.baseline_id);
    hasher.update(&before.sequence.to_le_bytes());
    hasher.update(&after.sequence.to_le_bytes());
    hash_str(&mut hasher, &before.baseline_blake3_hex);
    hash_str(&mut hasher, &after.baseline_blake3_hex);
    hasher.update(&[
        u8::from(default_locale_changed),
        u8::from(default_fallback_font_changed),
        u8::from(global_fallbacks_changed),
    ]);
    hasher.update(&(font_diffs.len() as u64).to_le_bytes());
    for item in &font_diffs {
        hash_str(&mut hasher, &item.font_id);
        hash_str(&mut hasher, item.kind.as_str());
    }
    hasher.update(&(locale_chain_diffs.len() as u64).to_le_bytes());
    for item in &locale_chain_diffs {
        hash_str(&mut hasher, &item.locale_tag);
        hash_str(&mut hasher, item.kind.as_str());
        hasher.update(&[u8::from(item.reordered)]);
    }
    hasher.update(&(script_chain_diffs.len() as u64).to_le_bytes());
    for item in &script_chain_diffs {
        hash_str(&mut hasher, item.script.as_str());
        hash_str(&mut hasher, item.kind.as_str());
        hasher.update(&[u8::from(item.reordered)]);
    }
    hasher.update(&(locale_fallback_chain_diffs.len() as u64).to_le_bytes());
    for item in &locale_fallback_chain_diffs {
        hash_str(&mut hasher, &item.locale_tag);
        hash_str(&mut hasher, item.kind.as_str());
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(I18nFontFallbackStructuredDiff {
        baseline_id: after.baseline_id.clone(),
        from_sequence: before.sequence,
        to_sequence: after.sequence,
        from_baseline_blake3_hex: before.baseline_blake3_hex.clone(),
        to_baseline_blake3_hex: after.baseline_blake3_hex.clone(),
        default_locale_changed,
        default_fallback_font_changed,
        global_fallbacks_changed,
        font_diffs,
        locale_chain_diffs,
        script_chain_diffs,
        locale_fallback_chain_diffs,
        diff_blake3_hex,
    })
}

fn compute_chain_changes(
    before: &[String],
    after: &[String],
) -> (BTreeSet<String>, BTreeSet<String>, bool) {
    let before_set: BTreeSet<&str> = before.iter().map(String::as_str).collect();
    let after_set: BTreeSet<&str> = after.iter().map(String::as_str).collect();
    let added: BTreeSet<String> = after_set
        .difference(&before_set)
        .map(|&s| s.to_owned())
        .collect();
    let removed: BTreeSet<String> = before_set
        .difference(&after_set)
        .map(|&s| s.to_owned())
        .collect();
    let before_common: Vec<&str> = before
        .iter()
        .map(String::as_str)
        .filter(|s| after_set.contains(s))
        .collect();
    let after_common: Vec<&str> = after
        .iter()
        .map(String::as_str)
        .filter(|s| before_set.contains(s))
        .collect();
    (added, removed, before_common != after_common)
}

/// 多语言字体回退链增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nFontFallbackDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nFontFallbackDeltaPatchStoreConfig,
}

impl I18nFontFallbackDeltaPatchStore {
    /// 使用默认配置打开并初始化存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        Self::open_with_config(root_dir, I18nFontFallbackDeltaPatchStoreConfig::default())
    }

    /// 使用自定义配置打开并初始化存储目录结构。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: I18nFontFallbackDeltaPatchStoreConfig,
    ) -> Result<Self, I18nFontFallbackDeltaPatchStoreError> {
        validate_store_config(&config)?;
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir, config };
        ensure_dir_all(&store.root_dir)?;
        ensure_dir_all(&store.history_dir())?;
        ensure_dir_all(&store.quarantine_dir())?;
        Ok(store)
    }

    /// 返回存储根目录。
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回当前配置。
    #[must_use]
    pub const fn config(&self) -> I18nFontFallbackDeltaPatchStoreConfig {
        self.config
    }

    /// 返回当前活跃快照路径。
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回当前活跃轮转备份路径（`.bak`）。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        let mut os = self.active_path().into_os_string();
        os.push(I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX);
        PathBuf::from(os)
    }

    /// 返回有界历史环目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前活跃状态链摘要（空存储时返回创世全零摘要）。
    pub fn current_state_chain_blake3_hex(
        &self,
    ) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
        match self.load_active_strict() {
            Ok(active) => Ok(active.state_chain_blake3_hex),
            Err(I18nFontFallbackDeltaPatchStoreError::ActiveRecordNotFound { .. }) => Ok(
                String::from(I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX),
            ),
            Err(err) => Err(err),
        }
    }

    /// 第一阶段：校验待提交记录与当前状态链衔接，签发审批挑战。
    pub fn prepare_approval_challenge(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<I18nFontFallbackApprovalChallenge, I18nFontFallbackDeltaPatchStoreError> {
        record.validate_without_approval()?;
        self.verify_chain_continuity(record)?;
        record.approval_challenge()
    }

    /// 第二阶段：校审批令牌并原子提交补丁落盘（`.tmp` + `sync_all` + `.bak` + 原子替换 + 回读校验）。
    pub fn commit_approved_patch(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
        token: &I18nFontFallbackApprovalToken,
    ) -> Result<I18nFontFallbackDeltaPatchCommitReport, I18nFontFallbackDeltaPatchStoreError> {
        self.commit_approved_patch_with_fault(
            record,
            token,
            I18nFontFallbackDeltaPatchFaultHook::None,
        )
    }

    /// 带故障注入钩子的两阶段审批原子提交落盘接口。
    pub fn commit_approved_patch_with_fault(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
        token: &I18nFontFallbackApprovalToken,
        fault: I18nFontFallbackDeltaPatchFaultHook,
    ) -> Result<I18nFontFallbackDeltaPatchCommitReport, I18nFontFallbackDeltaPatchStoreError> {
        let approved = record.with_approval(token.clone())?;
        self.verify_chain_continuity(&approved)?;
        self.persist_approved_record_with_fault(&approved, fault)
    }

    /// 直接提交已附带审批令牌的记录（未批准或摘要不匹配将被门禁拒绝）。
    pub fn commit_record(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<I18nFontFallbackDeltaPatchCommitReport, I18nFontFallbackDeltaPatchStoreError> {
        self.commit_record_with_fault(record, I18nFontFallbackDeltaPatchFaultHook::None)
    }

    /// 带故障注入钩子的已附带审批令牌记录提交接口。
    pub fn commit_record_with_fault(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
        fault: I18nFontFallbackDeltaPatchFaultHook,
    ) -> Result<I18nFontFallbackDeltaPatchCommitReport, I18nFontFallbackDeltaPatchStoreError> {
        record.validate_approved()?;
        self.verify_chain_continuity(record)?;
        self.persist_approved_record_with_fault(record, fault)
    }

    /// 按指定加载策略（`Strict` 或 `SafeRecover`）读取当前活跃记录。
    pub fn load_active_with_policy(
        &self,
        policy: I18nFontFallbackLoadPolicy,
    ) -> Result<I18nFontFallbackDeltaPatchLoadOutcome, I18nFontFallbackDeltaPatchStoreError> {
        match policy {
            I18nFontFallbackLoadPolicy::Strict => {
                let record = self.load_active_strict()?;
                Ok(I18nFontFallbackDeltaPatchLoadOutcome {
                    record: Some(record),
                    source: I18nFontFallbackDeltaPatchRecoverySource::ActiveIntact,
                    cleaned_temp_files: 0,
                    quarantined_files: Vec::new(),
                    diagnostic_events: Vec::new(),
                })
            }
            I18nFontFallbackLoadPolicy::SafeRecover => self.load_active_safe(),
        }
    }

    /// 严格模式加载当前活跃记录（绝不静默回退 `.bak` 或历史环）。
    pub fn load_active_strict(
        &self,
    ) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
        let active_path = self.active_path();
        if !active_path.exists() {
            return Err(I18nFontFallbackDeltaPatchStoreError::ActiveRecordNotFound {
                path: active_path,
            });
        }
        self.load_record_from_path(&active_path)
    }

    /// 安全恢复模式加载当前活跃记录：自动清理 `.tmp`、隔离损坏文件，并按 `active` -> `.bak` -> `history` 恢复，记录诊断事件。
    pub fn load_active_safe(
        &self,
    ) -> Result<I18nFontFallbackDeltaPatchLoadOutcome, I18nFontFallbackDeltaPatchStoreError> {
        let mut diagnostic_events = Vec::new();
        let cleaned_temp_files = self.cleanup_stale_temps(&mut diagnostic_events)?;
        let mut quarantined_files = Vec::new();

        let active_path = self.active_path();
        if active_path.exists() {
            match self.load_record_from_path(&active_path) {
                Ok(record) => {
                    let _ = self.prune_quarantine()?;
                    return Ok(I18nFontFallbackDeltaPatchLoadOutcome {
                        record: Some(record),
                        source: I18nFontFallbackDeltaPatchRecoverySource::ActiveIntact,
                        cleaned_temp_files,
                        quarantined_files,
                        diagnostic_events,
                    });
                }
                Err(err) => {
                    diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                        code: "ACTIVE_CORRUPT_DETECTED",
                        path: active_path.clone(),
                        detail: err.to_string(),
                    });
                    if let Some(rec) =
                        self.quarantine_corrupt_file(&active_path, &err.to_string())?
                    {
                        diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                            code: "ACTIVE_QUARANTINED",
                            path: rec.quarantined_path.clone(),
                            detail: format!(
                                "quarantined active file (hash={})",
                                rec.raw_blake3_hex
                            ),
                        });
                        quarantined_files.push(rec);
                    }
                }
            }
        }

        let backup_path = self.active_backup_path();
        if backup_path.exists() {
            match self.load_record_from_path(&backup_path) {
                Ok(record) => {
                    let canonical = to_canonical_i18n_font_fallback_delta_patch_ron(&record)?;
                    atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
                    diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                        code: "RECOVERED_FROM_BACKUP",
                        path: backup_path.clone(),
                        detail: format!(
                            "restored active record seq={} patch_id='{}' from .bak",
                            record.seq, record.patch_id
                        ),
                    });
                    let _ = self.prune_quarantine()?;
                    return Ok(I18nFontFallbackDeltaPatchLoadOutcome {
                        record: Some(record),
                        source: I18nFontFallbackDeltaPatchRecoverySource::BackupFile,
                        cleaned_temp_files,
                        quarantined_files,
                        diagnostic_events,
                    });
                }
                Err(err) => {
                    diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                        code: "BACKUP_CORRUPT_DETECTED",
                        path: backup_path.clone(),
                        detail: err.to_string(),
                    });
                    if let Some(rec) =
                        self.quarantine_corrupt_file(&backup_path, &err.to_string())?
                    {
                        quarantined_files.push(rec);
                    }
                }
            }
        }

        let mut valid_history: Vec<(u64, I18nFontFallbackDeltaPatchRecord)> = Vec::new();
        for path in self.collect_history_paths()? {
            match self.load_record_from_path(&path) {
                Ok(rec) => valid_history.push((rec.seq, rec)),
                Err(err) => {
                    diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                        code: "HISTORY_CORRUPT_DETECTED",
                        path: path.clone(),
                        detail: err.to_string(),
                    });
                    if let Some(q) = self.quarantine_corrupt_file(&path, &err.to_string())? {
                        quarantined_files.push(q);
                    }
                }
            }
        }
        valid_history.sort_by_key(|(seq, _)| *seq);

        if let Some((_, latest)) = valid_history.pop() {
            let canonical = to_canonical_i18n_font_fallback_delta_patch_ron(&latest)?;
            atomic_write_bytes(&self.root_dir, &active_path, canonical.as_bytes())?;
            diagnostic_events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                code: "RECOVERED_FROM_HISTORY",
                path: active_path,
                detail: format!(
                    "restored active record seq={} patch_id='{}' from history ring",
                    latest.seq, latest.patch_id
                ),
            });
            let _ = self.prune_quarantine()?;
            return Ok(I18nFontFallbackDeltaPatchLoadOutcome {
                record: Some(latest),
                source: I18nFontFallbackDeltaPatchRecoverySource::LatestValidHistory,
                cleaned_temp_files,
                quarantined_files,
                diagnostic_events,
            });
        }

        let _ = self.prune_quarantine()?;
        Ok(I18nFontFallbackDeltaPatchLoadOutcome {
            record: None,
            source: I18nFontFallbackDeltaPatchRecoverySource::Empty,
            cleaned_temp_files,
            quarantined_files,
            diagnostic_events,
        })
    }

    /// 列出历史环中所有有效补丁记录摘要（按 `seq` 升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nFontFallbackDeltaPatchSummary>, I18nFontFallbackDeltaPatchStoreError> {
        let mut summaries = Vec::new();
        for path in self.collect_history_paths()? {
            if let Ok(rec) = self.load_record_from_path(&path) {
                summaries.push(rec.summary());
            }
        }
        summaries.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.patch_id.cmp(&b.patch_id)));
        Ok(summaries)
    }

    /// 按逻辑序号 `seq` 读取历史环记录。
    pub fn load_history_by_seq(
        &self,
        seq: u64,
    ) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
        for path in self.collect_history_paths()? {
            if let Ok(rec) = self.load_record_from_path(&path)
                && rec.seq == seq
            {
                return Ok(rec);
            }
        }
        Err(I18nFontFallbackDeltaPatchStoreError::HistorySequenceNotFound { seq })
    }

    /// 按 `patch_id` 读取历史环记录。
    pub fn load_history_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
        validate_slug_id("patch_id", patch_id)?;
        for path in self.collect_history_paths()? {
            if let Ok(rec) = self.load_record_from_path(&path)
                && rec.patch_id == patch_id
            {
                return Ok(rec);
            }
        }
        Err(I18nFontFallbackDeltaPatchStoreError::PatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 按逻辑序号 `seq` 执行原子回滚，生成新的可审计变更记录并原子落盘。
    pub fn rollback_to_seq(
        &self,
        target_seq: u64,
        new_seq: u64,
        new_patch_id: impl Into<String>,
        logical_tick: u64,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaPatchRollbackReport, I18nFontFallbackDeltaPatchStoreError>
    {
        let target = self.load_history_by_seq(target_seq)?;
        self.execute_auditable_rollback(
            &target,
            new_seq,
            new_patch_id.into(),
            logical_tick,
            approver_id.into(),
            reason.into(),
        )
    }

    /// 按 `patch_id` 执行原子回滚，生成新的可审计变更记录并原子落盘。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        new_seq: u64,
        new_patch_id: impl Into<String>,
        logical_tick: u64,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaPatchRollbackReport, I18nFontFallbackDeltaPatchStoreError>
    {
        let target = self.load_history_by_patch_id(target_patch_id)?;
        self.execute_auditable_rollback(
            &target,
            new_seq,
            new_patch_id.into(),
            logical_tick,
            approver_id.into(),
            reason.into(),
        )
    }

    /// 列出隔离区中的所有文件名（按字典序升序）。
    pub fn list_quarantined_files(
        &self,
    ) -> Result<Vec<String>, I18nFontFallbackDeltaPatchStoreError> {
        let mut names = Vec::new();
        for path in self.collect_quarantine_paths()? {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn execute_auditable_rollback(
        &self,
        target: &I18nFontFallbackDeltaPatchRecord,
        new_seq: u64,
        new_patch_id: String,
        logical_tick: u64,
        approver_id: String,
        reason: String,
    ) -> Result<I18nFontFallbackDeltaPatchRollbackReport, I18nFontFallbackDeltaPatchStoreError>
    {
        let current = self.load_active_strict()?;
        if new_seq <= current.seq {
            return Err(I18nFontFallbackDeltaPatchStoreError::NonMonotonicSequence {
                current: current.seq,
                proposed: new_seq,
            });
        }
        let mut tags = target.tags.clone();
        tags.insert(String::from("rollback"));

        let unapproved = I18nFontFallbackDeltaPatchRecord::build_unapproved(
            I18nFontFallbackDeltaPatchBuildParams {
                patch_id: new_patch_id.clone(),
                seq: new_seq,
                logical_tick,
                parent_state_chain_blake3_hex: current.state_chain_blake3_hex.clone(),
                rollback_of_seq: Some(target.seq),
                rollback_of_patch_id: Some(target.patch_id.clone()),
                base_baseline_id: target.base_baseline_id.clone(),
                base_baseline_sequence: target.base_baseline_sequence,
                base_baseline_blake3_hex: target.base_baseline_blake3_hex.clone(),
                target_baseline_sequence: target.target_baseline_sequence,
                target_default_locale: target.target_default_locale.clone(),
                target_default_fallback_font_id: target.target_default_fallback_font_id.clone(),
                target_global_fallbacks: target.target_global_fallbacks.clone(),
                font_deltas: target.font_deltas.clone(),
                locale_chain_deltas: target.locale_chain_deltas.clone(),
                script_chain_deltas: target.script_chain_deltas.clone(),
                locale_fallback_chain_deltas: target.locale_fallback_chain_deltas.clone(),
                tags,
                notes: reason.clone(),
            },
        )?;
        let challenge = unapproved.approval_challenge()?;
        let token =
            I18nFontFallbackApprovalToken::issue(&challenge, approver_id, logical_tick, reason)?;
        let report = self.commit_approved_patch(&unapproved, &token)?;

        Ok(I18nFontFallbackDeltaPatchRollbackReport {
            target_seq: target.seq,
            target_patch_id: target.patch_id.clone(),
            previous_active_seq: current.seq,
            new_seq: report.seq,
            new_patch_id: report.patch_id,
            content_blake3_hex: report.content_blake3_hex,
            state_chain_blake3_hex: report.state_chain_blake3_hex,
            pruned_sequences: report.pruned_sequences,
        })
    }

    fn verify_chain_continuity(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        match self.load_active_strict() {
            Ok(current) => {
                if record.seq <= current.seq {
                    return Err(I18nFontFallbackDeltaPatchStoreError::NonMonotonicSequence {
                        current: current.seq,
                        proposed: record.seq,
                    });
                }
                if record.parent_state_chain_blake3_hex != current.state_chain_blake3_hex {
                    return Err(I18nFontFallbackDeltaPatchStoreError::StateChainMismatch {
                        expected_parent: current.state_chain_blake3_hex,
                        actual_parent: record.parent_state_chain_blake3_hex.clone(),
                    });
                }
                Ok(())
            }
            Err(I18nFontFallbackDeltaPatchStoreError::ActiveRecordNotFound { .. }) => {
                if record.parent_state_chain_blake3_hex
                    != I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX
                {
                    return Err(I18nFontFallbackDeltaPatchStoreError::StateChainMismatch {
                        expected_parent: String::from(
                            I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
                        ),
                        actual_parent: record.parent_state_chain_blake3_hex.clone(),
                    });
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn persist_approved_record_with_fault(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
        fault: I18nFontFallbackDeltaPatchFaultHook,
    ) -> Result<I18nFontFallbackDeltaPatchCommitReport, I18nFontFallbackDeltaPatchStoreError> {
        let canonical = to_canonical_i18n_font_fallback_delta_patch_ron(record)?;
        if canonical.len() > self.config.max_payload_bytes {
            return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
                actual_bytes: canonical.len(),
                max_bytes: self.config.max_payload_bytes,
            });
        }

        let active_path = self.active_path();
        let backup_path = self.active_backup_path();
        let history_path = self.history_file_path(record.seq, &record.patch_id);

        let previous_active_bytes = if active_path.exists() {
            Some(read_file_bytes(&active_path)?)
        } else {
            None
        };

        if fault == I18nFontFallbackDeltaPatchFaultHook::FailTempWrite {
            return Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
                hook: fault,
                detail: String::from("injected failure during temp file write"),
            });
        }

        let tmp_file = create_temp_file_with_fault(&self.root_dir, canonical.as_bytes(), fault)?;

        if let Some(prev_bytes) = &previous_active_bytes {
            atomic_write_bytes(&self.root_dir, &backup_path, prev_bytes)?;
        }

        if fault == I18nFontFallbackDeltaPatchFaultHook::FailBeforeReplace {
            drop(tmp_file);
            return Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
                hook: fault,
                detail: String::from("aborted before atomic replace of active snapshot"),
            });
        }

        if fault == I18nFontFallbackDeltaPatchFaultHook::FailDuringReplaceRollback {
            drop(tmp_file);
            if let Some(prev_bytes) = &previous_active_bytes {
                atomic_write_bytes(&self.root_dir, &active_path, prev_bytes)?;
            }
            return Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
                hook: fault,
                detail: String::from("rolled back active snapshot during replace failure"),
            });
        }

        if fault == I18nFontFallbackDeltaPatchFaultHook::SimulatePrimaryCorruption {
            let _ = tmp_file
                .keep()
                .map_err(|err| I18nFontFallbackDeltaPatchStoreError::Io {
                    operation: "keep simulated temp file",
                    path: self.root_dir.clone(),
                    source: err.error,
                })?;
            let cut = (canonical.len() / 2).max(1);
            fs::write(&active_path, &canonical.as_bytes()[..cut]).map_err(|source| {
                I18nFontFallbackDeltaPatchStoreError::Io {
                    operation: "simulate primary corruption crash",
                    path: active_path.clone(),
                    source,
                }
            })?;
            return Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
                hook: fault,
                detail: String::from(
                    "simulated half-write primary corruption with intact .bak and stale .tmp",
                ),
            });
        }

        persist_temp_file_atomic(tmp_file, &active_path)?;

        // 回读校验（字节一致 + 完整解析与双层摘要/审批令牌校验）
        let readback_bytes = read_file_bytes(&active_path)?;
        if readback_bytes != canonical.as_bytes() {
            if let Some(prev_bytes) = &previous_active_bytes {
                let _ = atomic_write_bytes(&self.root_dir, &active_path, prev_bytes);
            }
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: String::from("readback byte verification mismatch after atomic replace"),
            });
        }
        let readback_record = parse_i18n_font_fallback_delta_patch_ron_bytes(&readback_bytes)?;
        readback_record.validate_approved()?;
        if &readback_record != record {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: String::from(
                    "readback semantic verification mismatch after atomic replace",
                ),
            });
        }

        atomic_write_bytes(&self.history_dir(), &history_path, canonical.as_bytes())?;
        let pruned_sequences = self.prune_history(Some(record.seq))?;

        Ok(I18nFontFallbackDeltaPatchCommitReport {
            seq: record.seq,
            patch_id: record.patch_id.clone(),
            active_path,
            backup_path,
            history_path,
            bytes_written: canonical.len(),
            pruned_sequences,
            content_blake3_hex: record.content_blake3_hex.clone(),
            state_chain_blake3_hex: record.state_chain_blake3_hex.clone(),
        })
    }

    fn history_file_path(&self, seq: u64, patch_id: &str) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{seq:020}_{patch_id}.{I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn collect_history_paths(&self) -> Result<Vec<PathBuf>, I18nFontFallbackDeltaPatchStoreError> {
        let dir = self.history_dir();
        let mut paths = Vec::new();
        let entries =
            fs::read_dir(&dir).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "read history dir",
                path: dir.clone(),
                source,
            })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "iterate history dir",
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e == I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION)
            {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn load_record_from_path(
        &self,
        path: &Path,
    ) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
        let bytes = read_file_bytes(path)?;
        if bytes.len() > self.config.max_payload_bytes {
            return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
                actual_bytes: bytes.len(),
                max_bytes: self.config.max_payload_bytes,
            });
        }
        let record = parse_i18n_font_fallback_delta_patch_ron_bytes(&bytes)?;
        record.validate_approved()?;
        Ok(record)
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, I18nFontFallbackDeltaPatchStoreError> {
        let mut entries: Vec<(u64, PathBuf)> = Vec::new();
        for path in self.collect_history_paths()? {
            let seq = self
                .load_record_from_path(&path)
                .map(|r| r.seq)
                .unwrap_or(0);
            entries.push((seq, path));
        }
        if entries.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let excess = entries.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for (seq, path) in entries {
            if pruned.len() >= excess {
                break;
            }
            if protected_seq == Some(seq) {
                continue;
            }
            fs::remove_file(&path).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "prune history file",
                path,
                source,
            })?;
            pruned.push(seq);
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        corrupt_path: &Path,
        reason: &str,
    ) -> Result<
        Option<I18nFontFallbackDeltaPatchQuarantineRecord>,
        I18nFontFallbackDeltaPatchStoreError,
    > {
        if !corrupt_path.exists() {
            return Ok(None);
        }
        let raw_bytes = read_file_bytes(corrupt_path)?;
        let raw_blake3_hex = encode_hex(blake3::hash(&raw_bytes).as_bytes());
        let short_hash = &raw_blake3_hex[..16];
        let base_name = corrupt_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let existing_count = self.collect_quarantine_paths()?.len();
        let target_name = format!(
            "q_{existing_count:06}_{base_name}_{short_hash}{I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let quarantined_path = self.quarantine_dir().join(target_name);
        fs::rename(corrupt_path, &quarantined_path).map_err(|source| {
            I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "quarantine corrupt file",
                path: corrupt_path.to_path_buf(),
                source,
            }
        })?;
        Ok(Some(I18nFontFallbackDeltaPatchQuarantineRecord {
            original_path: corrupt_path.to_path_buf(),
            quarantined_path,
            raw_blake3_hex,
            reason: reason.to_owned(),
        }))
    }

    fn collect_quarantine_paths(
        &self,
    ) -> Result<Vec<PathBuf>, I18nFontFallbackDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        let mut paths = Vec::new();
        let entries =
            fs::read_dir(&dir).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "read quarantine dir",
                path: dir.clone(),
                source,
            })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "iterate quarantine dir",
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn prune_quarantine(&self) -> Result<usize, I18nFontFallbackDeltaPatchStoreError> {
        let paths = self.collect_quarantine_paths()?;
        if paths.len() <= self.config.max_quarantine {
            return Ok(0);
        }
        let remove_count = paths.len() - self.config.max_quarantine;
        for path in paths.into_iter().take(remove_count) {
            fs::remove_file(&path).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                operation: "prune quarantine file",
                path,
                source,
            })?;
        }
        Ok(remove_count)
    }

    fn cleanup_stale_temps(
        &self,
        events: &mut Vec<I18nFontFallbackRecoveryDiagnosticEvent>,
    ) -> Result<usize, I18nFontFallbackDeltaPatchStoreError> {
        let mut cleaned = 0usize;
        for dir in [self.root_dir.clone(), self.history_dir()] {
            let entries =
                fs::read_dir(&dir).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                    operation: "scan stale temp files",
                    path: dir.clone(),
                    source,
                })?;
            for entry_res in entries {
                let entry =
                    entry_res.map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                        operation: "iterate dir for stale temps",
                        path: dir.clone(),
                        source,
                    })?;
                let path = entry.path();
                if path.is_file()
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX))
                {
                    fs::remove_file(&path).map_err(|source| {
                        I18nFontFallbackDeltaPatchStoreError::Io {
                            operation: "remove stale temp file",
                            path: path.clone(),
                            source,
                        }
                    })?;
                    events.push(I18nFontFallbackRecoveryDiagnosticEvent {
                        code: "STALE_TEMP_CLEANED",
                        path,
                        detail: String::from("removed stale .tmp file during safe recovery"),
                    });
                    cleaned += 1;
                }
            }
        }
        Ok(cleaned)
    }
}

// ============================================================================
// Canonical LF RON & Handwritten Deterministic JSON Codecs
// ============================================================================

/// 序列化为规范 LF 换行 RON 文本。
pub fn to_canonical_i18n_font_fallback_delta_patch_ron(
    record: &I18nFontFallbackDeltaPatchRecord,
) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_font_fallback_delta_patch_ron_into(record, &mut out)?;
    Ok(out)
}

/// 序列化为规范 LF 换行 RON 文本并复用输出缓冲。
pub fn to_canonical_i18n_font_fallback_delta_patch_ron_into(
    record: &I18nFontFallbackDeltaPatchRecord,
    out: &mut String,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    record.validate_without_approval()?;
    out.clear();
    let encoded = ron::ser::to_string_pretty(record, canonical_pretty_config()).map_err(|err| {
        I18nFontFallbackDeltaPatchStoreError::RonCodec {
            reason: err.to_string(),
        }
    })?;
    for chunk in encoded.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 从 RON 字符串解析并校验补丁记录（CRLF 容错、嵌套深度限制、未知字段拒绝、双层摘要校验）。
pub fn parse_i18n_font_fallback_delta_patch_ron_str(
    input: &str,
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
    if input.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = normalize_crlf_to_lf(input);
    validate_ron_text_safety(
        &normalized,
        "i18n_font_fallback_delta_patch.ron",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(
        |err: PersistError| I18nFontFallbackDeltaPatchStoreError::RonCodec {
            reason: err.to_string(),
        },
    )?;
    let record: I18nFontFallbackDeltaPatchRecord = ron::from_str(&normalized).map_err(|err| {
        I18nFontFallbackDeltaPatchStoreError::RonCodec {
            reason: err.to_string(),
        }
    })?;
    record.validate_without_approval()?;
    Ok(record)
}

/// 从 UTF-8 RON 字节流解析并校验补丁记录。
pub fn parse_i18n_font_fallback_delta_patch_ron_bytes(
    bytes: &[u8],
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
    if bytes.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: bytes.len(),
            max_bytes: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nFontFallbackDeltaPatchStoreError::RonCodec {
            reason: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_i18n_font_fallback_delta_patch_ron_str(text)
}

/// 序列化为手写确定性 LF JSON 字符串（零外部 JSON 依赖）。
pub fn to_canonical_i18n_font_fallback_delta_patch_json(
    record: &I18nFontFallbackDeltaPatchRecord,
) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_font_fallback_delta_patch_json_into(record, &mut out)?;
    Ok(out)
}

/// 序列化为手写确定性 LF JSON 并复用输出缓冲。
pub fn to_canonical_i18n_font_fallback_delta_patch_json_into(
    record: &I18nFontFallbackDeltaPatchRecord,
    out: &mut String,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    record.validate_without_approval()?;
    out.clear();
    write_record_json(record, out);
    out.push('\n');
    Ok(())
}

/// 从确定性 JSON 字符串解析并校验补丁记录（严格拒绝浮点数、未知字段、重复键与超深嵌套）。
pub fn parse_i18n_font_fallback_delta_patch_json_str(
    input: &str,
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
    if input.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = normalize_crlf_to_lf(input);
    let mut parser = StrictJsonParser::new(&normalized);
    let value = parser.parse_value(0)?;
    parser.expect_eof()?;
    let record = decode_record_from_json(&value)?;
    record.validate_without_approval()?;
    Ok(record)
}

/// 从确定性 JSON UTF-8 字节流解析并校验补丁记录。
pub fn parse_i18n_font_fallback_delta_patch_json_bytes(
    bytes: &[u8],
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
    if bytes.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nFontFallbackDeltaPatchStoreError::PayloadTooLarge {
            actual_bytes: bytes.len(),
            max_bytes: I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        I18nFontFallbackDeltaPatchStoreError::JsonCodec {
            reason: format!("invalid UTF-8: {err}"),
        }
    })?;
    parse_i18n_font_fallback_delta_patch_json_str(text)
}

/// 校验补丁标识或基线标识格式合法性。
pub fn validate_i18n_font_fallback_delta_patch_id(
    patch_id: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    validate_slug_id("patch_id", patch_id)
}

// ============================================================================
// Validation & Filesystem Helpers
// ============================================================================

fn validate_store_config(
    config: &I18nFontFallbackDeltaPatchStoreConfig,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    if config.max_history == 0
        || config.max_history > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_history {} must be in 1..={}",
                config.max_history, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT
            ),
        });
    }
    if config.max_quarantine == 0
        || config.max_quarantine > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_quarantine {} must be in 1..={}",
                config.max_quarantine, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT
            ),
        });
    }
    if config.max_payload_bytes < 1024
        || config.max_payload_bytes > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidConfig {
            reason: format!(
                "max_payload_bytes {} must be in 1024..={}",
                config.max_payload_bytes, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES
            ),
        });
    }
    Ok(())
}

fn validate_slug_id(
    field: &'static str,
    value: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    let len = value.len();
    if !(I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN..=I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN)
        .contains(&len)
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!(
                "length must be in {}..={}",
                I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN,
                I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN
            ),
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with an ASCII alphanumeric character"),
        });
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from(
                "only lowercase ASCII alphanumeric, '-', '_', and '.' are allowed",
            ),
        });
    }
    if value.contains("..") {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must not contain '..'"),
        });
    }
    Ok(())
}

fn validate_locale_field(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| {
        I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
            reason: err.to_string(),
        }
    })
}

fn validate_digest_hex(
    field: &'static str,
    digest: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    if digest.len() != DIGEST_HEX_LEN
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidIdentifier {
            field,
            value: digest.to_owned(),
            reason: format!("must be {DIGEST_HEX_LEN}-char lowercase hex"),
        });
    }
    Ok(())
}

fn validate_bounded_text(
    field: &'static str,
    text: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    if text.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!(
                "{field} length {} exceeds max {}",
                text.len(),
                I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN
            ),
        });
    }
    if text.bytes().any(|b| b == 0) {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!("{field} must not contain NUL bytes"),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!("tag count {} exceeds max {MAX_TAG_COUNT}", tags.len()),
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("invalid tag '{tag}'"),
            });
        }
    }
    Ok(())
}

fn validate_font_id_chain(
    field: &'static str,
    owner: &str,
    chain: &[String],
    registry: Option<&BTreeMap<String, I18nFontFallbackDeltaFontEntry>>,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    if chain.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!(
                "{field}['{owner}'] length {} exceeds max {}",
                chain.len(),
                I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN
            ),
        });
    }
    if field != "global_fallbacks" && field != "target_global_fallbacks" && chain.is_empty() {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!("{field}['{owner}'] must not be empty"),
        });
    }
    let mut seen = BTreeSet::new();
    for font_id in chain {
        validate_slug_id(field, font_id)?;
        if !seen.insert(font_id.as_str()) {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("{field}['{owner}'] contains duplicate font_id '{font_id}'"),
            });
        }
        if let Some(fonts) = registry
            && !fonts.contains_key(font_id)
        {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("{field}['{owner}'] references unknown font_id '{font_id}'"),
            });
        }
    }
    Ok(())
}

fn validate_locale_fallback_chains_acyclic(
    chains: &BTreeMap<String, Vec<String>>,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    for (loc, targets) in chains {
        let norm = validate_locale_field("locale_fallback_chains", loc)?;
        if &norm != loc {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("locale_fallback_chains key '{loc}' is not canonical '{norm}'"),
            });
        }
        if targets.is_empty() || targets.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!(
                    "locale_fallback_chains['{loc}'] length {} out of bounds",
                    targets.len()
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for target in targets {
            let norm_t = validate_locale_field("locale_fallback_chains[]", target)?;
            if &norm_t != target {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "locale_fallback_chains['{loc}'] target '{target}' is not canonical '{norm_t}'"
                    ),
                });
            }
            if target == loc {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("locale_fallback_chains['{loc}'] contains self-reference"),
                });
            }
            if !seen.insert(target.as_str()) {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "locale_fallback_chains['{loc}'] contains duplicate target '{target}'"
                    ),
                });
            }
        }
    }

    // DFS 检测环
    let mut visited = BTreeSet::new();
    let mut stack = BTreeSet::new();
    for start in chains.keys() {
        if !visited.contains(start.as_str()) {
            detect_locale_cycle(start.as_str(), chains, &mut visited, &mut stack)?;
        }
    }
    Ok(())
}

fn detect_locale_cycle<'a>(
    node: &'a str,
    chains: &'a BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<&'a str>,
    stack: &mut BTreeSet<&'a str>,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    visited.insert(node);
    stack.insert(node);
    if let Some(neighbors) = chains.get(node) {
        for next in neighbors {
            if stack.contains(next.as_str()) {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("cycle detected in locale_fallback_chains involving '{next}'"),
                });
            }
            if !visited.contains(next.as_str()) {
                detect_locale_cycle(next.as_str(), chains, visited, stack)?;
            }
        }
    }
    stack.remove(node);
    Ok(())
}

fn validate_font_delta(
    delta: &I18nFontEntryDelta,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    validate_slug_id("font_id", &delta.font_id)?;
    validate_bounded_text("font_delta.reason", &delta.reason)?;
    match delta.op {
        I18nFontFallbackDeltaOpKind::Add => {
            if delta.before.is_some() || delta.after.is_none() {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("font Add delta '{}' requires only after", delta.font_id),
                });
            }
        }
        I18nFontFallbackDeltaOpKind::Modify => {
            let (Some(b), Some(a)) = (&delta.before, &delta.after) else {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!(
                        "font Modify delta '{}' requires both before and after",
                        delta.font_id
                    ),
                });
            };
            if b == a {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("font Modify delta '{}' is a no-op", delta.font_id),
                });
            }
        }
        I18nFontFallbackDeltaOpKind::Remove => {
            if delta.before.is_none() || delta.after.is_some() {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("font Remove delta '{}' requires only before", delta.font_id),
                });
            }
        }
    }
    if let Some(b) = &delta.before {
        if b.font_id != delta.font_id {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("before.font_id mismatch for '{}'", delta.font_id),
            });
        }
        b.validate()?;
    }
    if let Some(a) = &delta.after {
        if a.font_id != delta.font_id {
            return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                reason: format!("after.font_id mismatch for '{}'", delta.font_id),
            });
        }
        a.validate()?;
    }
    Ok(())
}

fn validate_locale_chain_delta(
    delta: &I18nLocaleChainDelta,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    let norm = validate_locale_field("locale_tag", &delta.locale_tag)?;
    if norm != delta.locale_tag {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!(
                "locale_chain_delta locale_tag '{}' is not canonical '{norm}'",
                delta.locale_tag
            ),
        });
    }
    validate_bounded_text("locale_chain_delta.reason", &delta.reason)?;
    validate_chain_delta_pair(
        "locale_chain_delta",
        &delta.locale_tag,
        delta.op,
        &delta.before_chain,
        &delta.after_chain,
        false,
    )
}

fn validate_script_chain_delta(
    delta: &I18nScriptChainDelta,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    validate_bounded_text("script_chain_delta.reason", &delta.reason)?;
    validate_chain_delta_pair(
        "script_chain_delta",
        delta.script.as_str(),
        delta.op,
        &delta.before_chain,
        &delta.after_chain,
        false,
    )
}

fn validate_locale_fallback_chain_delta(
    delta: &I18nLocaleFallbackChainDelta,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    let norm = validate_locale_field("locale_tag", &delta.locale_tag)?;
    if norm != delta.locale_tag {
        return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
            reason: format!(
                "locale_fallback_chain_delta locale_tag '{}' is not canonical '{norm}'",
                delta.locale_tag
            ),
        });
    }
    validate_bounded_text("locale_fallback_chain_delta.reason", &delta.reason)?;
    validate_chain_delta_pair(
        "locale_fallback_chain_delta",
        &delta.locale_tag,
        delta.op,
        &delta.before_locales,
        &delta.after_locales,
        true,
    )
}

fn validate_chain_delta_pair(
    field: &'static str,
    owner: &str,
    op: I18nFontFallbackDeltaOpKind,
    before: &Option<Vec<String>>,
    after: &Option<Vec<String>>,
    is_locale_targets: bool,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    match op {
        I18nFontFallbackDeltaOpKind::Add => {
            if before.is_some() || after.is_none() {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{field} Add '{owner}' requires only after"),
                });
            }
        }
        I18nFontFallbackDeltaOpKind::Modify => {
            let (Some(b), Some(a)) = (before, after) else {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{field} Modify '{owner}' requires both before and after"),
                });
            };
            if b == a {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{field} Modify '{owner}' is a no-op"),
                });
            }
        }
        I18nFontFallbackDeltaOpKind::Remove => {
            if before.is_none() || after.is_some() {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{field} Remove '{owner}' requires only before"),
                });
            }
        }
    }
    for chain in [before.as_deref(), after.as_deref()].into_iter().flatten() {
        if is_locale_targets {
            if chain.is_empty() || chain.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN {
                return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                    reason: format!("{field}['{owner}'] length {} out of bounds", chain.len()),
                });
            }
            let mut seen = BTreeSet::new();
            for target in chain {
                let norm = validate_locale_field(field, target)?;
                if &norm != target {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: format!(
                            "{field}['{owner}'] target '{target}' is not canonical '{norm}'"
                        ),
                    });
                }
                if target == owner || !seen.insert(target.as_str()) {
                    return Err(I18nFontFallbackDeltaPatchStoreError::InvalidRecord {
                        reason: format!(
                            "{field}['{owner}'] has self-reference or duplicate '{target}'"
                        ),
                    });
                }
            }
        } else {
            validate_font_id_chain(field, owner, chain, None)?;
        }
    }
    Ok(())
}

fn compute_delta_stats(
    font_deltas: &BTreeMap<String, I18nFontEntryDelta>,
    locale_chain_deltas: &BTreeMap<String, I18nLocaleChainDelta>,
    script_chain_deltas: &BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    locale_fallback_chain_deltas: &BTreeMap<String, I18nLocaleFallbackChainDelta>,
) -> I18nFontFallbackDeltaStats {
    let mut s = I18nFontFallbackDeltaStats::default();
    for d in font_deltas.values() {
        match d.op {
            I18nFontFallbackDeltaOpKind::Add => s.fonts_added += 1,
            I18nFontFallbackDeltaOpKind::Modify => s.fonts_modified += 1,
            I18nFontFallbackDeltaOpKind::Remove => s.fonts_removed += 1,
        }
    }
    for d in locale_chain_deltas.values() {
        match d.op {
            I18nFontFallbackDeltaOpKind::Add => s.locale_chains_added += 1,
            I18nFontFallbackDeltaOpKind::Modify => s.locale_chains_modified += 1,
            I18nFontFallbackDeltaOpKind::Remove => s.locale_chains_removed += 1,
        }
    }
    for d in script_chain_deltas.values() {
        match d.op {
            I18nFontFallbackDeltaOpKind::Add => s.script_chains_added += 1,
            I18nFontFallbackDeltaOpKind::Modify => s.script_chains_modified += 1,
            I18nFontFallbackDeltaOpKind::Remove => s.script_chains_removed += 1,
        }
    }
    for d in locale_fallback_chain_deltas.values() {
        match d.op {
            I18nFontFallbackDeltaOpKind::Add => s.locale_fallback_chains_added += 1,
            I18nFontFallbackDeltaOpKind::Modify => s.locale_fallback_chains_modified += 1,
            I18nFontFallbackDeltaOpKind::Remove => s.locale_fallback_chains_removed += 1,
        }
    }
    s.total_deltas = s
        .fonts_added
        .saturating_add(s.fonts_modified)
        .saturating_add(s.fonts_removed)
        .saturating_add(s.locale_chains_added)
        .saturating_add(s.locale_chains_modified)
        .saturating_add(s.locale_chains_removed)
        .saturating_add(s.script_chains_added)
        .saturating_add(s.script_chains_modified)
        .saturating_add(s.script_chains_removed)
        .saturating_add(s.locale_fallback_chains_added)
        .saturating_add(s.locale_fallback_chains_modified)
        .saturating_add(s.locale_fallback_chains_removed);
    s
}

fn ensure_dir_all(dir: &Path) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    fs::create_dir_all(dir).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
        operation: "create directory",
        path: dir.to_path_buf(),
        source,
    })
}

fn read_file_bytes(path: &Path) -> Result<Vec<u8>, I18nFontFallbackDeltaPatchStoreError> {
    fs::read(path).map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
        operation: "read file",
        path: path.to_path_buf(),
        source,
    })
}

fn create_temp_file_with_fault(
    dir: &Path,
    bytes: &[u8],
    fault: I18nFontFallbackDeltaPatchFaultHook,
) -> Result<NamedTempFile, I18nFontFallbackDeltaPatchStoreError> {
    let mut tmp = Builder::new()
        .prefix(".i18n_font_fallback_delta_")
        .suffix(I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(dir)
        .map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
            operation: "create temp file",
            path: dir.to_path_buf(),
            source,
        })?;
    tmp.write_all(bytes)
        .map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
            operation: "write temp file",
            path: tmp.path().to_path_buf(),
            source,
        })?;
    if fault == I18nFontFallbackDeltaPatchFaultHook::FailFsync {
        drop(tmp);
        return Err(I18nFontFallbackDeltaPatchStoreError::FaultInjected {
            hook: fault,
            detail: String::from("injected failure during temp file fsync"),
        });
    }
    tmp.as_file()
        .sync_all()
        .map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
            operation: "sync temp file",
            path: tmp.path().to_path_buf(),
            source,
        })?;
    Ok(tmp)
}

fn persist_temp_file_atomic(
    mut tmp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match tmp.persist(target) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|source| I18nFontFallbackDeltaPatchStoreError::Io {
                        operation: "sync target file",
                        path: target.to_path_buf(),
                        source,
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
                    tmp = err.file;
                    continue;
                }
                return Err(I18nFontFallbackDeltaPatchStoreError::Io {
                    operation: "atomic replace target file",
                    path: target.to_path_buf(),
                    source: err.error,
                });
            }
        }
    }
    Err(I18nFontFallbackDeltaPatchStoreError::Io {
        operation: "atomic replace target file",
        path: target.to_path_buf(),
        source: std::io::Error::other("atomic persist retries exhausted"),
    })
}

fn atomic_write_bytes(
    dir: &Path,
    target: &Path,
    bytes: &[u8],
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    let tmp = create_temp_file_with_fault(dir, bytes, I18nFontFallbackDeltaPatchFaultHook::None)?;
    persist_temp_file_atomic(tmp, target)
}

fn normalize_crlf_to_lf(input: &str) -> String {
    if input.contains('\r') {
        input.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        input.to_owned()
    }
}

// ============================================================================
// Deterministic BLAKE3 Hashing Helpers
// ============================================================================

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_slice(hasher: &mut blake3::Hasher, slice: &[String]) {
    hasher.update(&(slice.len() as u64).to_le_bytes());
    for item in slice {
        hash_str(hasher, item);
    }
}

fn hash_opt_str_slice(hasher: &mut blake3::Hasher, opt: &Option<Vec<String>>) {
    match opt {
        Some(list) => {
            hasher.update(&[1]);
            hash_str_slice(hasher, list);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_font_entry(hasher: &mut blake3::Hasher, f: &I18nFontFallbackDeltaFontEntry) {
    hash_str(hasher, &f.font_id);
    hash_str(hasher, &f.family_name);
    hash_str(hasher, &f.asset_virtual_path);
    hash_str(hasher, f.role.as_str());
    hasher.update(&f.weight_class.to_le_bytes());
    hasher.update(&[u8::from(f.italic)]);
    hasher.update(&f.size_adjust_bps.to_le_bytes());
    hasher.update(&(f.scripts.len() as u64).to_le_bytes());
    for script in &f.scripts {
        hash_str(hasher, script.as_str());
    }
    hasher.update(&(f.locales.len() as u64).to_le_bytes());
    for loc in &f.locales {
        hash_str(hasher, loc);
    }
    hasher.update(&f.min_coverage_bps.to_le_bytes());
    hash_str(hasher, &f.font_blake3_hex);
}

fn hash_font_delta(hasher: &mut blake3::Hasher, d: &I18nFontEntryDelta) {
    hash_str(hasher, &d.font_id);
    hash_str(hasher, d.op.as_str());
    match &d.before {
        Some(f) => {
            hasher.update(&[1]);
            hash_font_entry(hasher, f);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &d.after {
        Some(f) => {
            hasher.update(&[1]);
            hash_font_entry(hasher, f);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_str(hasher, &d.reason);
}

fn hash_locale_chain_delta(hasher: &mut blake3::Hasher, d: &I18nLocaleChainDelta) {
    hash_str(hasher, &d.locale_tag);
    hash_str(hasher, d.op.as_str());
    hash_opt_str_slice(hasher, &d.before_chain);
    hash_opt_str_slice(hasher, &d.after_chain);
    hash_str(hasher, &d.reason);
}

fn hash_script_chain_delta(hasher: &mut blake3::Hasher, d: &I18nScriptChainDelta) {
    hash_str(hasher, d.script.as_str());
    hash_str(hasher, d.op.as_str());
    hash_opt_str_slice(hasher, &d.before_chain);
    hash_opt_str_slice(hasher, &d.after_chain);
    hash_str(hasher, &d.reason);
}

fn hash_locale_fallback_chain_delta(hasher: &mut blake3::Hasher, d: &I18nLocaleFallbackChainDelta) {
    hash_str(hasher, &d.locale_tag);
    hash_str(hasher, d.op.as_str());
    hash_opt_str_slice(hasher, &d.before_locales);
    hash_opt_str_slice(hasher, &d.after_locales);
    hash_str(hasher, &d.reason);
}

fn hash_delta_stats(hasher: &mut blake3::Hasher, s: &I18nFontFallbackDeltaStats) {
    hasher.update(&s.fonts_added.to_le_bytes());
    hasher.update(&s.fonts_modified.to_le_bytes());
    hasher.update(&s.fonts_removed.to_le_bytes());
    hasher.update(&s.locale_chains_added.to_le_bytes());
    hasher.update(&s.locale_chains_modified.to_le_bytes());
    hasher.update(&s.locale_chains_removed.to_le_bytes());
    hasher.update(&s.script_chains_added.to_le_bytes());
    hasher.update(&s.script_chains_modified.to_le_bytes());
    hasher.update(&s.script_chains_removed.to_le_bytes());
    hasher.update(&s.locale_fallback_chains_added.to_le_bytes());
    hasher.update(&s.locale_fallback_chains_modified.to_le_bytes());
    hasher.update(&s.locale_fallback_chains_removed.to_le_bytes());
    hasher.update(&s.total_deltas.to_le_bytes());
}

// ============================================================================
// Handwritten Deterministic JSON Serializer
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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
}

fn write_json_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_json_opt_str_slice(out: &mut String, opt: &Option<Vec<String>>) {
    match opt {
        Some(items) => write_json_str_slice(out, items),
        None => out.push_str("null"),
    }
}

fn write_font_entry_json(f: &I18nFontFallbackDeltaFontEntry, out: &mut String) {
    out.push('{');
    out.push_str("\"font_id\":");
    write_json_str(out, &f.font_id);
    out.push_str(",\"family_name\":");
    write_json_str(out, &f.family_name);
    out.push_str(",\"asset_virtual_path\":");
    write_json_str(out, &f.asset_virtual_path);
    out.push_str(",\"role\":");
    write_json_str(out, f.role.as_str());
    let _ = write!(
        out,
        ",\"weight_class\":{},\"italic\":{},\"size_adjust_bps\":{},\"scripts\":[",
        f.weight_class, f.italic, f.size_adjust_bps
    );
    for (idx, script) in f.scripts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, script.as_str());
    }
    out.push_str("],\"locales\":[");
    for (idx, loc) in f.locales.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, loc);
    }
    let _ = write!(
        out,
        "],\"min_coverage_bps\":{},\"font_blake3_hex\":",
        f.min_coverage_bps
    );
    write_json_str(out, &f.font_blake3_hex);
    out.push('}');
}

fn write_approval_token_json(t: &I18nFontFallbackApprovalToken, out: &mut String) {
    out.push('{');
    out.push_str("\"approver_id\":");
    write_json_str(out, &t.approver_id);
    let _ = write!(out, ",\"approved_tick\":{},\"patch_id\":", t.approved_tick);
    write_json_str(out, &t.patch_id);
    let _ = write!(out, ",\"seq\":{},\"parent_state_chain_blake3_hex\":", t.seq);
    write_json_str(out, &t.parent_state_chain_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(out, &t.content_blake3_hex);
    out.push_str(",\"state_chain_blake3_hex\":");
    write_json_str(out, &t.state_chain_blake3_hex);
    out.push_str(",\"reason\":");
    write_json_str(out, &t.reason);
    out.push_str(",\"approval_blake3_hex\":");
    write_json_str(out, &t.approval_blake3_hex);
    out.push('}');
}

fn write_record_json(r: &I18nFontFallbackDeltaPatchRecord, out: &mut String) {
    out.push('{');
    let _ = write!(
        out,
        "\"schema_version\":{},\"seq\":{},\"patch_id\":",
        r.schema_version, r.seq
    );
    write_json_str(out, &r.patch_id);
    let _ = write!(
        out,
        ",\"logical_tick\":{},\"rollback_of_seq\":",
        r.logical_tick
    );
    match r.rollback_of_seq {
        Some(s) => {
            let _ = write!(out, "{s}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"rollback_of_patch_id\":");
    match &r.rollback_of_patch_id {
        Some(pid) => write_json_str(out, pid),
        None => out.push_str("null"),
    }
    out.push_str(",\"base_baseline_id\":");
    write_json_str(out, &r.base_baseline_id);
    let _ = write!(
        out,
        ",\"base_baseline_sequence\":{},\"base_baseline_blake3_hex\":",
        r.base_baseline_sequence
    );
    write_json_str(out, &r.base_baseline_blake3_hex);
    let _ = write!(
        out,
        ",\"target_baseline_sequence\":{},\"target_default_locale\":",
        r.target_baseline_sequence
    );
    write_json_str(out, &r.target_default_locale);
    out.push_str(",\"target_default_fallback_font_id\":");
    match &r.target_default_fallback_font_id {
        Some(fid) => write_json_str(out, fid),
        None => out.push_str("null"),
    }
    out.push_str(",\"target_global_fallbacks\":");
    write_json_opt_str_slice(out, &r.target_global_fallbacks);

    out.push_str(",\"font_deltas\":{");
    for (idx, (k, d)) in r.font_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"font_id\":");
        write_json_str(out, &d.font_id);
        out.push_str(",\"op\":");
        write_json_str(out, d.op.as_str());
        out.push_str(",\"before\":");
        match &d.before {
            Some(f) => write_font_entry_json(f, out),
            None => out.push_str("null"),
        }
        out.push_str(",\"after\":");
        match &d.after {
            Some(f) => write_font_entry_json(f, out),
            None => out.push_str("null"),
        }
        out.push_str(",\"reason\":");
        write_json_str(out, &d.reason);
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"locale_chain_deltas\":{");
    for (idx, (k, d)) in r.locale_chain_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"locale_tag\":");
        write_json_str(out, &d.locale_tag);
        out.push_str(",\"op\":");
        write_json_str(out, d.op.as_str());
        out.push_str(",\"before_chain\":");
        write_json_opt_str_slice(out, &d.before_chain);
        out.push_str(",\"after_chain\":");
        write_json_opt_str_slice(out, &d.after_chain);
        out.push_str(",\"reason\":");
        write_json_str(out, &d.reason);
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"script_chain_deltas\":{");
    for (idx, (script, d)) in r.script_chain_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, script.as_str());
        out.push_str(":{\"script\":");
        write_json_str(out, d.script.as_str());
        out.push_str(",\"op\":");
        write_json_str(out, d.op.as_str());
        out.push_str(",\"before_chain\":");
        write_json_opt_str_slice(out, &d.before_chain);
        out.push_str(",\"after_chain\":");
        write_json_opt_str_slice(out, &d.after_chain);
        out.push_str(",\"reason\":");
        write_json_str(out, &d.reason);
        out.push('}');
    }
    out.push('}');

    out.push_str(",\"locale_fallback_chain_deltas\":{");
    for (idx, (k, d)) in r.locale_fallback_chain_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, k);
        out.push_str(":{\"locale_tag\":");
        write_json_str(out, &d.locale_tag);
        out.push_str(",\"op\":");
        write_json_str(out, d.op.as_str());
        out.push_str(",\"before_locales\":");
        write_json_opt_str_slice(out, &d.before_locales);
        out.push_str(",\"after_locales\":");
        write_json_opt_str_slice(out, &d.after_locales);
        out.push_str(",\"reason\":");
        write_json_str(out, &d.reason);
        out.push('}');
    }
    out.push('}');

    let s = &r.stats;
    let _ = write!(
        out,
        ",\"stats\":{{\"fonts_added\":{},\"fonts_modified\":{},\"fonts_removed\":{},\"locale_chains_added\":{},\"locale_chains_modified\":{},\"locale_chains_removed\":{},\"script_chains_added\":{},\"script_chains_modified\":{},\"script_chains_removed\":{},\"locale_fallback_chains_added\":{},\"locale_fallback_chains_modified\":{},\"locale_fallback_chains_removed\":{},\"total_deltas\":{}}}",
        s.fonts_added,
        s.fonts_modified,
        s.fonts_removed,
        s.locale_chains_added,
        s.locale_chains_modified,
        s.locale_chains_removed,
        s.script_chains_added,
        s.script_chains_modified,
        s.script_chains_removed,
        s.locale_fallback_chains_added,
        s.locale_fallback_chains_modified,
        s.locale_fallback_chains_removed,
        s.total_deltas,
    );

    out.push_str(",\"tags\":[");
    for (idx, tag) in r.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(out, tag);
    }
    out.push_str("],\"notes\":");
    write_json_str(out, &r.notes);
    out.push_str(",\"parent_state_chain_blake3_hex\":");
    write_json_str(out, &r.parent_state_chain_blake3_hex);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(out, &r.content_blake3_hex);
    out.push_str(",\"state_chain_blake3_hex\":");
    write_json_str(out, &r.state_chain_blake3_hex);
    out.push_str(",\"approval\":");
    match &r.approval {
        Some(t) => write_approval_token_json(t, out),
        None => out.push_str("null"),
    }
    out.push('}');
}

// ============================================================================
// Handwritten Strict JSON Parser (Rejects Floats, Duplicate Keys, Unknown Fields)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: impl Into<String>) -> I18nFontFallbackDeltaPatchStoreError {
        I18nFontFallbackDeltaPatchStoreError::JsonCodec {
            reason: format!("at byte {}: {}", self.pos, msg.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\t' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters"));
        }
        Ok(())
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nFontFallbackDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b't') => {
                self.consume_literal(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.consume_literal(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.consume_literal(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-') => Err(self.err("negative numbers are not allowed")),
            Some(b) if b.is_ascii_digit() => Ok(JsonVal::U64(self.parse_u64()?)),
            Some(other) => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
            None => Err(self.err("unexpected EOF")),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, I18nFontFallbackDeltaPatchStoreError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if let Some(b) = self.peek()
            && matches!(b, b'.' | b'e' | b'E')
        {
            return Err(self.err("floating-point numbers are strictly forbidden"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(self.err("leading zeros are not allowed in JSON integer"));
        }
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 integer '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\u escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| self.err("invalid \\u escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            self.pos += 4;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("unsupported escape sequence")),
                    }
                }
                c if c < 0x20 => return Err(self.err("unescaped control character in string")),
                _ => {
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in string"))?;
                    let Some(ch) = rest.chars().next() else {
                        return Err(self.err("unexpected EOF in string"));
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nFontFallbackDeltaPatchStoreError> {
        self.pos += 1;
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            arr.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, I18nFontFallbackDeltaPatchStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate object key '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

fn json_err(reason: impl Into<String>) -> I18nFontFallbackDeltaPatchStoreError {
    I18nFontFallbackDeltaPatchStoreError::JsonCodec {
        reason: reason.into(),
    }
}

fn as_obj<'a>(
    v: &'a JsonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, JsonVal>, I18nFontFallbackDeltaPatchStoreError> {
    match v {
        JsonVal::Obj(m) => Ok(m),
        _ => Err(json_err(format!("{ctx}: expected JSON object"))),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), I18nFontFallbackDeltaPatchStoreError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(format!("{ctx}: unknown field '{key}'")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonVal, I18nFontFallbackDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(format!("{ctx}: missing required field '{key}'")))
}

fn req_str(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<String, I18nFontFallbackDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Str(s) => Ok(s.clone()),
        _ => Err(json_err(format!("{ctx}.{key}: expected string"))),
    }
}

fn req_opt_str(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<Option<String>, I18nFontFallbackDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!("{ctx}.{key}: expected string or null"))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u64, I18nFontFallbackDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::U64(n) => Ok(*n),
        _ => Err(json_err(format!("{ctx}.{key}: expected unsigned integer"))),
    }
}

fn req_opt_u64(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<Option<u64>, I18nFontFallbackDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Null => Ok(None),
        JsonVal::U64(n) => Ok(Some(*n)),
        _ => Err(json_err(format!("{ctx}.{key}: expected u64 or null"))),
    }
}

fn req_u32(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u32, I18nFontFallbackDeltaPatchStoreError> {
    let n = req_u64(obj, key, ctx)?;
    u32::try_from(n).map_err(|_| json_err(format!("{ctx}.{key}: u32 overflow ({n})")))
}

fn req_u16(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<u16, I18nFontFallbackDeltaPatchStoreError> {
    let n = req_u64(obj, key, ctx)?;
    u16::try_from(n).map_err(|_| json_err(format!("{ctx}.{key}: u16 overflow ({n})")))
}

fn req_bool(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<bool, I18nFontFallbackDeltaPatchStoreError> {
    match req_field(obj, key, ctx)? {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("{ctx}.{key}: expected boolean"))),
    }
}

fn decode_str_vec(
    val: &JsonVal,
    ctx: &str,
) -> Result<Vec<String>, I18nFontFallbackDeltaPatchStoreError> {
    match val {
        JsonVal::Arr(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    JsonVal::Str(s) => out.push(s.clone()),
                    _ => return Err(json_err(format!("{ctx}: expected string element"))),
                }
            }
            Ok(out)
        }
        _ => Err(json_err(format!("{ctx}: expected array"))),
    }
}

fn decode_opt_str_vec(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<Vec<String>>, I18nFontFallbackDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        other => Ok(Some(decode_str_vec(other, ctx)?)),
    }
}

fn decode_font_entry_json(
    val: &JsonVal,
) -> Result<I18nFontFallbackDeltaFontEntry, I18nFontFallbackDeltaPatchStoreError> {
    let obj = as_obj(val, "font_entry")?;
    check_allowed_keys(
        obj,
        &[
            "font_id",
            "family_name",
            "asset_virtual_path",
            "role",
            "weight_class",
            "italic",
            "size_adjust_bps",
            "scripts",
            "locales",
            "min_coverage_bps",
            "font_blake3_hex",
        ],
        "font_entry",
    )?;
    let role_str = req_str(obj, "role", "font_entry")?;
    let role = I18nFontFallbackDeltaRole::from_exact_str(&role_str)
        .ok_or_else(|| json_err(format!("invalid role '{role_str}'")))?;

    let mut scripts = BTreeSet::new();
    for s in decode_str_vec(
        req_field(obj, "scripts", "font_entry")?,
        "font_entry.scripts",
    )? {
        let parsed = I18nFontFallbackDeltaScript::from_exact_str(&s)
            .ok_or_else(|| json_err(format!("invalid script '{s}'")))?;
        scripts.insert(parsed);
    }
    let locales: BTreeSet<String> = decode_str_vec(
        req_field(obj, "locales", "font_entry")?,
        "font_entry.locales",
    )?
    .into_iter()
    .collect();

    Ok(I18nFontFallbackDeltaFontEntry {
        font_id: req_str(obj, "font_id", "font_entry")?,
        family_name: req_str(obj, "family_name", "font_entry")?,
        asset_virtual_path: req_str(obj, "asset_virtual_path", "font_entry")?,
        role,
        weight_class: req_u16(obj, "weight_class", "font_entry")?,
        italic: req_bool(obj, "italic", "font_entry")?,
        size_adjust_bps: req_u32(obj, "size_adjust_bps", "font_entry")?,
        scripts,
        locales,
        min_coverage_bps: req_u32(obj, "min_coverage_bps", "font_entry")?,
        font_blake3_hex: req_str(obj, "font_blake3_hex", "font_entry")?,
    })
}

fn decode_approval_token_json(
    val: &JsonVal,
) -> Result<I18nFontFallbackApprovalToken, I18nFontFallbackDeltaPatchStoreError> {
    let obj = as_obj(val, "approval")?;
    check_allowed_keys(
        obj,
        &[
            "approver_id",
            "approved_tick",
            "patch_id",
            "seq",
            "parent_state_chain_blake3_hex",
            "content_blake3_hex",
            "state_chain_blake3_hex",
            "reason",
            "approval_blake3_hex",
        ],
        "approval",
    )?;
    Ok(I18nFontFallbackApprovalToken {
        approver_id: req_str(obj, "approver_id", "approval")?,
        approved_tick: req_u64(obj, "approved_tick", "approval")?,
        patch_id: req_str(obj, "patch_id", "approval")?,
        seq: req_u64(obj, "seq", "approval")?,
        parent_state_chain_blake3_hex: req_str(obj, "parent_state_chain_blake3_hex", "approval")?,
        content_blake3_hex: req_str(obj, "content_blake3_hex", "approval")?,
        state_chain_blake3_hex: req_str(obj, "state_chain_blake3_hex", "approval")?,
        reason: req_str(obj, "reason", "approval")?,
        approval_blake3_hex: req_str(obj, "approval_blake3_hex", "approval")?,
    })
}

fn decode_record_from_json(
    val: &JsonVal,
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaPatchStoreError> {
    let obj = as_obj(val, "record")?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "seq",
            "patch_id",
            "logical_tick",
            "rollback_of_seq",
            "rollback_of_patch_id",
            "base_baseline_id",
            "base_baseline_sequence",
            "base_baseline_blake3_hex",
            "target_baseline_sequence",
            "target_default_locale",
            "target_default_fallback_font_id",
            "target_global_fallbacks",
            "font_deltas",
            "locale_chain_deltas",
            "script_chain_deltas",
            "locale_fallback_chain_deltas",
            "stats",
            "tags",
            "notes",
            "parent_state_chain_blake3_hex",
            "content_blake3_hex",
            "state_chain_blake3_hex",
            "approval",
        ],
        "record",
    )?;

    let mut font_deltas = BTreeMap::new();
    for (k, v) in as_obj(req_field(obj, "font_deltas", "record")?, "font_deltas")? {
        let dobj = as_obj(v, "font_delta")?;
        check_allowed_keys(
            dobj,
            &["font_id", "op", "before", "after", "reason"],
            "font_delta",
        )?;
        let op_str = req_str(dobj, "op", "font_delta")?;
        let op = I18nFontFallbackDeltaOpKind::from_exact_str(&op_str)
            .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
        let before = match req_field(dobj, "before", "font_delta")? {
            JsonVal::Null => None,
            other => Some(decode_font_entry_json(other)?),
        };
        let after = match req_field(dobj, "after", "font_delta")? {
            JsonVal::Null => None,
            other => Some(decode_font_entry_json(other)?),
        };
        font_deltas.insert(
            k.clone(),
            I18nFontEntryDelta {
                font_id: req_str(dobj, "font_id", "font_delta")?,
                op,
                before,
                after,
                reason: req_str(dobj, "reason", "font_delta")?,
            },
        );
    }

    let mut locale_chain_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "locale_chain_deltas", "record")?,
        "locale_chain_deltas",
    )? {
        let dobj = as_obj(v, "locale_chain_delta")?;
        check_allowed_keys(
            dobj,
            &["locale_tag", "op", "before_chain", "after_chain", "reason"],
            "locale_chain_delta",
        )?;
        let op_str = req_str(dobj, "op", "locale_chain_delta")?;
        let op = I18nFontFallbackDeltaOpKind::from_exact_str(&op_str)
            .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
        locale_chain_deltas.insert(
            k.clone(),
            I18nLocaleChainDelta {
                locale_tag: req_str(dobj, "locale_tag", "locale_chain_delta")?,
                op,
                before_chain: decode_opt_str_vec(
                    req_field(dobj, "before_chain", "locale_chain_delta")?,
                    "before_chain",
                )?,
                after_chain: decode_opt_str_vec(
                    req_field(dobj, "after_chain", "locale_chain_delta")?,
                    "after_chain",
                )?,
                reason: req_str(dobj, "reason", "locale_chain_delta")?,
            },
        );
    }

    let mut script_chain_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "script_chain_deltas", "record")?,
        "script_chain_deltas",
    )? {
        let key_script = I18nFontFallbackDeltaScript::from_exact_str(k)
            .ok_or_else(|| json_err(format!("invalid script key '{k}'")))?;
        let dobj = as_obj(v, "script_chain_delta")?;
        check_allowed_keys(
            dobj,
            &["script", "op", "before_chain", "after_chain", "reason"],
            "script_chain_delta",
        )?;
        let script_str = req_str(dobj, "script", "script_chain_delta")?;
        let script = I18nFontFallbackDeltaScript::from_exact_str(&script_str)
            .ok_or_else(|| json_err(format!("invalid script '{script_str}'")))?;
        let op_str = req_str(dobj, "op", "script_chain_delta")?;
        let op = I18nFontFallbackDeltaOpKind::from_exact_str(&op_str)
            .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
        script_chain_deltas.insert(
            key_script,
            I18nScriptChainDelta {
                script,
                op,
                before_chain: decode_opt_str_vec(
                    req_field(dobj, "before_chain", "script_chain_delta")?,
                    "before_chain",
                )?,
                after_chain: decode_opt_str_vec(
                    req_field(dobj, "after_chain", "script_chain_delta")?,
                    "after_chain",
                )?,
                reason: req_str(dobj, "reason", "script_chain_delta")?,
            },
        );
    }

    let mut locale_fallback_chain_deltas = BTreeMap::new();
    for (k, v) in as_obj(
        req_field(obj, "locale_fallback_chain_deltas", "record")?,
        "locale_fallback_chain_deltas",
    )? {
        let dobj = as_obj(v, "locale_fallback_chain_delta")?;
        check_allowed_keys(
            dobj,
            &[
                "locale_tag",
                "op",
                "before_locales",
                "after_locales",
                "reason",
            ],
            "locale_fallback_chain_delta",
        )?;
        let op_str = req_str(dobj, "op", "locale_fallback_chain_delta")?;
        let op = I18nFontFallbackDeltaOpKind::from_exact_str(&op_str)
            .ok_or_else(|| json_err(format!("invalid op '{op_str}'")))?;
        locale_fallback_chain_deltas.insert(
            k.clone(),
            I18nLocaleFallbackChainDelta {
                locale_tag: req_str(dobj, "locale_tag", "locale_fallback_chain_delta")?,
                op,
                before_locales: decode_opt_str_vec(
                    req_field(dobj, "before_locales", "locale_fallback_chain_delta")?,
                    "before_locales",
                )?,
                after_locales: decode_opt_str_vec(
                    req_field(dobj, "after_locales", "locale_fallback_chain_delta")?,
                    "after_locales",
                )?,
                reason: req_str(dobj, "reason", "locale_fallback_chain_delta")?,
            },
        );
    }

    let sobj = as_obj(req_field(obj, "stats", "record")?, "stats")?;
    check_allowed_keys(
        sobj,
        &[
            "fonts_added",
            "fonts_modified",
            "fonts_removed",
            "locale_chains_added",
            "locale_chains_modified",
            "locale_chains_removed",
            "script_chains_added",
            "script_chains_modified",
            "script_chains_removed",
            "locale_fallback_chains_added",
            "locale_fallback_chains_modified",
            "locale_fallback_chains_removed",
            "total_deltas",
        ],
        "stats",
    )?;
    let stats = I18nFontFallbackDeltaStats {
        fonts_added: req_u32(sobj, "fonts_added", "stats")?,
        fonts_modified: req_u32(sobj, "fonts_modified", "stats")?,
        fonts_removed: req_u32(sobj, "fonts_removed", "stats")?,
        locale_chains_added: req_u32(sobj, "locale_chains_added", "stats")?,
        locale_chains_modified: req_u32(sobj, "locale_chains_modified", "stats")?,
        locale_chains_removed: req_u32(sobj, "locale_chains_removed", "stats")?,
        script_chains_added: req_u32(sobj, "script_chains_added", "stats")?,
        script_chains_modified: req_u32(sobj, "script_chains_modified", "stats")?,
        script_chains_removed: req_u32(sobj, "script_chains_removed", "stats")?,
        locale_fallback_chains_added: req_u32(sobj, "locale_fallback_chains_added", "stats")?,
        locale_fallback_chains_modified: req_u32(sobj, "locale_fallback_chains_modified", "stats")?,
        locale_fallback_chains_removed: req_u32(sobj, "locale_fallback_chains_removed", "stats")?,
        total_deltas: req_u32(sobj, "total_deltas", "stats")?,
    };

    let tags: BTreeSet<String> = decode_str_vec(req_field(obj, "tags", "record")?, "record.tags")?
        .into_iter()
        .collect();

    let approval = match req_field(obj, "approval", "record")? {
        JsonVal::Null => None,
        other => Some(decode_approval_token_json(other)?),
    };

    Ok(I18nFontFallbackDeltaPatchRecord {
        schema_version: req_u32(obj, "schema_version", "record")?,
        seq: req_u64(obj, "seq", "record")?,
        patch_id: req_str(obj, "patch_id", "record")?,
        logical_tick: req_u64(obj, "logical_tick", "record")?,
        rollback_of_seq: req_opt_u64(obj, "rollback_of_seq", "record")?,
        rollback_of_patch_id: req_opt_str(obj, "rollback_of_patch_id", "record")?,
        base_baseline_id: req_str(obj, "base_baseline_id", "record")?,
        base_baseline_sequence: req_u64(obj, "base_baseline_sequence", "record")?,
        base_baseline_blake3_hex: req_str(obj, "base_baseline_blake3_hex", "record")?,
        target_baseline_sequence: req_u64(obj, "target_baseline_sequence", "record")?,
        target_default_locale: req_str(obj, "target_default_locale", "record")?,
        target_default_fallback_font_id: req_opt_str(
            obj,
            "target_default_fallback_font_id",
            "record",
        )?,
        target_global_fallbacks: decode_opt_str_vec(
            req_field(obj, "target_global_fallbacks", "record")?,
            "target_global_fallbacks",
        )?,
        font_deltas,
        locale_chain_deltas,
        script_chain_deltas,
        locale_fallback_chain_deltas,
        stats,
        tags,
        notes: req_str(obj, "notes", "record")?,
        parent_state_chain_blake3_hex: req_str(obj, "parent_state_chain_blake3_hex", "record")?,
        content_blake3_hex: req_str(obj, "content_blake3_hex", "record")?,
        state_chain_blake3_hex: req_str(obj, "state_chain_blake3_hex", "record")?,
        approval,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn make_font(
        id: &str,
        family: &str,
        path: &str,
        script: I18nFontFallbackDeltaScript,
        locale: &str,
    ) -> I18nFontFallbackDeltaFontEntry {
        I18nFontFallbackDeltaFontEntry::new(
            id,
            family,
            path,
            I18nFontFallbackDeltaRole::Primary,
            400,
            false,
            10_000,
            BTreeSet::from([script]),
            BTreeSet::from([locale.to_owned()]),
            9_900,
            hex64('a'),
        )
        .expect("font entry must be valid")
    }

    #[test]
    fn canonical_ron_and_json_double_roundtrip_is_byte_identical() {
        let mut fonts = BTreeMap::new();
        let f_en = make_font(
            "inter-regular",
            "Inter",
            "fonts/latin/Inter-Regular.ttf",
            I18nFontFallbackDeltaScript::Latin,
            "en-US",
        );
        fonts.insert(f_en.font_id.clone(), f_en);

        let baseline = I18nFontFallbackBaseline::new(
            "font-baseline-main",
            1,
            "en-US",
            Some(String::from("inter-regular")),
            fonts,
            BTreeMap::from([(String::from("en-US"), vec![String::from("inter-regular")])]),
            BTreeMap::from([(
                I18nFontFallbackDeltaScript::Latin,
                vec![String::from("inter-regular")],
            )]),
            BTreeMap::new(),
            vec![String::from("inter-regular")],
        )
        .expect("baseline valid");

        let f_zh = make_font(
            "noto-cjk-sc",
            "Noto Sans CJK SC",
            "fonts/cjk/NotoSansCJKsc-Regular.otf",
            I18nFontFallbackDeltaScript::HanSimplified,
            "zh-Hans-CN",
        );
        let unapproved = I18nFontFallbackDeltaPatchRecord::build_unapproved(
            I18nFontFallbackDeltaPatchBuildParams {
                patch_id: String::from("patch-cjk-01"),
                seq: 1,
                logical_tick: 100,
                parent_state_chain_blake3_hex: String::from(
                    I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
                ),
                rollback_of_seq: None,
                rollback_of_patch_id: None,
                base_baseline_id: baseline.baseline_id.clone(),
                base_baseline_sequence: baseline.sequence,
                base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
                target_baseline_sequence: 2,
                target_default_locale: String::from("en-US"),
                target_default_fallback_font_id: Some(String::from("inter-regular")),
                target_global_fallbacks: None,
                font_deltas: BTreeMap::from([(
                    f_zh.font_id.clone(),
                    I18nFontEntryDelta {
                        font_id: f_zh.font_id.clone(),
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before: None,
                        after: Some(f_zh),
                        reason: String::from("add CJK SC font"),
                    },
                )]),
                locale_chain_deltas: BTreeMap::from([(
                    String::from("zh-Hans-CN"),
                    I18nLocaleChainDelta {
                        locale_tag: String::from("zh-Hans-CN"),
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before_chain: None,
                        after_chain: Some(vec![
                            String::from("noto-cjk-sc"),
                            String::from("inter-regular"),
                        ]),
                        reason: String::from("add zh-Hans-CN chain"),
                    },
                )]),
                script_chain_deltas: BTreeMap::new(),
                locale_fallback_chain_deltas: BTreeMap::new(),
                tags: BTreeSet::from([String::from("cjk")]),
                notes: String::from("spec 297 test"),
            },
        )
        .expect("build record");

        let challenge = unapproved.approval_challenge().expect("challenge");
        let token = I18nFontFallbackApprovalToken::issue(
            &challenge,
            "reviewer-core",
            101,
            "approved for cjk",
        )
        .expect("issue token");
        let approved = unapproved.with_approval(token).expect("attach token");

        let ron1 = to_canonical_i18n_font_fallback_delta_patch_ron(&approved).expect("ron1");
        let parsed_ron = parse_i18n_font_fallback_delta_patch_ron_str(&ron1).expect("parse ron");
        assert_eq!(parsed_ron, approved);
        let ron2 = to_canonical_i18n_font_fallback_delta_patch_ron(&parsed_ron).expect("ron2");
        assert_eq!(ron1, ron2);

        let json1 = to_canonical_i18n_font_fallback_delta_patch_json(&approved).expect("json1");
        let parsed_json =
            parse_i18n_font_fallback_delta_patch_json_str(&json1).expect("parse json");
        assert_eq!(parsed_json, approved);
        let json2 = to_canonical_i18n_font_fallback_delta_patch_json(&parsed_json).expect("json2");
        assert_eq!(json1, json2);

        let float_json = json1.replacen("\"seq\":1", "\"seq\":1.5", 1);
        assert!(matches!(
            parse_i18n_font_fallback_delta_patch_json_str(&float_json),
            Err(I18nFontFallbackDeltaPatchStoreError::JsonCodec { .. })
        ));
    }
}

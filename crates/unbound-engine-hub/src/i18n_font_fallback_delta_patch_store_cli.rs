//! 国际化字体回退增量补丁存储（`I18nFontFallbackDeltaPatchStore`）离线校验、对比、审计与安全清理 CLI（Spec #297）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `i18n_font_fallback_delta_patch_store.rs`（PR #571）的数据模型、双层 BLAKE3 摘要域、
//!   审批令牌摘要、历史文件命名与校验语义逐字节对齐；
//! - 确定性：零浮点运算、零墙钟时间、全量 `BTreeMap`/`BTreeSet` 字典序输出；
//! - 支持 `inspect` / `verify` / `diff` / `audit` / `prune` 子命令、`text|json|ron` 输出格式与 `--out` 原子落盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::HubError;
use crate::json::ParsedJson;

/// Hub 离线国际化字体回退增量补丁存储 CLI JSON 输出协议版本。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 国际化字体回退增量补丁快照 Schema 版本（与 Persist 层对齐）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_font_fallback_delta_patches";
/// 当前生效补丁文件名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_font_fallback_delta_patch.ron";
/// 历史补丁子目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离文件后缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 默认历史保留数量。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单次补丁最大允许增量条目总数。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单条字体/Locale 回退链最大允许长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN: usize = 32;
/// 标识符最小长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 标识符最大长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 文本说明最大长度。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN: usize = 256;
/// 覆盖率/缩放万分比基数（100.00%）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE: u32 = 10_000;
/// 创世链哈希（64 个 `'0'`）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MIN_WEIGHT_CLASS: u16 = 1;
const MAX_WEIGHT_CLASS: u16 = 1000;
const MIN_SIZE_ADJUST_BPS: u32 = 5_000;
const MAX_SIZE_ADJUST_BPS: u32 = 20_000;
const MAX_FAMILY_NAME_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;

const CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.content.v1\0";
const STATE_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.state_chain.v1\0";
const APPROVAL_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.approval.v1\0";
const DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.i18n_font_fallback_delta_patch.diff.v1\0";

const RESERVED_ASSET_PREFIXES: &[&str] = &["engine/internal/", "crash-bundle/", "meta/"];

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaPatchStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl I18nFontFallbackDeltaPatchStoreOutputFormat {
    /// 返回稳定小写格式名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 国际化字体回退覆盖文字系统（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaScript {
    Latin,
    HanSimplified,
    HanTraditional,
    Japanese,
    Korean,
    Arabic,
    Hebrew,
    Cyrillic,
    Greek,
    Devanagari,
    Thai,
    Emoji,
    Symbols,
    Common,
}

impl I18nFontFallbackDeltaScript {
    /// 返回稳定变体名称。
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

    /// 从变体名称解析。
    #[must_use]
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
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

/// 国际化字体角色（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaRole {
    Primary,
    ScriptFallback,
    SymbolFallback,
    LastResort,
}

impl I18nFontFallbackDeltaRole {
    /// 返回稳定变体名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::ScriptFallback => "ScriptFallback",
            Self::SymbolFallback => "SymbolFallback",
            Self::LastResort => "LastResort",
        }
    }

    /// 从变体名称解析。
    #[must_use]
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "Primary" => Some(Self::Primary),
            "ScriptFallback" => Some(Self::ScriptFallback),
            "SymbolFallback" => Some(Self::SymbolFallback),
            "LastResort" => Some(Self::LastResort),
            _ => None,
        }
    }
}

/// 增量操作类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nFontFallbackDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl I18nFontFallbackDeltaOpKind {
    /// 返回稳定变体名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    /// 从变体名称解析。
    #[must_use]
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "Add" => Some(Self::Add),
            "Modify" => Some(Self::Modify),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 字体条目镜像（与 Persist 层 `I18nFontFallbackDeltaFontEntry` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaFontEntry {
    pub font_id: String,
    pub family_name: String,
    pub asset_virtual_path: String,
    pub role: I18nFontFallbackDeltaRole,
    pub weight_class: u16,
    pub italic: bool,
    pub size_adjust_bps: u32,
    pub scripts: BTreeSet<I18nFontFallbackDeltaScript>,
    pub locales: BTreeSet<String>,
    pub min_coverage_bps: u32,
    pub font_blake3_hex: String,
}

/// 字体条目增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontEntryDelta {
    pub font_id: String,
    pub op: I18nFontFallbackDeltaOpKind,
    pub before: Option<I18nFontFallbackDeltaFontEntry>,
    pub after: Option<I18nFontFallbackDeltaFontEntry>,
    pub reason: String,
}

/// Locale 字体回退链增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleChainDelta {
    pub locale_tag: String,
    pub op: I18nFontFallbackDeltaOpKind,
    pub before_chain: Option<Vec<String>>,
    pub after_chain: Option<Vec<String>>,
    pub reason: String,
}

/// Script 字体回退链增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nScriptChainDelta {
    pub script: I18nFontFallbackDeltaScript,
    pub op: I18nFontFallbackDeltaOpKind,
    pub before_chain: Option<Vec<String>>,
    pub after_chain: Option<Vec<String>>,
    pub reason: String,
}

/// Locale -> Locale 回退链增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleFallbackChainDelta {
    pub locale_tag: String,
    pub op: I18nFontFallbackDeltaOpKind,
    pub before_locales: Option<Vec<String>>,
    pub after_locales: Option<Vec<String>>,
    pub reason: String,
}

/// 增量补丁统计计数。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaStats {
    pub fonts_added: u32,
    pub fonts_modified: u32,
    pub fonts_removed: u32,
    pub locale_chains_added: u32,
    pub locale_chains_modified: u32,
    pub locale_chains_removed: u32,
    pub script_chains_added: u32,
    pub script_chains_modified: u32,
    pub script_chains_removed: u32,
    pub locale_fallback_chains_added: u32,
    pub locale_fallback_chains_modified: u32,
    pub locale_fallback_chains_removed: u32,
    pub total_deltas: u32,
}

/// 审批令牌（与 Persist 层 `I18nFontFallbackApprovalToken` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackApprovalToken {
    pub approver_id: String,
    pub approved_tick: u64,
    pub patch_id: String,
    pub seq: u64,
    pub parent_state_chain_blake3_hex: String,
    pub content_blake3_hex: String,
    pub state_chain_blake3_hex: String,
    pub reason: String,
    pub approval_blake3_hex: String,
}

/// 国际化字体回退增量补丁持久化记录（与 Persist 层 `I18nFontFallbackDeltaPatchRecord` 对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchRecord {
    pub schema_version: u32,
    pub seq: u64,
    pub patch_id: String,
    pub logical_tick: u64,
    pub rollback_of_seq: Option<u64>,
    pub rollback_of_patch_id: Option<String>,
    pub base_baseline_id: String,
    pub base_baseline_sequence: u64,
    pub base_baseline_blake3_hex: String,
    pub target_baseline_sequence: u64,
    pub target_default_locale: String,
    pub target_default_fallback_font_id: Option<String>,
    pub target_global_fallbacks: Option<Vec<String>>,
    pub font_deltas: BTreeMap<String, I18nFontEntryDelta>,
    pub locale_chain_deltas: BTreeMap<String, I18nLocaleChainDelta>,
    pub script_chain_deltas: BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    pub locale_fallback_chain_deltas: BTreeMap<String, I18nLocaleFallbackChainDelta>,
    pub stats: I18nFontFallbackDeltaStats,
    pub tags: BTreeSet<String>,
    pub notes: String,
    pub parent_state_chain_blake3_hex: String,
    pub content_blake3_hex: String,
    pub state_chain_blake3_hex: String,
    pub approval: Option<I18nFontFallbackApprovalToken>,
}

/// 构建增量补丁记录的参数（用于离线测试与夹具生成）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchBuildParams {
    pub seq: u64,
    pub patch_id: String,
    pub logical_tick: u64,
    pub rollback_of_seq: Option<u64>,
    pub rollback_of_patch_id: Option<String>,
    pub base_baseline_id: String,
    pub base_baseline_sequence: u64,
    pub base_baseline_blake3_hex: String,
    pub target_baseline_sequence: u64,
    pub target_default_locale: String,
    pub target_default_fallback_font_id: Option<String>,
    pub target_global_fallbacks: Option<Vec<String>>,
    pub font_deltas: BTreeMap<String, I18nFontEntryDelta>,
    pub locale_chain_deltas: BTreeMap<String, I18nLocaleChainDelta>,
    pub script_chain_deltas: BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    pub locale_fallback_chain_deltas: BTreeMap<String, I18nLocaleFallbackChainDelta>,
    pub tags: BTreeSet<String>,
    pub notes: String,
    pub parent_state_chain_blake3_hex: String,
}

impl I18nFontFallbackDeltaPatchRecord {
    /// 根据构建参数计算统计信息与双层 BLAKE3 摘要并完成结构校验。
    pub fn build(params: I18nFontFallbackDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_stats(
            &params.font_deltas,
            &params.locale_chain_deltas,
            &params.script_chain_deltas,
            &params.locale_fallback_chain_deltas,
        )?;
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
            target_default_locale: params.target_default_locale,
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
        record.verify_record(false)?;
        Ok(record)
    }

    /// 为当前补丁记录生成并挂载合规审批令牌。
    pub fn with_approval(
        mut self,
        approver_id: impl Into<String>,
        approved_tick: u64,
        reason: impl Into<String>,
    ) -> Result<Self, String> {
        let approver_id = approver_id.into();
        let reason = reason.into();
        validate_slug_id(&approver_id, "approver_id")?;
        validate_text_field(&reason, "approval.reason")?;
        let mut token = I18nFontFallbackApprovalToken {
            approver_id,
            approved_tick,
            patch_id: self.patch_id.clone(),
            seq: self.seq,
            parent_state_chain_blake3_hex: self.parent_state_chain_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            state_chain_blake3_hex: self.state_chain_blake3_hex.clone(),
            reason,
            approval_blake3_hex: String::new(),
        };
        token.approval_blake3_hex = compute_approval_blake3_hex(&token);
        self.approval = Some(token);
        self.verify_record(true)?;
        Ok(self)
    }

    /// 计算增量内容层 BLAKE3 摘要（与 Persist 层逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(CONTENT_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.base_baseline_id);
        hasher.write_bytes(&self.base_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.base_baseline_blake3_hex);
        hasher.write_bytes(&self.target_baseline_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.target_default_locale);
        hash_opt_str(&mut hasher, self.target_default_fallback_font_id.as_deref());
        match &self.target_global_fallbacks {
            Some(list) => {
                hasher.write_bytes(&[1]);
                hash_str_slice(&mut hasher, list);
            }
            None => hasher.write_bytes(&[0]),
        }

        hasher.write_bytes(&(self.font_deltas.len() as u64).to_le_bytes());
        for (id, delta) in &self.font_deltas {
            hash_str(&mut hasher, id);
            hash_str(&mut hasher, &delta.font_id);
            hash_str(&mut hasher, delta.op.as_str());
            hash_opt_font_entry(&mut hasher, delta.before.as_ref());
            hash_opt_font_entry(&mut hasher, delta.after.as_ref());
            hash_str(&mut hasher, &delta.reason);
        }

        hasher.write_bytes(&(self.locale_chain_deltas.len() as u64).to_le_bytes());
        for (loc, delta) in &self.locale_chain_deltas {
            hash_str(&mut hasher, loc);
            hash_str(&mut hasher, &delta.locale_tag);
            hash_str(&mut hasher, delta.op.as_str());
            hash_opt_str_slice(&mut hasher, delta.before_chain.as_deref());
            hash_opt_str_slice(&mut hasher, delta.after_chain.as_deref());
            hash_str(&mut hasher, &delta.reason);
        }

        hasher.write_bytes(&(self.script_chain_deltas.len() as u64).to_le_bytes());
        for (script, delta) in &self.script_chain_deltas {
            hash_str(&mut hasher, script.as_str());
            hash_str(&mut hasher, delta.script.as_str());
            hash_str(&mut hasher, delta.op.as_str());
            hash_opt_str_slice(&mut hasher, delta.before_chain.as_deref());
            hash_opt_str_slice(&mut hasher, delta.after_chain.as_deref());
            hash_str(&mut hasher, &delta.reason);
        }

        hasher.write_bytes(&(self.locale_fallback_chain_deltas.len() as u64).to_le_bytes());
        for (loc, delta) in &self.locale_fallback_chain_deltas {
            hash_str(&mut hasher, loc);
            hash_str(&mut hasher, &delta.locale_tag);
            hash_str(&mut hasher, delta.op.as_str());
            hash_opt_str_slice(&mut hasher, delta.before_locales.as_deref());
            hash_opt_str_slice(&mut hasher, delta.after_locales.as_deref());
            hash_str(&mut hasher, &delta.reason);
        }

        hash_stats(&mut hasher, &self.stats);
        hash_str(&mut hasher, &self.notes);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算状态链层 BLAKE3 摘要（与 Persist 层逐字节一致）。
    #[must_use]
    pub fn compute_state_chain_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(STATE_CHAIN_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hasher.write_bytes(&self.seq.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.write_bytes(&self.logical_tick.to_le_bytes());
        match self.rollback_of_seq {
            Some(seq) => {
                hasher.write_bytes(&[1]);
                hasher.write_bytes(&seq.to_le_bytes());
            }
            None => hasher.write_bytes(&[0]),
        }
        hash_opt_str(&mut hasher, self.rollback_of_patch_id.as_deref());
        hash_str(&mut hasher, &self.parent_state_chain_blake3_hex);
        hash_str(&mut hasher, &self.content_blake3_hex);
        hasher.write_bytes(&(self.tags.len() as u64).to_le_bytes());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_to_hex(&hasher.finalize())
    }

    /// 校验单条记录的 schema、字段约束、增量一致性、冲突/环路、双层 BLAKE3 摘要与审批令牌。
    pub fn verify_record(&self, require_approved: bool) -> Result<(), String> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, I18N_FONT_FALLBACK_DELTA_PATCH_SCHEMA_VERSION
            ));
        }
        if self.seq == 0 {
            return Err(String::from("seq must be >= 1"));
        }
        validate_slug_id(&self.patch_id, "patch_id")?;
        validate_slug_id(&self.base_baseline_id, "base_baseline_id")?;
        validate_hex64(&self.base_baseline_blake3_hex, "base_baseline_blake3_hex")?;
        if self.target_baseline_sequence < self.base_baseline_sequence {
            return Err(format!(
                "target_baseline_sequence {} must be >= base_baseline_sequence {}",
                self.target_baseline_sequence, self.base_baseline_sequence
            ));
        }
        validate_canonical_locale(&self.target_default_locale, "target_default_locale")?;
        if let Some(font_id) = &self.target_default_fallback_font_id {
            validate_slug_id(font_id, "target_default_fallback_font_id")?;
        }
        if let Some(globals) = &self.target_global_fallbacks {
            validate_font_chain(globals, "target_global_fallbacks")?;
        }

        match (self.rollback_of_seq, self.rollback_of_patch_id.as_deref()) {
            (None, None) => {}
            (Some(rb_seq), Some(rb_id)) => {
                if rb_seq == 0 || rb_seq >= self.seq {
                    return Err(format!(
                        "rollback_of_seq {rb_seq} must be in 1..{}",
                        self.seq
                    ));
                }
                validate_slug_id(rb_id, "rollback_of_patch_id")?;
            }
            _ => {
                return Err(String::from(
                    "rollback_of_seq and rollback_of_patch_id must both be Some or both be None",
                ));
            }
        }

        validate_text_field(&self.notes, "notes")?;
        if self.tags.len() > MAX_TAG_COUNT {
            return Err(format!("tags count exceeds max {MAX_TAG_COUNT}"));
        }
        for tag in &self.tags {
            if tag.is_empty() || tag.len() > MAX_TAG_LEN {
                return Err(format!("invalid tag length for '{tag}'"));
            }
            validate_slug_id(tag, "tag")?;
        }
        validate_hex64(
            &self.parent_state_chain_blake3_hex,
            "parent_state_chain_blake3_hex",
        )?;
        validate_hex64(&self.content_blake3_hex, "content_blake3_hex")?;
        validate_hex64(&self.state_chain_blake3_hex, "state_chain_blake3_hex")?;

        let mut removed_fonts: BTreeSet<&str> = BTreeSet::new();
        for (key, delta) in &self.font_deltas {
            if key != &delta.font_id {
                return Err(format!(
                    "font_deltas key '{}' does not match delta.font_id '{}'",
                    key, delta.font_id
                ));
            }
            validate_slug_id(&delta.font_id, "font_deltas.font_id")?;
            validate_text_field(&delta.reason, "font_deltas.reason")?;
            match delta.op {
                I18nFontFallbackDeltaOpKind::Add => {
                    if delta.before.is_some() || delta.after.is_none() {
                        return Err(format!(
                            "font delta '{}' Add must have before=None and after=Some",
                            delta.font_id
                        ));
                    }
                }
                I18nFontFallbackDeltaOpKind::Modify => {
                    let (Some(before), Some(after)) = (&delta.before, &delta.after) else {
                        return Err(format!(
                            "font delta '{}' Modify must have both before and after",
                            delta.font_id
                        ));
                    };
                    if before == after {
                        return Err(format!("font delta '{}' Modify is a no-op", delta.font_id));
                    }
                }
                I18nFontFallbackDeltaOpKind::Remove => {
                    if delta.before.is_none() || delta.after.is_some() {
                        return Err(format!(
                            "font delta '{}' Remove must have before=Some and after=None",
                            delta.font_id
                        ));
                    }
                    removed_fonts.insert(delta.font_id.as_str());
                }
            }
            if let Some(entry) = &delta.before {
                validate_font_entry(entry, &delta.font_id)?;
            }
            if let Some(entry) = &delta.after {
                validate_font_entry(entry, &delta.font_id)?;
            }
        }

        for (key, delta) in &self.locale_chain_deltas {
            if key != &delta.locale_tag {
                return Err(format!(
                    "locale_chain_deltas key '{}' does not match delta.locale_tag '{}'",
                    key, delta.locale_tag
                ));
            }
            validate_canonical_locale(&delta.locale_tag, "locale_chain_deltas.locale_tag")?;
            validate_text_field(&delta.reason, "locale_chain_deltas.reason")?;
            validate_chain_delta_op(
                &delta.locale_tag,
                delta.op,
                delta.before_chain.as_deref(),
                delta.after_chain.as_deref(),
                "locale_chain_deltas",
            )?;
            if let Some(chain) = &delta.before_chain {
                validate_font_chain(chain, "locale_chain_deltas.before_chain")?;
            }
            if let Some(chain) = &delta.after_chain {
                validate_font_chain(chain, "locale_chain_deltas.after_chain")?;
                for font_id in chain {
                    if removed_fonts.contains(font_id.as_str()) {
                        return Err(format!(
                            "conflict: locale_chain_deltas '{}' after_chain references removed font '{}'",
                            delta.locale_tag, font_id
                        ));
                    }
                }
            }
        }

        for (key, delta) in &self.script_chain_deltas {
            if key != &delta.script {
                return Err(format!(
                    "script_chain_deltas key '{}' does not match delta.script '{}'",
                    key.as_str(),
                    delta.script.as_str()
                ));
            }
            validate_text_field(&delta.reason, "script_chain_deltas.reason")?;
            validate_chain_delta_op(
                delta.script.as_str(),
                delta.op,
                delta.before_chain.as_deref(),
                delta.after_chain.as_deref(),
                "script_chain_deltas",
            )?;
            if let Some(chain) = &delta.before_chain {
                validate_font_chain(chain, "script_chain_deltas.before_chain")?;
            }
            if let Some(chain) = &delta.after_chain {
                validate_font_chain(chain, "script_chain_deltas.after_chain")?;
                for font_id in chain {
                    if removed_fonts.contains(font_id.as_str()) {
                        return Err(format!(
                            "conflict: script_chain_deltas '{}' after_chain references removed font '{}'",
                            delta.script.as_str(),
                            font_id
                        ));
                    }
                }
            }
        }

        if let Some(default_font) = &self.target_default_fallback_font_id
            && removed_fonts.contains(default_font.as_str())
        {
            return Err(format!(
                "conflict: target_default_fallback_font_id '{default_font}' is removed in font_deltas"
            ));
        }
        if let Some(globals) = &self.target_global_fallbacks {
            for font_id in globals {
                if removed_fonts.contains(font_id.as_str()) {
                    return Err(format!(
                        "conflict: target_global_fallbacks references removed font '{font_id}'"
                    ));
                }
            }
        }

        let mut locale_fallback_edges: BTreeMap<&str, &[String]> = BTreeMap::new();
        for (key, delta) in &self.locale_fallback_chain_deltas {
            if key != &delta.locale_tag {
                return Err(format!(
                    "locale_fallback_chain_deltas key '{}' does not match delta.locale_tag '{}'",
                    key, delta.locale_tag
                ));
            }
            validate_canonical_locale(
                &delta.locale_tag,
                "locale_fallback_chain_deltas.locale_tag",
            )?;
            validate_text_field(&delta.reason, "locale_fallback_chain_deltas.reason")?;
            validate_chain_delta_op(
                &delta.locale_tag,
                delta.op,
                delta.before_locales.as_deref(),
                delta.after_locales.as_deref(),
                "locale_fallback_chain_deltas",
            )?;
            if let Some(chain) = &delta.before_locales {
                validate_locale_fallback_chain(
                    &delta.locale_tag,
                    chain,
                    "locale_fallback_chain_deltas.before_locales",
                )?;
            }
            if let Some(chain) = &delta.after_locales {
                validate_locale_fallback_chain(
                    &delta.locale_tag,
                    chain,
                    "locale_fallback_chain_deltas.after_locales",
                )?;
                locale_fallback_edges.insert(delta.locale_tag.as_str(), chain.as_slice());
            }
        }
        detect_locale_fallback_cycles(&locale_fallback_edges)?;

        let expected_stats = compute_stats(
            &self.font_deltas,
            &self.locale_chain_deltas,
            &self.script_chain_deltas,
            &self.locale_fallback_chain_deltas,
        )?;
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: stored total_deltas={} != recomputed {}",
                self.stats.total_deltas, expected_stats.total_deltas
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: stored {} != expected {}",
                self.content_blake3_hex, expected_content
            ));
        }

        let expected_state = self.compute_state_chain_blake3_hex();
        if self.state_chain_blake3_hex != expected_state {
            return Err(format!(
                "state_chain_blake3_hex mismatch: stored {} != expected {}",
                self.state_chain_blake3_hex, expected_state
            ));
        }

        match &self.approval {
            Some(token) => verify_approval_for_record(token, self)?,
            None if require_approved => {
                return Err(format!(
                    "patch '{}' (seq {}) is missing required approval token",
                    self.patch_id, self.seq
                ));
            }
            None => {}
        }

        Ok(())
    }

    /// 最低字体覆盖率万分比（仅统计 `after` 字体条目）。
    #[must_use]
    pub fn min_after_font_coverage_bps(&self) -> Option<u32> {
        self.font_deltas
            .values()
            .filter_map(|d| d.after.as_ref().map(|e| e.min_coverage_bps))
            .min()
    }
}

/// 生成历史文件名（`seq_{seq:020}_{patch_id}.ron`）。
#[must_use]
pub fn i18n_font_fallback_delta_patch_history_file_name(seq: u64, patch_id: &str) -> String {
    format!("seq_{seq:020}_{patch_id}.{I18N_FONT_FALLBACK_DELTA_PATCH_FILE_EXTENSION}")
}

/// 将单条记录以规范 RON 写入存储目录（`active` 与 `history/seq_...ron`），便于离线集成测试与夹具构建。
pub fn save_i18n_font_fallback_delta_patch_record(
    store_dir: &Path,
    record: &I18nFontFallbackDeltaPatchRecord,
) -> Result<PathBuf, String> {
    record.verify_record(false)?;
    let history_dir = store_dir.join(I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "failed to create history dir '{}': {e}",
            history_dir.display()
        )
    })?;
    let ron_text = serialize_record_to_canonical_ron(record);
    let history_path = history_dir.join(i18n_font_fallback_delta_patch_history_file_name(
        record.seq,
        &record.patch_id,
    ));
    write_atomic_text(&history_path, &ron_text)?;
    let active_path = store_dir.join(I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME);
    write_atomic_text(&active_path, &ron_text)?;
    Ok(history_path)
}

/// 计算审批令牌 BLAKE3 摘要（与 Persist 层逐字节一致）。
#[must_use]
pub fn compute_approval_blake3_hex(token: &I18nFontFallbackApprovalToken) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(APPROVAL_DIGEST_DOMAIN);
    hash_str(&mut hasher, &token.approver_id);
    hasher.write_bytes(&token.approved_tick.to_le_bytes());
    hash_str(&mut hasher, &token.patch_id);
    hasher.write_bytes(&token.seq.to_le_bytes());
    hash_str(&mut hasher, &token.parent_state_chain_blake3_hex);
    hash_str(&mut hasher, &token.content_blake3_hex);
    hash_str(&mut hasher, &token.state_chain_blake3_hex);
    hash_str(&mut hasher, &token.reason);
    hash_to_hex(&hasher.finalize())
}

fn verify_approval_for_record(
    token: &I18nFontFallbackApprovalToken,
    record: &I18nFontFallbackDeltaPatchRecord,
) -> Result<(), String> {
    validate_slug_id(&token.approver_id, "approval.approver_id")?;
    validate_text_field(&token.reason, "approval.reason")?;
    validate_hex64(
        &token.parent_state_chain_blake3_hex,
        "approval.parent_state_chain_blake3_hex",
    )?;
    validate_hex64(&token.content_blake3_hex, "approval.content_blake3_hex")?;
    validate_hex64(
        &token.state_chain_blake3_hex,
        "approval.state_chain_blake3_hex",
    )?;
    validate_hex64(&token.approval_blake3_hex, "approval.approval_blake3_hex")?;

    if token.patch_id != record.patch_id {
        return Err(format!(
            "approval patch_id '{}' != record.patch_id '{}'",
            token.patch_id, record.patch_id
        ));
    }
    if token.seq != record.seq {
        return Err(format!(
            "approval seq {} != record.seq {}",
            token.seq, record.seq
        ));
    }
    if token.parent_state_chain_blake3_hex != record.parent_state_chain_blake3_hex {
        return Err(String::from(
            "approval parent_state_chain_blake3_hex does not match record",
        ));
    }
    if token.content_blake3_hex != record.content_blake3_hex {
        return Err(String::from(
            "approval content_blake3_hex does not match record",
        ));
    }
    if token.state_chain_blake3_hex != record.state_chain_blake3_hex {
        return Err(String::from(
            "approval state_chain_blake3_hex does not match record",
        ));
    }
    let expected = compute_approval_blake3_hex(token);
    if token.approval_blake3_hex != expected {
        return Err(format!(
            "approval_blake3_hex mismatch: stored {} != expected {}",
            token.approval_blake3_hex, expected
        ));
    }
    Ok(())
}

/// 校验 slug 标识符。
pub fn validate_slug_id(id: &str, field: &str) -> Result<(), String> {
    if id.len() < I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN
        || id.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "{field} '{}' length {} must be in {}..={}",
            id,
            id.len(),
            I18N_FONT_FALLBACK_DELTA_PATCH_MIN_ID_LEN,
            I18N_FONT_FALLBACK_DELTA_PATCH_MAX_ID_LEN
        ));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(format!(
            "{field} '{id}' must start and end with ASCII alphanumeric"
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')) {
            return Err(format!(
                "{field} '{id}' contains disallowed character '{}'",
                b as char
            ));
        }
    }
    Ok(())
}

fn validate_text_field(text: &str, field: &str) -> Result<(), String> {
    if text.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(format!(
            "{field} length {} exceeds max {}",
            text.len(),
            I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(format!("{field} contains disallowed control characters"));
    }
    Ok(())
}

fn validate_hex64(s: &str, field: &str) -> Result<(), String> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{field} must be 64 lowercase hex characters, got '{s}'"
        ));
    }
    Ok(())
}

fn validate_canonical_locale(tag: &str, field: &str) -> Result<(), String> {
    let normalized = normalize_locale_tag(tag)
        .map_err(|_| format!("{field} '{tag}' is not a valid BCP-47 locale tag"))?;
    if normalized != tag {
        return Err(format!(
            "{field} '{tag}' is not canonical (expected '{normalized}')"
        ));
    }
    Ok(())
}

fn validate_font_virtual_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(format!("invalid asset_virtual_path length: '{path}'"));
    }
    if path.contains('\\') || path.starts_with('/') || path.ends_with('/') || path.contains(':') {
        return Err(format!("non-canonical asset_virtual_path: '{path}'"));
    }
    if path.chars().any(char::is_control) {
        return Err(format!(
            "asset_virtual_path contains control characters: '{path}'"
        ));
    }
    for prefix in RESERVED_ASSET_PREFIXES {
        if path.starts_with(prefix) {
            return Err(format!(
                "asset_virtual_path '{path}' uses reserved prefix '{prefix}'"
            ));
        }
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "asset_virtual_path '{path}' has invalid segment '{seg}'"
            ));
        }
    }
    Ok(())
}

fn validate_font_entry(
    entry: &I18nFontFallbackDeltaFontEntry,
    expected_id: &str,
) -> Result<(), String> {
    if entry.font_id != expected_id {
        return Err(format!(
            "font entry font_id '{}' does not match delta font_id '{}'",
            entry.font_id, expected_id
        ));
    }
    validate_slug_id(&entry.font_id, "font_entry.font_id")?;
    if entry.family_name.trim().is_empty()
        || entry.family_name.len() > MAX_FAMILY_NAME_LEN
        || entry.family_name.chars().any(char::is_control)
    {
        return Err(format!(
            "font entry '{}' has invalid family_name '{}'",
            entry.font_id, entry.family_name
        ));
    }
    validate_font_virtual_path(&entry.asset_virtual_path)?;
    if !(MIN_WEIGHT_CLASS..=MAX_WEIGHT_CLASS).contains(&entry.weight_class) {
        return Err(format!(
            "font entry '{}' weight_class {} out of range {MIN_WEIGHT_CLASS}..={MAX_WEIGHT_CLASS}",
            entry.font_id, entry.weight_class
        ));
    }
    if !(MIN_SIZE_ADJUST_BPS..=MAX_SIZE_ADJUST_BPS).contains(&entry.size_adjust_bps) {
        return Err(format!(
            "font entry '{}' size_adjust_bps {} out of range {MIN_SIZE_ADJUST_BPS}..={MAX_SIZE_ADJUST_BPS}",
            entry.font_id, entry.size_adjust_bps
        ));
    }
    if entry.scripts.is_empty() {
        return Err(format!(
            "font entry '{}' scripts must not be empty",
            entry.font_id
        ));
    }
    for loc in &entry.locales {
        validate_canonical_locale(loc, "font_entry.locales")?;
    }
    if entry.min_coverage_bps > I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE {
        return Err(format!(
            "font entry '{}' min_coverage_bps {} exceeds {}",
            entry.font_id, entry.min_coverage_bps, I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE
        ));
    }
    validate_hex64(&entry.font_blake3_hex, "font_entry.font_blake3_hex")?;
    Ok(())
}

fn validate_font_chain(chain: &[String], field: &str) -> Result<(), String> {
    if chain.is_empty() || chain.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN {
        return Err(format!(
            "{field} length {} must be in 1..={}",
            chain.len(),
            I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN
        ));
    }
    let mut seen = BTreeSet::new();
    for id in chain {
        validate_slug_id(id, field)?;
        if !seen.insert(id.as_str()) {
            return Err(format!("{field} contains duplicate font_id '{id}'"));
        }
    }
    Ok(())
}

fn validate_locale_fallback_chain(
    owner_locale: &str,
    chain: &[String],
    field: &str,
) -> Result<(), String> {
    if chain.is_empty() || chain.len() > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN {
        return Err(format!(
            "{field} length {} must be in 1..={}",
            chain.len(),
            I18N_FONT_FALLBACK_DELTA_PATCH_MAX_CHAIN_LEN
        ));
    }
    let mut seen = BTreeSet::new();
    for loc in chain {
        validate_canonical_locale(loc, field)?;
        if loc == owner_locale {
            return Err(format!(
                "{field} for '{owner_locale}' contains self-reference"
            ));
        }
        if !seen.insert(loc.as_str()) {
            return Err(format!(
                "{field} for '{owner_locale}' contains duplicate locale '{loc}'"
            ));
        }
    }
    Ok(())
}

fn validate_chain_delta_op(
    key: &str,
    op: I18nFontFallbackDeltaOpKind,
    before: Option<&[String]>,
    after: Option<&[String]>,
    section: &str,
) -> Result<(), String> {
    match op {
        I18nFontFallbackDeltaOpKind::Add => {
            if before.is_some() || after.is_none() {
                return Err(format!(
                    "{section} '{key}' Add must have before=None and after=Some"
                ));
            }
        }
        I18nFontFallbackDeltaOpKind::Modify => {
            let (Some(b), Some(a)) = (before, after) else {
                return Err(format!(
                    "{section} '{key}' Modify must have both before and after"
                ));
            };
            if b == a {
                return Err(format!("{section} '{key}' Modify is a no-op"));
            }
        }
        I18nFontFallbackDeltaOpKind::Remove => {
            if before.is_none() || after.is_some() {
                return Err(format!(
                    "{section} '{key}' Remove must have before=Some and after=None"
                ));
            }
        }
    }
    Ok(())
}

fn detect_locale_fallback_cycles(edges: &BTreeMap<&str, &[String]>) -> Result<(), String> {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for &node in edges.keys() {
        if state.get(node).copied().unwrap_or(0) == 0 {
            dfs_locale_cycle(node, edges, &mut state)?;
        }
    }
    Ok(())
}

fn dfs_locale_cycle<'a>(
    node: &'a str,
    edges: &BTreeMap<&'a str, &'a [String]>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Result<(), String> {
    state.insert(node, 1);
    if let Some(neighbors) = edges.get(node) {
        for next in *neighbors {
            let next_str = next.as_str();
            match state.get(next_str).copied().unwrap_or(0) {
                1 => {
                    return Err(format!(
                        "circular locale fallback chain detected involving '{node}' -> '{next_str}'"
                    ));
                }
                0 => {
                    if let Some((&k, _)) = edges.get_key_value(next_str) {
                        dfs_locale_cycle(k, edges, state)?;
                    }
                }
                _ => {}
            }
        }
    }
    state.insert(node, 2);
    Ok(())
}

fn compute_stats(
    font_deltas: &BTreeMap<String, I18nFontEntryDelta>,
    locale_chain_deltas: &BTreeMap<String, I18nLocaleChainDelta>,
    script_chain_deltas: &BTreeMap<I18nFontFallbackDeltaScript, I18nScriptChainDelta>,
    locale_fallback_chain_deltas: &BTreeMap<String, I18nLocaleFallbackChainDelta>,
) -> Result<I18nFontFallbackDeltaStats, String> {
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
    let total = font_deltas.len()
        + locale_chain_deltas.len()
        + script_chain_deltas.len()
        + locale_fallback_chain_deltas.len();
    if total > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS {
        return Err(format!(
            "total_deltas {total} exceeds max {I18N_FONT_FALLBACK_DELTA_PATCH_MAX_DELTAS}"
        ));
    }
    s.total_deltas = u32::try_from(total).map_err(|_| String::from("total_deltas overflow"))?;
    Ok(s)
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.write_bytes(&(s.len() as u64).to_le_bytes());
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.write_bytes(&[1]);
            hash_str(h, v);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_str_slice(h: &mut Blake3Hasher, items: &[String]) {
    h.write_bytes(&(items.len() as u64).to_le_bytes());
    for item in items {
        hash_str(h, item);
    }
}

fn hash_opt_str_slice(h: &mut Blake3Hasher, items: Option<&[String]>) {
    match items {
        Some(list) => {
            h.write_bytes(&[1]);
            hash_str_slice(h, list);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_font_entry(h: &mut Blake3Hasher, e: &I18nFontFallbackDeltaFontEntry) {
    hash_str(h, &e.font_id);
    hash_str(h, &e.family_name);
    hash_str(h, &e.asset_virtual_path);
    hash_str(h, e.role.as_str());
    h.write_bytes(&e.weight_class.to_le_bytes());
    h.write_bytes(&[u8::from(e.italic)]);
    h.write_bytes(&e.size_adjust_bps.to_le_bytes());
    h.write_bytes(&(e.scripts.len() as u64).to_le_bytes());
    for script in &e.scripts {
        hash_str(h, script.as_str());
    }
    h.write_bytes(&(e.locales.len() as u64).to_le_bytes());
    for loc in &e.locales {
        hash_str(h, loc);
    }
    h.write_bytes(&e.min_coverage_bps.to_le_bytes());
    hash_str(h, &e.font_blake3_hex);
}

fn hash_opt_font_entry(h: &mut Blake3Hasher, e: Option<&I18nFontFallbackDeltaFontEntry>) {
    match e {
        Some(entry) => {
            h.write_bytes(&[1]);
            hash_font_entry(h, entry);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_stats(h: &mut Blake3Hasher, s: &I18nFontFallbackDeltaStats) {
    h.write_bytes(&s.fonts_added.to_le_bytes());
    h.write_bytes(&s.fonts_modified.to_le_bytes());
    h.write_bytes(&s.fonts_removed.to_le_bytes());
    h.write_bytes(&s.locale_chains_added.to_le_bytes());
    h.write_bytes(&s.locale_chains_modified.to_le_bytes());
    h.write_bytes(&s.locale_chains_removed.to_le_bytes());
    h.write_bytes(&s.script_chains_added.to_le_bytes());
    h.write_bytes(&s.script_chains_modified.to_le_bytes());
    h.write_bytes(&s.script_chains_removed.to_le_bytes());
    h.write_bytes(&s.locale_fallback_chains_added.to_le_bytes());
    h.write_bytes(&s.locale_fallback_chains_modified.to_le_bytes());
    h.write_bytes(&s.locale_fallback_chains_removed.to_le_bytes());
    h.write_bytes(&s.total_deltas.to_le_bytes());
}

// ============================================================================
// 存储检查与报告数据结构
// ============================================================================

/// 存储完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaPatchStoreIntegrityStatus {
    Empty,
    Healthy,
    Degraded,
    Corrupted,
}

impl I18nFontFallbackDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Corrupted => "Corrupted",
        }
    }
}

/// 单条补丁记录摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchSummary {
    pub seq: u64,
    pub patch_id: String,
    pub logical_tick: u64,
    pub is_rollback: bool,
    pub rollback_of_seq: Option<u64>,
    pub base_baseline_id: String,
    pub base_baseline_sequence: u64,
    pub target_baseline_sequence: u64,
    pub target_default_locale: String,
    pub total_deltas: u32,
    pub fonts_added: u32,
    pub fonts_modified: u32,
    pub fonts_removed: u32,
    pub locale_chains_removed: u32,
    pub script_chains_removed: u32,
    pub locale_fallback_chains_removed: u32,
    pub min_after_font_coverage_bps: Option<u32>,
    pub approved: bool,
    pub approver_id: Option<String>,
    pub parent_state_chain_blake3_hex: String,
    pub content_blake3_hex: String,
    pub state_chain_blake3_hex: String,
}

impl I18nFontFallbackDeltaPatchSummary {
    #[must_use]
    pub fn from_record(r: &I18nFontFallbackDeltaPatchRecord) -> Self {
        Self {
            seq: r.seq,
            patch_id: r.patch_id.clone(),
            logical_tick: r.logical_tick,
            is_rollback: r.rollback_of_seq.is_some(),
            rollback_of_seq: r.rollback_of_seq,
            base_baseline_id: r.base_baseline_id.clone(),
            base_baseline_sequence: r.base_baseline_sequence,
            target_baseline_sequence: r.target_baseline_sequence,
            target_default_locale: r.target_default_locale.clone(),
            total_deltas: r.stats.total_deltas,
            fonts_added: r.stats.fonts_added,
            fonts_modified: r.stats.fonts_modified,
            fonts_removed: r.stats.fonts_removed,
            locale_chains_removed: r.stats.locale_chains_removed,
            script_chains_removed: r.stats.script_chains_removed,
            locale_fallback_chains_removed: r.stats.locale_fallback_chains_removed,
            min_after_font_coverage_bps: r.min_after_font_coverage_bps(),
            approved: r.approval.is_some(),
            approver_id: r.approval.as_ref().map(|a| a.approver_id.clone()),
            parent_state_chain_blake3_hex: r.parent_state_chain_blake3_hex.clone(),
            content_blake3_hex: r.content_blake3_hex.clone(),
            state_chain_blake3_hex: r.state_chain_blake3_hex.clone(),
        }
    }
}

/// 历史目录单文件条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreHistoryItem {
    pub file_name: String,
    pub valid: bool,
    pub error: Option<String>,
    pub summary: Option<I18nFontFallbackDeltaPatchSummary>,
}

/// 文件级校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreFileCheck {
    pub path: String,
    pub kind: String,
    pub valid: bool,
    pub seq: Option<u64>,
    pub patch_id: Option<String>,
    pub approved: Option<bool>,
    pub state_chain_blake3_hex: Option<String>,
    pub error: Option<String>,
}

/// `inspect` 选项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreInspectReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub integrity_status: I18nFontFallbackDeltaPatchStoreIntegrityStatus,
    pub active_present: bool,
    pub active_valid: bool,
    pub active_error: Option<String>,
    pub active_summary: Option<I18nFontFallbackDeltaPatchSummary>,
    pub history_total_files: usize,
    pub history_valid_count: usize,
    pub history_invalid_count: usize,
    pub hash_chain_broken_links: usize,
    pub hash_chain_seq_gaps: usize,
    pub quarantine_file_count: usize,
    pub temp_file_count: usize,
    pub backup_file_count: usize,
    pub history: Vec<I18nFontFallbackDeltaPatchStoreHistoryItem>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// `verify` 选项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub require_approved: bool,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreVerifyReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub require_approved: bool,
    pub verified: bool,
    pub integrity_status: I18nFontFallbackDeltaPatchStoreIntegrityStatus,
    pub checked_files: Vec<I18nFontFallbackDeltaPatchStoreFileCheck>,
    pub hash_chain_broken_links: usize,
    pub hash_chain_seq_gaps: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// `diff` 选项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: Option<u64>,
    pub to_seq: Option<u64>,
    pub fail_on_change: bool,
    pub fail_on_font_removal: bool,
    pub fail_on_chain_removal: bool,
    pub fail_on_default_locale_change: bool,
    pub fail_on_unapproved: bool,
    pub fail_on_rollback: bool,
    pub min_coverage_bps: Option<u32>,
    pub max_total_deltas: Option<u32>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreDiffReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub from: I18nFontFallbackDeltaPatchSummary,
    pub to: I18nFontFallbackDeltaPatchSummary,
    pub changed: bool,
    pub chain_linked_directly: bool,
    pub default_locale_changed: bool,
    pub default_fallback_font_changed: bool,
    pub global_fallbacks_changed: bool,
    pub font_delta_keys_added: Vec<String>,
    pub font_delta_keys_removed: Vec<String>,
    pub font_delta_keys_changed: Vec<String>,
    pub locale_chain_delta_keys_added: Vec<String>,
    pub locale_chain_delta_keys_removed: Vec<String>,
    pub locale_chain_delta_keys_changed: Vec<String>,
    pub script_chain_delta_keys_added: Vec<String>,
    pub script_chain_delta_keys_removed: Vec<String>,
    pub script_chain_delta_keys_changed: Vec<String>,
    pub locale_fallback_delta_keys_added: Vec<String>,
    pub locale_fallback_delta_keys_removed: Vec<String>,
    pub locale_fallback_delta_keys_changed: Vec<String>,
    pub diff_blake3_hex: String,
    pub violations: Vec<String>,
}

/// `audit` 选项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub require_approved: bool,
    pub disallow_rollback: bool,
    pub disallow_font_removal: bool,
    pub disallow_chain_removal: bool,
    pub disallow_default_locale_change: bool,
    pub min_coverage_bps: Option<u32>,
    pub max_total_deltas: Option<u32>,
}

/// 审计时间线中相邻两条补丁的转移记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreAuditTransition {
    pub from_seq: u64,
    pub to_seq: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub hash_chain_linked: bool,
    pub seq_gap: u64,
    pub default_locale_changed: bool,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStoreAuditReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub compliant: bool,
    pub integrity_status: I18nFontFallbackDeltaPatchStoreIntegrityStatus,
    pub record_count: usize,
    pub approved_count: usize,
    pub unapproved_count: usize,
    pub rollback_count: usize,
    pub total_fonts_removed: u32,
    pub total_chains_removed: u32,
    pub hash_chain_broken_links: usize,
    pub hash_chain_seq_gaps: usize,
    pub transitions: Vec<I18nFontFallbackDeltaPatchStoreAuditTransition>,
    pub violations: Vec<String>,
}

/// `prune` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
}

impl Default for I18nFontFallbackDeltaPatchStorePruneOptions {
    fn default() -> Self {
        Self {
            store_dir: PathBuf::new(),
            max_history: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            clean_tmp: false,
            dry_run: false,
        }
    }
}

/// `prune` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchStorePruneReport {
    pub schema_version: u32,
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_seq: Option<u64>,
    pub removed_history_files: Vec<String>,
    pub removed_quarantine_files: Vec<String>,
    pub removed_temp_files: Vec<String>,
    pub kept_history_count: usize,
    pub kept_quarantine_count: usize,
}

// ============================================================================
// 内部扫描与核心操作实现
// ============================================================================

struct LoadedHistoryEntry {
    file_name: String,
    path: PathBuf,
    result: Result<I18nFontFallbackDeltaPatchRecord, String>,
}

struct StoreScan {
    active_present: bool,
    active_result: Option<Result<I18nFontFallbackDeltaPatchRecord, String>>,
    history_entries: Vec<LoadedHistoryEntry>,
    quarantine_files: Vec<PathBuf>,
    temp_files: Vec<PathBuf>,
    backup_files: Vec<PathBuf>,
    hash_chain_broken_links: usize,
    hash_chain_seq_gaps: usize,
    warnings: Vec<String>,
    errors: Vec<String>,
    integrity_status: I18nFontFallbackDeltaPatchStoreIntegrityStatus,
}

fn scan_store(store_dir: &Path, require_approved: bool) -> Result<StoreScan, String> {
    if !store_dir.exists() {
        return Err(format!(
            "store directory '{}' does not exist",
            store_dir.display()
        ));
    }
    if !store_dir.is_dir() {
        return Err(format!(
            "store path '{}' is not a directory",
            store_dir.display()
        ));
    }

    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut temp_files = Vec::new();
    let mut backup_files = Vec::new();

    collect_aux_files(store_dir, &mut temp_files, &mut backup_files)?;

    let active_path = store_dir.join(I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_present = active_path.exists();
    let active_result = if active_present {
        let res = load_and_verify_record_file(&active_path, require_approved);
        if let Err(err) = &res {
            errors.push(format!("ACTIVE_INVALID: {err}"));
        }
        Some(res)
    } else {
        None
    };

    let history_dir = store_dir.join(I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_entries = Vec::new();
    if history_dir.is_dir() {
        collect_aux_files(&history_dir, &mut temp_files, &mut backup_files)?;
        let mut names = list_dir_files(&history_dir)?;
        names.sort();
        for path in names {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if is_temp_or_backup_name(&file_name) {
                continue;
            }
            if !file_name.ends_with(".ron") && !file_name.ends_with(".json") {
                warnings.push(format!("UNEXPECTED_HISTORY_FILE: {file_name}"));
                continue;
            }
            let mut res = load_and_verify_record_file(&path, require_approved);
            if let Ok(ref rec) = res {
                let expected_ron =
                    i18n_font_fallback_delta_patch_history_file_name(rec.seq, &rec.patch_id);
                let expected_json = format!("seq_{:020}_{}.json", rec.seq, rec.patch_id);
                if file_name != expected_ron && file_name != expected_json {
                    res = Err(format!(
                        "HISTORY_FILENAME_MISMATCH: file '{file_name}' does not match expected '{expected_ron}'"
                    ));
                }
            }
            if let Err(err) = &res {
                errors.push(format!("HISTORY_INVALID({file_name}): {err}"));
            }
            history_entries.push(LoadedHistoryEntry {
                file_name,
                path,
                result: res,
            });
        }
    }

    let quarantine_dir = store_dir.join(I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut quarantine_files = Vec::new();
    if quarantine_dir.is_dir() {
        collect_aux_files(&quarantine_dir, &mut temp_files, &mut backup_files)?;
        let mut q_files = list_dir_files(&quarantine_dir)?;
        q_files.sort();
        for p in q_files {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if !is_temp_or_backup_name(name) {
                quarantine_files.push(p);
            }
        }
    }

    temp_files.sort();
    backup_files.sort();

    if !quarantine_files.is_empty() {
        warnings.push(format!(
            "QUARANTINE_PRESENT: {} quarantined file(s)",
            quarantine_files.len()
        ));
    }
    if !temp_files.is_empty() {
        warnings.push(format!(
            "TEMP_FILES_PRESENT: {} temporary file(s)",
            temp_files.len()
        ));
    }
    if !backup_files.is_empty() {
        warnings.push(format!(
            "BACKUP_FILES_PRESENT: {} backup file(s)",
            backup_files.len()
        ));
    }

    // 校验历史序列唯一性、创世哈希、相邻哈希链连续性与 active 一致性
    let mut valid_by_seq: BTreeMap<u64, &I18nFontFallbackDeltaPatchRecord> = BTreeMap::new();
    for entry in &history_entries {
        if let Ok(rec) = &entry.result
            && valid_by_seq.insert(rec.seq, rec).is_some()
        {
            errors.push(format!(
                "DUPLICATE_HISTORY_SEQ: duplicate sequence {} in '{}'",
                rec.seq, entry.file_name
            ));
        }
    }

    let mut hash_chain_broken_links = 0usize;
    let mut hash_chain_seq_gaps = 0usize;
    let ordered: Vec<&I18nFontFallbackDeltaPatchRecord> = valid_by_seq.values().copied().collect();
    if let Some(first) = ordered.first()
        && first.seq == 1
        && first.parent_state_chain_blake3_hex != I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX
    {
        hash_chain_broken_links += 1;
        errors.push(format!(
            "HASH_CHAIN_GENESIS_MISMATCH: seq 1 patch '{}' parent_state_chain_blake3_hex '{}' != genesis",
            first.patch_id, first.parent_state_chain_blake3_hex
        ));
    }
    for pair in ordered.windows(2) {
        let prev = pair[0];
        let next = pair[1];
        if next.seq == prev.seq + 1 {
            if next.parent_state_chain_blake3_hex != prev.state_chain_blake3_hex {
                hash_chain_broken_links += 1;
                errors.push(format!(
                    "HASH_CHAIN_BROKEN_LINK: seq {} ('{}') parent '{}' != seq {} ('{}') state_chain '{}'",
                    next.seq,
                    next.patch_id,
                    next.parent_state_chain_blake3_hex,
                    prev.seq,
                    prev.patch_id,
                    prev.state_chain_blake3_hex
                ));
            }
        } else if next.seq > prev.seq + 1 {
            hash_chain_seq_gaps += 1;
            warnings.push(format!(
                "HASH_CHAIN_SEQ_GAP: missing sequence(s) between seq {} and seq {}",
                prev.seq, next.seq
            ));
        }
    }

    if let Some(Ok(active)) = &active_result {
        if let Some(hist) = valid_by_seq.get(&active.seq) {
            if hist.state_chain_blake3_hex != active.state_chain_blake3_hex {
                errors.push(format!(
                    "ACTIVE_HISTORY_DIGEST_MISMATCH: active seq {} state_chain '{}' != history '{}'",
                    active.seq, active.state_chain_blake3_hex, hist.state_chain_blake3_hex
                ));
            }
        } else if !valid_by_seq.is_empty() {
            warnings.push(format!(
                "ACTIVE_MISSING_IN_HISTORY: active seq {} ('{}') not found in history/",
                active.seq, active.patch_id
            ));
        }
        if let Some((&max_seq, _)) = valid_by_seq.last_key_value()
            && active.seq < max_seq
        {
            warnings.push(format!(
                "ACTIVE_BEHIND_HISTORY: active seq {} is behind latest history seq {}",
                active.seq, max_seq
            ));
        }
    } else if !active_present && !valid_by_seq.is_empty() {
        warnings.push(String::from(
            "ACTIVE_FILE_MISSING: history contains valid records but active file is missing",
        ));
    }

    let integrity_status = if !active_present && history_entries.is_empty() && errors.is_empty() {
        if warnings.is_empty() {
            I18nFontFallbackDeltaPatchStoreIntegrityStatus::Empty
        } else {
            I18nFontFallbackDeltaPatchStoreIntegrityStatus::Degraded
        }
    } else if !errors.is_empty() {
        I18nFontFallbackDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !warnings.is_empty() {
        I18nFontFallbackDeltaPatchStoreIntegrityStatus::Degraded
    } else {
        I18nFontFallbackDeltaPatchStoreIntegrityStatus::Healthy
    };

    Ok(StoreScan {
        active_present,
        active_result,
        history_entries,
        quarantine_files,
        temp_files,
        backup_files,
        hash_chain_broken_links,
        hash_chain_seq_gaps,
        warnings,
        errors,
        integrity_status,
    })
}

fn is_temp_or_backup_name(name: &str) -> bool {
    name.ends_with(I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX)
        || name.ends_with(I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX)
}

fn list_dir_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read dir entry: {e}"))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}

fn collect_aux_files(
    dir: &Path,
    temp_files: &mut Vec<PathBuf>,
    backup_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for path in list_dir_files(dir)? {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.ends_with(I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX) {
            temp_files.push(path);
        } else if name.ends_with(I18N_FONT_FALLBACK_DELTA_PATCH_BACKUP_SUFFIX) {
            backup_files.push(path);
        }
    }
    Ok(())
}

fn load_and_verify_record_file(
    path: &Path,
    require_approved: bool,
) -> Result<I18nFontFallbackDeltaPatchRecord, String> {
    let meta =
        fs::metadata(path).map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
    let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if len > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file '{}' size {} exceeds limit {}",
            path.display(),
            len,
            I18N_FONT_FALLBACK_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    let record = if trimmed.starts_with('{') {
        parse_record_from_json(trimmed)?
    } else {
        parse_record_from_ron(trimmed)?
    };
    record.verify_record(require_approved)?;
    Ok(record)
}

/// 离线巡检存储目录摘要。
pub fn inspect_i18n_font_fallback_delta_patch_store_cli(
    options: &I18nFontFallbackDeltaPatchStoreInspectOptions,
) -> Result<I18nFontFallbackDeltaPatchStoreInspectReport, String> {
    let scan = scan_store(&options.store_dir, false)?;
    let (active_valid, active_error, active_summary) = match &scan.active_result {
        Some(Ok(rec)) => (
            true,
            None,
            Some(I18nFontFallbackDeltaPatchSummary::from_record(rec)),
        ),
        Some(Err(err)) => (false, Some(err.clone()), None),
        None => (false, None, None),
    };
    let mut history_valid_count = 0usize;
    let mut history_invalid_count = 0usize;
    let mut history = Vec::with_capacity(scan.history_entries.len());
    for entry in &scan.history_entries {
        match &entry.result {
            Ok(rec) => {
                history_valid_count += 1;
                history.push(I18nFontFallbackDeltaPatchStoreHistoryItem {
                    file_name: entry.file_name.clone(),
                    valid: true,
                    error: None,
                    summary: Some(I18nFontFallbackDeltaPatchSummary::from_record(rec)),
                });
            }
            Err(err) => {
                history_invalid_count += 1;
                history.push(I18nFontFallbackDeltaPatchStoreHistoryItem {
                    file_name: entry.file_name.clone(),
                    valid: false,
                    error: Some(err.clone()),
                    summary: None,
                });
            }
        }
    }
    Ok(I18nFontFallbackDeltaPatchStoreInspectReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.display().to_string(),
        integrity_status: scan.integrity_status,
        active_present: scan.active_present,
        active_valid,
        active_error,
        active_summary,
        history_total_files: scan.history_entries.len(),
        history_valid_count,
        history_invalid_count,
        hash_chain_broken_links: scan.hash_chain_broken_links,
        hash_chain_seq_gaps: scan.hash_chain_seq_gaps,
        quarantine_file_count: scan.quarantine_files.len(),
        temp_file_count: scan.temp_files.len(),
        backup_file_count: scan.backup_files.len(),
        history,
        warnings: scan.warnings,
        errors: scan.errors,
    })
}

/// 离线深度校验存储目录或指定 `--seq` 记录。
pub fn verify_i18n_font_fallback_delta_patch_store_cli(
    options: &I18nFontFallbackDeltaPatchStoreVerifyOptions,
) -> Result<I18nFontFallbackDeltaPatchStoreVerifyReport, String> {
    let scan = scan_store(&options.store_dir, options.require_approved)?;
    let mut checked_files = Vec::new();
    let mut warnings = scan.warnings.clone();
    let mut errors = scan.errors.clone();

    if let Some(target_seq) = options.target_seq {
        let mut found = false;
        for entry in &scan.history_entries {
            match &entry.result {
                Ok(rec) if rec.seq == target_seq => {
                    found = true;
                    checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                        path: entry.path.display().to_string(),
                        kind: String::from("history"),
                        valid: true,
                        seq: Some(rec.seq),
                        patch_id: Some(rec.patch_id.clone()),
                        approved: Some(rec.approval.is_some()),
                        state_chain_blake3_hex: Some(rec.state_chain_blake3_hex.clone()),
                        error: None,
                    });
                }
                Err(err)
                    if entry
                        .file_name
                        .starts_with(&format!("seq_{target_seq:020}_")) =>
                {
                    found = true;
                    checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                        path: entry.path.display().to_string(),
                        kind: String::from("history"),
                        valid: false,
                        seq: Some(target_seq),
                        patch_id: None,
                        approved: None,
                        state_chain_blake3_hex: None,
                        error: Some(err.clone()),
                    });
                }
                _ => {}
            }
        }
        if !found {
            errors.push(format!(
                "TARGET_SEQ_NOT_FOUND: sequence {target_seq} not found in history/"
            ));
        }
    } else {
        if let Some(res) = &scan.active_result {
            let active_path = options
                .store_dir
                .join(I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME);
            match res {
                Ok(rec) => checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                    path: active_path.display().to_string(),
                    kind: String::from("active"),
                    valid: true,
                    seq: Some(rec.seq),
                    patch_id: Some(rec.patch_id.clone()),
                    approved: Some(rec.approval.is_some()),
                    state_chain_blake3_hex: Some(rec.state_chain_blake3_hex.clone()),
                    error: None,
                }),
                Err(err) => checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                    path: active_path.display().to_string(),
                    kind: String::from("active"),
                    valid: false,
                    seq: None,
                    patch_id: None,
                    approved: None,
                    state_chain_blake3_hex: None,
                    error: Some(err.clone()),
                }),
            }
        }
        for entry in &scan.history_entries {
            match &entry.result {
                Ok(rec) => checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                    path: entry.path.display().to_string(),
                    kind: String::from("history"),
                    valid: true,
                    seq: Some(rec.seq),
                    patch_id: Some(rec.patch_id.clone()),
                    approved: Some(rec.approval.is_some()),
                    state_chain_blake3_hex: Some(rec.state_chain_blake3_hex.clone()),
                    error: None,
                }),
                Err(err) => checked_files.push(I18nFontFallbackDeltaPatchStoreFileCheck {
                    path: entry.path.display().to_string(),
                    kind: String::from("history"),
                    valid: false,
                    seq: None,
                    patch_id: None,
                    approved: None,
                    state_chain_blake3_hex: None,
                    error: Some(err.clone()),
                }),
            }
        }
    }

    if options.strict && !warnings.is_empty() {
        for w in &warnings {
            errors.push(format!("STRICT_WARNING: {w}"));
        }
    }
    if options.strict
        && scan.integrity_status == I18nFontFallbackDeltaPatchStoreIntegrityStatus::Empty
    {
        warnings.push(String::from("STORE_EMPTY"));
        errors.push(String::from(
            "STRICT_EMPTY_STORE: store contains no records",
        ));
    }

    let verified = errors.is_empty() && checked_files.iter().all(|c| c.valid);
    Ok(I18nFontFallbackDeltaPatchStoreVerifyReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.display().to_string(),
        strict: options.strict,
        target_seq: options.target_seq,
        require_approved: options.require_approved,
        verified,
        integrity_status: scan.integrity_status,
        checked_files,
        hash_chain_broken_links: scan.hash_chain_broken_links,
        hash_chain_seq_gaps: scan.hash_chain_seq_gaps,
        warnings,
        errors,
    })
}

/// 离线对比两个序列号对应的补丁记录。
pub fn diff_i18n_font_fallback_delta_patch_store_cli(
    options: &I18nFontFallbackDeltaPatchStoreDiffOptions,
) -> Result<I18nFontFallbackDeltaPatchStoreDiffReport, String> {
    let scan = scan_store(&options.store_dir, false)?;
    let mut by_seq: BTreeMap<u64, &I18nFontFallbackDeltaPatchRecord> = BTreeMap::new();
    for entry in &scan.history_entries {
        if let Ok(rec) = &entry.result {
            by_seq.insert(rec.seq, rec);
        }
    }
    if by_seq.is_empty() {
        return Err(String::from("no valid history records available for diff"));
    }

    let seqs: Vec<u64> = by_seq.keys().copied().collect();
    let to_seq = options.to_seq.unwrap_or_else(|| *seqs.last().unwrap_or(&0));
    let from_seq = match options.from_seq {
        Some(s) => s,
        None => {
            if seqs.len() >= 2 {
                seqs[seqs.len() - 2]
            } else {
                to_seq
            }
        }
    };

    let from_rec = by_seq
        .get(&from_seq)
        .copied()
        .ok_or_else(|| format!("from_seq {from_seq} not found in valid history"))?;
    let to_rec = by_seq
        .get(&to_seq)
        .copied()
        .ok_or_else(|| format!("to_seq {to_seq} not found in valid history"))?;

    let (font_added, font_removed, font_changed) =
        diff_btree_maps(&from_rec.font_deltas, &to_rec.font_deltas, |k| k.clone());
    let (loc_added, loc_removed, loc_changed) = diff_btree_maps(
        &from_rec.locale_chain_deltas,
        &to_rec.locale_chain_deltas,
        |k| k.clone(),
    );
    let (scr_added, scr_removed, scr_changed) = diff_btree_maps(
        &from_rec.script_chain_deltas,
        &to_rec.script_chain_deltas,
        |k| k.as_str().to_owned(),
    );
    let (lfb_added, lfb_removed, lfb_changed) = diff_btree_maps(
        &from_rec.locale_fallback_chain_deltas,
        &to_rec.locale_fallback_chain_deltas,
        |k| k.clone(),
    );

    let default_locale_changed = from_rec.target_default_locale != to_rec.target_default_locale;
    let default_fallback_font_changed =
        from_rec.target_default_fallback_font_id != to_rec.target_default_fallback_font_id;
    let global_fallbacks_changed =
        from_rec.target_global_fallbacks != to_rec.target_global_fallbacks;
    let chain_linked_directly = to_rec.seq == from_rec.seq.saturating_add(1)
        && to_rec.parent_state_chain_blake3_hex == from_rec.state_chain_blake3_hex;

    let changed = from_rec.content_blake3_hex != to_rec.content_blake3_hex
        || from_rec.state_chain_blake3_hex != to_rec.state_chain_blake3_hex;

    let mut diff_hasher = Blake3Hasher::new();
    diff_hasher.write_bytes(DIFF_DIGEST_DOMAIN);
    hash_str(&mut diff_hasher, &from_rec.state_chain_blake3_hex);
    hash_str(&mut diff_hasher, &to_rec.state_chain_blake3_hex);
    hash_str_slice(&mut diff_hasher, &font_added);
    hash_str_slice(&mut diff_hasher, &font_removed);
    hash_str_slice(&mut diff_hasher, &font_changed);
    hash_str_slice(&mut diff_hasher, &loc_added);
    hash_str_slice(&mut diff_hasher, &loc_removed);
    hash_str_slice(&mut diff_hasher, &loc_changed);
    hash_str_slice(&mut diff_hasher, &scr_added);
    hash_str_slice(&mut diff_hasher, &scr_removed);
    hash_str_slice(&mut diff_hasher, &scr_changed);
    hash_str_slice(&mut diff_hasher, &lfb_added);
    hash_str_slice(&mut diff_hasher, &lfb_removed);
    hash_str_slice(&mut diff_hasher, &lfb_changed);
    let diff_blake3_hex = hash_to_hex(&diff_hasher.finalize());

    let mut violations = Vec::new();
    if options.fail_on_change && changed {
        violations.push(format!(
            "CHANGE_DETECTED: seq {} -> seq {} changed",
            from_rec.seq, to_rec.seq
        ));
    }
    if options.fail_on_font_removal && to_rec.stats.fonts_removed > 0 {
        violations.push(format!(
            "FONT_REMOVAL_DISALLOWED: target seq {} removes {} font(s)",
            to_rec.seq, to_rec.stats.fonts_removed
        ));
    }
    let to_chain_removals = to_rec.stats.locale_chains_removed
        + to_rec.stats.script_chains_removed
        + to_rec.stats.locale_fallback_chains_removed;
    if options.fail_on_chain_removal && to_chain_removals > 0 {
        violations.push(format!(
            "CHAIN_REMOVAL_DISALLOWED: target seq {} removes {to_chain_removals} fallback chain(s)",
            to_rec.seq
        ));
    }
    if options.fail_on_default_locale_change && default_locale_changed {
        violations.push(format!(
            "DEFAULT_LOCALE_CHANGED: '{}' -> '{}'",
            from_rec.target_default_locale, to_rec.target_default_locale
        ));
    }
    if options.fail_on_unapproved && to_rec.approval.is_none() {
        violations.push(format!(
            "UNAPPROVED_PATCH: target seq {} ('{}') lacks approval token",
            to_rec.seq, to_rec.patch_id
        ));
    }
    if options.fail_on_rollback && to_rec.rollback_of_seq.is_some() {
        violations.push(format!(
            "ROLLBACK_DISALLOWED: target seq {} ('{}') is a rollback patch",
            to_rec.seq, to_rec.patch_id
        ));
    }
    if let Some(min_cov) = options.min_coverage_bps
        && let Some(actual_min) = to_rec.min_after_font_coverage_bps()
        && actual_min < min_cov
    {
        violations.push(format!(
            "COVERAGE_BELOW_FLOOR: target seq {} min_coverage_bps {actual_min} < floor {min_cov}",
            to_rec.seq
        ));
    }
    if let Some(max_deltas) = options.max_total_deltas
        && to_rec.stats.total_deltas > max_deltas
    {
        violations.push(format!(
            "TOTAL_DELTAS_EXCEEDED: target seq {} total_deltas {} > max {max_deltas}",
            to_rec.seq, to_rec.stats.total_deltas
        ));
    }

    Ok(I18nFontFallbackDeltaPatchStoreDiffReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.display().to_string(),
        from: I18nFontFallbackDeltaPatchSummary::from_record(from_rec),
        to: I18nFontFallbackDeltaPatchSummary::from_record(to_rec),
        changed,
        chain_linked_directly,
        default_locale_changed,
        default_fallback_font_changed,
        global_fallbacks_changed,
        font_delta_keys_added: font_added,
        font_delta_keys_removed: font_removed,
        font_delta_keys_changed: font_changed,
        locale_chain_delta_keys_added: loc_added,
        locale_chain_delta_keys_removed: loc_removed,
        locale_chain_delta_keys_changed: loc_changed,
        script_chain_delta_keys_added: scr_added,
        script_chain_delta_keys_removed: scr_removed,
        script_chain_delta_keys_changed: scr_changed,
        locale_fallback_delta_keys_added: lfb_added,
        locale_fallback_delta_keys_removed: lfb_removed,
        locale_fallback_delta_keys_changed: lfb_changed,
        diff_blake3_hex,
        violations,
    })
}

fn diff_btree_maps<K: Ord, V: Eq, F: Fn(&K) -> String>(
    from: &BTreeMap<K, V>,
    to: &BTreeMap<K, V>,
    key_name: F,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (k, v_to) in to {
        match from.get(k) {
            None => added.push(key_name(k)),
            Some(v_from) if v_from != v_to => changed.push(key_name(k)),
            Some(_) => {}
        }
    }
    for k in from.keys() {
        if !to.contains_key(k) {
            removed.push(key_name(k));
        }
    }
    (added, removed, changed)
}

/// 离线时间线合规与哈希链连续性审计。
pub fn audit_i18n_font_fallback_delta_patch_store_cli(
    options: &I18nFontFallbackDeltaPatchStoreAuditOptions,
) -> Result<I18nFontFallbackDeltaPatchStoreAuditReport, String> {
    let scan = scan_store(&options.store_dir, false)?;
    let mut violations = Vec::new();

    for err in &scan.errors {
        violations.push(format!("INTEGRITY_ERROR: {err}"));
    }

    let mut by_seq: BTreeMap<u64, &I18nFontFallbackDeltaPatchRecord> = BTreeMap::new();
    for entry in &scan.history_entries {
        if let Ok(rec) = &entry.result {
            by_seq.insert(rec.seq, rec);
        }
    }

    let ordered: Vec<&I18nFontFallbackDeltaPatchRecord> = by_seq.values().copied().collect();
    let mut approved_count = 0usize;
    let mut unapproved_count = 0usize;
    let mut rollback_count = 0usize;
    let mut total_fonts_removed = 0u32;
    let mut total_chains_removed = 0u32;

    for rec in &ordered {
        if rec.approval.is_some() {
            approved_count += 1;
        } else {
            unapproved_count += 1;
            if options.require_approved {
                violations.push(format!(
                    "UNAPPROVED_RECORD: seq {} ('{}') is missing approval token",
                    rec.seq, rec.patch_id
                ));
            }
        }
        if rec.rollback_of_seq.is_some() {
            rollback_count += 1;
            if options.disallow_rollback {
                violations.push(format!(
                    "ROLLBACK_DISALLOWED: seq {} ('{}') rolls back seq {}",
                    rec.seq,
                    rec.patch_id,
                    rec.rollback_of_seq.unwrap_or(0)
                ));
            }
        }
        total_fonts_removed = total_fonts_removed.saturating_add(rec.stats.fonts_removed);
        let chain_removals = rec.stats.locale_chains_removed
            + rec.stats.script_chains_removed
            + rec.stats.locale_fallback_chains_removed;
        total_chains_removed = total_chains_removed.saturating_add(chain_removals);

        if options.disallow_font_removal && rec.stats.fonts_removed > 0 {
            violations.push(format!(
                "FONT_REMOVAL_DISALLOWED: seq {} ('{}') removes {} font(s)",
                rec.seq, rec.patch_id, rec.stats.fonts_removed
            ));
        }
        if options.disallow_chain_removal && chain_removals > 0 {
            violations.push(format!(
                "CHAIN_REMOVAL_DISALLOWED: seq {} ('{}') removes {chain_removals} fallback chain(s)",
                rec.seq, rec.patch_id
            ));
        }
        if let Some(min_cov) = options.min_coverage_bps
            && let Some(actual_min) = rec.min_after_font_coverage_bps()
            && actual_min < min_cov
        {
            violations.push(format!(
                "COVERAGE_BELOW_FLOOR: seq {} ('{}') min_coverage_bps {actual_min} < floor {min_cov}",
                rec.seq, rec.patch_id
            ));
        }
        if let Some(max_deltas) = options.max_total_deltas
            && rec.stats.total_deltas > max_deltas
        {
            violations.push(format!(
                "TOTAL_DELTAS_EXCEEDED: seq {} ('{}') total_deltas {} > max {max_deltas}",
                rec.seq, rec.patch_id, rec.stats.total_deltas
            ));
        }
    }

    let mut transitions = Vec::new();
    for pair in ordered.windows(2) {
        let prev = pair[0];
        let next = pair[1];
        let seq_gap = next.seq.saturating_sub(prev.seq.saturating_add(1));
        let hash_chain_linked =
            seq_gap == 0 && next.parent_state_chain_blake3_hex == prev.state_chain_blake3_hex;
        let default_locale_changed = prev.target_default_locale != next.target_default_locale;
        if seq_gap > 0 {
            violations.push(format!(
                "HASH_CHAIN_SEQ_GAP: seq {} -> seq {} has gap of {seq_gap} missing record(s)",
                prev.seq, next.seq
            ));
        }
        if options.disallow_default_locale_change && default_locale_changed {
            violations.push(format!(
                "DEFAULT_LOCALE_CHANGED: seq {} ('{}') -> seq {} ('{}')",
                prev.seq, prev.target_default_locale, next.seq, next.target_default_locale
            ));
        }
        transitions.push(I18nFontFallbackDeltaPatchStoreAuditTransition {
            from_seq: prev.seq,
            to_seq: next.seq,
            from_patch_id: prev.patch_id.clone(),
            to_patch_id: next.patch_id.clone(),
            hash_chain_linked,
            seq_gap,
            default_locale_changed,
        });
    }

    let compliant = violations.is_empty();
    Ok(I18nFontFallbackDeltaPatchStoreAuditReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.display().to_string(),
        compliant,
        integrity_status: scan.integrity_status,
        record_count: ordered.len(),
        approved_count,
        unapproved_count,
        rollback_count,
        total_fonts_removed,
        total_chains_removed,
        hash_chain_broken_links: scan.hash_chain_broken_links,
        hash_chain_seq_gaps: scan.hash_chain_seq_gaps,
        transitions,
        violations,
    })
}

/// 离线安全裁剪历史/隔离/临时文件（始终保护 active 对应的历史序列）。
pub fn prune_i18n_font_fallback_delta_patch_store_cli(
    options: &I18nFontFallbackDeltaPatchStorePruneOptions,
) -> Result<I18nFontFallbackDeltaPatchStorePruneReport, String> {
    if options.max_history == 0
        || options.max_history > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(format!(
            "max_history {} must be in 1..={}",
            options.max_history, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_HISTORY_LIMIT
        ));
    }
    if options.max_quarantine > I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(format!(
            "max_quarantine {} must be <= {}",
            options.max_quarantine, I18N_FONT_FALLBACK_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        ));
    }

    let scan = scan_store(&options.store_dir, false)?;
    let protected_active_seq = scan
        .active_result
        .as_ref()
        .and_then(|r| r.as_ref().ok().map(|rec| rec.seq));

    // 按 (seq, file_name) 降序保留最新 max_history 条，同时无条件保护 active_seq
    let mut history_candidates: Vec<(u64, String, PathBuf)> = scan
        .history_entries
        .iter()
        .map(|e| {
            let seq = e.result.as_ref().ok().map(|r| r.seq).unwrap_or(0);
            (seq, e.file_name.clone(), e.path.clone())
        })
        .collect();
    history_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut kept_history = Vec::new();
    let mut removed_history_files = Vec::new();
    let total = history_candidates.len();
    let excess = total.saturating_sub(options.max_history);
    let mut removed_so_far = 0usize;
    for (seq, name, path) in history_candidates {
        let is_protected = protected_active_seq.is_some_and(|active_seq| active_seq == seq);
        if removed_so_far < excess && !is_protected {
            if !options.dry_run {
                fs::remove_file(&path)
                    .map_err(|e| format!("failed to remove '{}': {e}", path.display()))?;
            }
            removed_history_files.push(name);
            removed_so_far += 1;
        } else {
            kept_history.push(name);
        }
    }

    let mut quarantine_sorted = scan.quarantine_files.clone();
    quarantine_sorted.sort();
    let q_excess = quarantine_sorted
        .len()
        .saturating_sub(options.max_quarantine);
    let mut removed_quarantine_files = Vec::new();
    for path in quarantine_sorted.iter().take(q_excess) {
        if !options.dry_run {
            fs::remove_file(path)
                .map_err(|e| format!("failed to remove '{}': {e}", path.display()))?;
        }
        removed_quarantine_files.push(
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned(),
        );
    }
    let kept_quarantine_count = quarantine_sorted.len().saturating_sub(q_excess);

    let mut removed_temp_files = Vec::new();
    if options.clean_tmp {
        for path in &scan.temp_files {
            if !options.dry_run {
                fs::remove_file(path)
                    .map_err(|e| format!("failed to remove '{}': {e}", path.display()))?;
            }
            removed_temp_files.push(path.display().to_string());
        }
    }

    Ok(I18nFontFallbackDeltaPatchStorePruneReport {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        store_dir: options.store_dir.display().to_string(),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_seq,
        removed_history_files,
        removed_quarantine_files,
        removed_temp_files,
        kept_history_count: kept_history.len(),
        kept_quarantine_count,
    })
}

// ============================================================================
// CLI 参数解析与入口
// ============================================================================

/// `unbound-engine-hub i18n-font-fallback-delta-patch-store ...` 子命令入口。
pub fn run_i18n_font_fallback_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(subcommand_usage());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    match action {
        "inspect" => run_inspect_cmd(rest),
        "verify" => run_verify_cmd(rest),
        "diff" => run_diff_cmd(rest),
        "audit" => run_audit_cmd(rest),
        "prune" => run_prune_cmd(rest),
        other => Err(io_format_err(
            "UNKNOWN_SUBCOMMAND",
            format!("unknown i18n-font-fallback-delta-patch-store subcommand '{other}'"),
            I18nFontFallbackDeltaPatchStoreOutputFormat::Text,
        )),
    }
}

fn subcommand_usage() -> String {
    [
        "Usage:",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--require-approved] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store diff (<store_dir> | --store <store_dir>) [--from <seq>|--from-seq <seq>] [--to <seq>|--to-seq <seq>] [--fail-on-change] [--fail-on-font-removal] [--fail-on-chain-removal] [--fail-on-default-locale-change] [--fail-on-unapproved] [--fail-on-rollback] [--min-coverage-bps <u32>] [--max-total-deltas <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-approved] [--disallow-rollback] [--disallow-font-removal] [--disallow-chain-removal] [--disallow-default-locale-change] [--min-coverage-bps <u32>] [--max-total-deltas <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub i18n-font-fallback-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut I18nFontFallbackDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, String> {
    match args[*idx].as_str() {
        "--store" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| String::from("--store requires a value"))?;
            *store_dir = Some(PathBuf::from(val));
            *idx += 1;
            Ok(true)
        }
        "--format" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| String::from("--format requires a value"))?;
            *format = match val.as_str() {
                "text" => I18nFontFallbackDeltaPatchStoreOutputFormat::Text,
                "json" => I18nFontFallbackDeltaPatchStoreOutputFormat::Json,
                "ron" => I18nFontFallbackDeltaPatchStoreOutputFormat::Ron,
                other => return Err(format!("unsupported --format '{other}'")),
            };
            *idx += 1;
            Ok(true)
        }
        "--json" => {
            *format = I18nFontFallbackDeltaPatchStoreOutputFormat::Json;
            *idx += 1;
            Ok(true)
        }
        "--ron" => {
            *format = I18nFontFallbackDeltaPatchStoreOutputFormat::Ron;
            *idx += 1;
            Ok(true)
        }
        "--out" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| String::from("--out requires a value"))?;
            *out_path = Some(PathBuf::from(val));
            *idx += 1;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn run_inspect_cmd(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut store_dir, &mut format, &mut out_path)
            .map_err(|e| io_format_err("INVALID_ARGS", e, format))?
        {
            continue;
        }
        if !args[i].starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            return Err(io_format_err(
                "INVALID_ARGS",
                format!("unexpected argument '{}'", args[i]),
                format,
            ));
        }
    }
    let store_dir = store_dir.ok_or_else(|| {
        io_format_err(
            "MISSING_STORE_DIR",
            "missing <store_dir> or --store <dir>".to_owned(),
            format,
        )
    })?;
    let report = inspect_i18n_font_fallback_delta_patch_store_cli(
        &I18nFontFallbackDeltaPatchStoreInspectOptions { store_dir },
    )
    .map_err(|e| io_format_err("INSPECT_FAILED", e, format))?;
    let rendered = render_inspect_report(&report, format);
    if let Some(out) = &out_path {
        write_atomic_text(out, &rendered)
            .map_err(|e| io_format_err("OUT_WRITE_FAILED", e, format))?;
    }
    Ok(rendered)
}

fn run_verify_cmd(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut require_approved = false;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut store_dir, &mut format, &mut out_path)
            .map_err(|e| io_format_err("INVALID_ARGS", e, format))?
        {
            continue;
        }
        match args[i].as_str() {
            "--strict" => {
                strict = true;
                i += 1;
            }
            "--require-approved" => {
                require_approved = true;
                i += 1;
            }
            "--seq" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err("INVALID_ARGS", "--seq requires a value".to_owned(), format)
                })?;
                target_seq = Some(v.parse::<u64>().map_err(|_| {
                    io_format_err("INVALID_ARGS", format!("invalid --seq '{v}'"), format)
                })?);
                i += 1;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                return Err(io_format_err(
                    "INVALID_ARGS",
                    format!("unexpected argument '{other}'"),
                    format,
                ));
            }
        }
    }
    let store_dir = store_dir.ok_or_else(|| {
        io_format_err(
            "MISSING_STORE_DIR",
            "missing <store_dir> or --store <dir>".to_owned(),
            format,
        )
    })?;
    let report = verify_i18n_font_fallback_delta_patch_store_cli(
        &I18nFontFallbackDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            require_approved,
        },
    )
    .map_err(|e| io_format_err("VERIFY_IO_ERROR", e, format))?;
    let rendered = render_verify_report(&report, format);
    if let Some(out) = &out_path {
        write_atomic_text(out, &rendered)
            .map_err(|e| io_format_err("OUT_WRITE_FAILED", e, format))?;
    }
    if report.verified {
        Ok(rendered)
    } else {
        Err(HubError::I18nFontFallbackDeltaPatchStoreVerifyFailed {
            code: "I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        })
    }
}

fn run_diff_cmd(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut opts = I18nFontFallbackDeltaPatchStoreDiffOptions::default();
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut store_dir, &mut format, &mut out_path)
            .map_err(|e| io_format_err("INVALID_ARGS", e, format))?
        {
            continue;
        }
        match args[i].as_str() {
            "--from" | "--from-seq" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err("INVALID_ARGS", "--from requires a value".to_owned(), format)
                })?;
                opts.from_seq = Some(v.parse::<u64>().map_err(|_| {
                    io_format_err("INVALID_ARGS", format!("invalid --from '{v}'"), format)
                })?);
                i += 1;
            }
            "--to" | "--to-seq" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err("INVALID_ARGS", "--to requires a value".to_owned(), format)
                })?;
                opts.to_seq = Some(v.parse::<u64>().map_err(|_| {
                    io_format_err("INVALID_ARGS", format!("invalid --to '{v}'"), format)
                })?);
                i += 1;
            }
            "--fail-on-change" => {
                opts.fail_on_change = true;
                i += 1;
            }
            "--fail-on-font-removal" => {
                opts.fail_on_font_removal = true;
                i += 1;
            }
            "--fail-on-chain-removal" => {
                opts.fail_on_chain_removal = true;
                i += 1;
            }
            "--fail-on-default-locale-change" => {
                opts.fail_on_default_locale_change = true;
                i += 1;
            }
            "--fail-on-unapproved" => {
                opts.fail_on_unapproved = true;
                i += 1;
            }
            "--fail-on-rollback" => {
                opts.fail_on_rollback = true;
                i += 1;
            }
            "--min-coverage-bps" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--min-coverage-bps requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.min_coverage_bps = Some(v.parse::<u32>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --min-coverage-bps '{v}'"),
                        format,
                    )
                })?);
                i += 1;
            }
            "--max-total-deltas" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--max-total-deltas requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.max_total_deltas = Some(v.parse::<u32>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --max-total-deltas '{v}'"),
                        format,
                    )
                })?);
                i += 1;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                return Err(io_format_err(
                    "INVALID_ARGS",
                    format!("unexpected argument '{other}'"),
                    format,
                ));
            }
        }
    }
    opts.store_dir = store_dir.ok_or_else(|| {
        io_format_err(
            "MISSING_STORE_DIR",
            "missing <store_dir> or --store <dir>".to_owned(),
            format,
        )
    })?;
    let report = diff_i18n_font_fallback_delta_patch_store_cli(&opts)
        .map_err(|e| io_format_err("DIFF_FAILED", e, format))?;
    let rendered = render_diff_report(&report, format);
    if let Some(out) = &out_path {
        write_atomic_text(out, &rendered)
            .map_err(|e| io_format_err("OUT_WRITE_FAILED", e, format))?;
    }
    if report.violations.is_empty() {
        Ok(rendered)
    } else {
        Err(HubError::I18nFontFallbackDeltaPatchStoreAuditViolation {
            code: "I18N_FONT_FALLBACK_DELTA_PATCH_STORE_DIFF_VIOLATION",
            report: rendered,
        })
    }
}

fn run_audit_cmd(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut opts = I18nFontFallbackDeltaPatchStoreAuditOptions::default();
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut store_dir, &mut format, &mut out_path)
            .map_err(|e| io_format_err("INVALID_ARGS", e, format))?
        {
            continue;
        }
        match args[i].as_str() {
            "--require-approved" => {
                opts.require_approved = true;
                i += 1;
            }
            "--disallow-rollback" => {
                opts.disallow_rollback = true;
                i += 1;
            }
            "--disallow-font-removal" => {
                opts.disallow_font_removal = true;
                i += 1;
            }
            "--disallow-chain-removal" => {
                opts.disallow_chain_removal = true;
                i += 1;
            }
            "--disallow-default-locale-change" => {
                opts.disallow_default_locale_change = true;
                i += 1;
            }
            "--min-coverage-bps" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--min-coverage-bps requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.min_coverage_bps = Some(v.parse::<u32>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --min-coverage-bps '{v}'"),
                        format,
                    )
                })?);
                i += 1;
            }
            "--max-total-deltas" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--max-total-deltas requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.max_total_deltas = Some(v.parse::<u32>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --max-total-deltas '{v}'"),
                        format,
                    )
                })?);
                i += 1;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                return Err(io_format_err(
                    "INVALID_ARGS",
                    format!("unexpected argument '{other}'"),
                    format,
                ));
            }
        }
    }
    opts.store_dir = store_dir.ok_or_else(|| {
        io_format_err(
            "MISSING_STORE_DIR",
            "missing <store_dir> or --store <dir>".to_owned(),
            format,
        )
    })?;
    let report = audit_i18n_font_fallback_delta_patch_store_cli(&opts)
        .map_err(|e| io_format_err("AUDIT_IO_ERROR", e, format))?;
    let rendered = render_audit_report(&report, format);
    if let Some(out) = &out_path {
        write_atomic_text(out, &rendered)
            .map_err(|e| io_format_err("OUT_WRITE_FAILED", e, format))?;
    }
    if report.compliant {
        Ok(rendered)
    } else {
        Err(HubError::I18nFontFallbackDeltaPatchStoreAuditViolation {
            code: "I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        })
    }
}

fn run_prune_cmd(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = I18nFontFallbackDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut opts = I18nFontFallbackDeltaPatchStorePruneOptions::default();
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(args, &mut i, &mut store_dir, &mut format, &mut out_path)
            .map_err(|e| io_format_err("INVALID_ARGS", e, format))?
        {
            continue;
        }
        match args[i].as_str() {
            "--max-history" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--max-history requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.max_history = v.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --max-history '{v}'"),
                        format,
                    )
                })?;
                i += 1;
            }
            "--max-quarantine" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| {
                    io_format_err(
                        "INVALID_ARGS",
                        "--max-quarantine requires a value".to_owned(),
                        format,
                    )
                })?;
                opts.max_quarantine = v.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "INVALID_ARGS",
                        format!("invalid --max-quarantine '{v}'"),
                        format,
                    )
                })?;
                i += 1;
            }
            "--clean-tmp" => {
                opts.clean_tmp = true;
                i += 1;
            }
            "--dry-run" => {
                opts.dry_run = true;
                i += 1;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                return Err(io_format_err(
                    "INVALID_ARGS",
                    format!("unexpected argument '{other}'"),
                    format,
                ));
            }
        }
    }
    opts.store_dir = store_dir.ok_or_else(|| {
        io_format_err(
            "MISSING_STORE_DIR",
            "missing <store_dir> or --store <dir>".to_owned(),
            format,
        )
    })?;
    let report = prune_i18n_font_fallback_delta_patch_store_cli(&opts)
        .map_err(|e| io_format_err("PRUNE_FAILED", e, format))?;
    let rendered = render_prune_report(&report, format);
    if let Some(out) = &out_path {
        write_atomic_text(out, &rendered)
            .map_err(|e| io_format_err("OUT_WRITE_FAILED", e, format))?;
    }
    Ok(rendered)
}

fn io_format_err(
    code: &'static str,
    message: String,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> HubError {
    let report = match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => format!(
            "{{\n  \"schema_version\": {},\n  \"error_code\": \"{}\",\n  \"message\": \"{}\"\n}}",
            I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
            escape_json_str(code),
            escape_json_str(&message)
        ),
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n  schema_version: {},\n  error_code: \"{}\",\n  message: \"{}\",\n)",
            I18N_FONT_FALLBACK_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
            escape_ron_str(code),
            escape_ron_str(&message)
        ),
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => format!("error[{code}]: {message}"),
    };
    HubError::I18nFontFallbackDeltaPatchStoreIoOrFormatError { code, report }
}

fn write_atomic_text(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
    }
    let tmp = PathBuf::from(format!(
        "{}{I18N_FONT_FALLBACK_DELTA_PATCH_TEMP_SUFFIX}",
        path.display()
    ));
    fs::write(&tmp, content)
        .map_err(|e| format!("failed to write temp file '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        format!(
            "failed to rename '{}' -> '{}': {e}",
            tmp.display(),
            path.display()
        )
    })?;
    Ok(())
}

// ============================================================================
// 报告渲染（Text / JSON / RON）
// ============================================================================

fn render_inspect_report(
    r: &I18nFontFallbackDeltaPatchStoreInspectReport,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-font-fallback-delta-patch-store inspect");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "  active: present={} valid={}",
                r.active_present, r.active_valid
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "  active_patch: seq={} patch_id={} deltas={} approved={} state_chain={}",
                    s.seq, s.patch_id, s.total_deltas, s.approved, s.state_chain_blake3_hex
                );
            }
            let _ = writeln!(
                out,
                "  history: total={} valid={} invalid={} broken_links={} seq_gaps={}",
                r.history_total_files,
                r.history_valid_count,
                r.history_invalid_count,
                r.hash_chain_broken_links,
                r.hash_chain_seq_gaps
            );
            let _ = writeln!(
                out,
                "  auxiliary: quarantine={} temp={} backup={}",
                r.quarantine_file_count, r.temp_file_count, r.backup_file_count
            );
            for w in &r.warnings {
                let _ = writeln!(out, "  warning: {w}");
            }
            for e in &r.errors {
                let _ = writeln!(out, "  error: {e}");
            }
            out.trim_end().to_owned()
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"schema_version\": {},", r.schema_version);
            let _ = writeln!(
                out,
                "  \"store_dir\": \"{}\",",
                escape_json_str(&r.store_dir)
            );
            let _ = writeln!(
                out,
                "  \"integrity_status\": \"{}\",",
                r.integrity_status.as_str()
            );
            let _ = writeln!(out, "  \"active_present\": {},", r.active_present);
            let _ = writeln!(out, "  \"active_valid\": {},", r.active_valid);
            let _ = writeln!(
                out,
                "  \"active_error\": {},",
                opt_json_str(r.active_error.as_deref())
            );
            let _ = writeln!(
                out,
                "  \"active_summary\": {},",
                opt_summary_json(r.active_summary.as_ref())
            );
            let _ = writeln!(out, "  \"history_total_files\": {},", r.history_total_files);
            let _ = writeln!(out, "  \"history_valid_count\": {},", r.history_valid_count);
            let _ = writeln!(
                out,
                "  \"history_invalid_count\": {},",
                r.history_invalid_count
            );
            let _ = writeln!(
                out,
                "  \"hash_chain_broken_links\": {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  \"hash_chain_seq_gaps\": {},", r.hash_chain_seq_gaps);
            let _ = writeln!(
                out,
                "  \"quarantine_file_count\": {},",
                r.quarantine_file_count
            );
            let _ = writeln!(out, "  \"temp_file_count\": {},", r.temp_file_count);
            let _ = writeln!(out, "  \"backup_file_count\": {},", r.backup_file_count);
            let _ = writeln!(out, "  \"warnings\": {},", json_str_array(&r.warnings));
            let _ = writeln!(out, "  \"errors\": {}", json_str_array(&r.errors));
            out.push('}');
            out
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "  schema_version: {},", r.schema_version);
            let _ = writeln!(out, "  store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "  integrity_status: {},", r.integrity_status.as_str());
            let _ = writeln!(out, "  active_present: {},", r.active_present);
            let _ = writeln!(out, "  active_valid: {},", r.active_valid);
            let _ = writeln!(out, "  history_total_files: {},", r.history_total_files);
            let _ = writeln!(out, "  history_valid_count: {},", r.history_valid_count);
            let _ = writeln!(out, "  history_invalid_count: {},", r.history_invalid_count);
            let _ = writeln!(
                out,
                "  hash_chain_broken_links: {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  hash_chain_seq_gaps: {},", r.hash_chain_seq_gaps);
            let _ = writeln!(out, "  quarantine_file_count: {},", r.quarantine_file_count);
            let _ = writeln!(out, "  temp_file_count: {},", r.temp_file_count);
            let _ = writeln!(out, "  backup_file_count: {},", r.backup_file_count);
            let _ = writeln!(out, "  warnings: {},", ron_str_array(&r.warnings));
            let _ = writeln!(out, "  errors: {},", ron_str_array(&r.errors));
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    r: &I18nFontFallbackDeltaPatchStoreVerifyReport,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-font-fallback-delta-patch-store verify");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  verified: {}", r.verified);
            let _ = writeln!(out, "  strict: {}", r.strict);
            let _ = writeln!(out, "  require_approved: {}", r.require_approved);
            let _ = writeln!(out, "  integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "  checked_files: {} broken_links={} seq_gaps={}",
                r.checked_files.len(),
                r.hash_chain_broken_links,
                r.hash_chain_seq_gaps
            );
            for w in &r.warnings {
                let _ = writeln!(out, "  warning: {w}");
            }
            for e in &r.errors {
                let _ = writeln!(out, "  error: {e}");
            }
            out.trim_end().to_owned()
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"schema_version\": {},", r.schema_version);
            let _ = writeln!(
                out,
                "  \"store_dir\": \"{}\",",
                escape_json_str(&r.store_dir)
            );
            let _ = writeln!(out, "  \"strict\": {},", r.strict);
            let _ = writeln!(out, "  \"target_seq\": {},", opt_json_u64(r.target_seq));
            let _ = writeln!(out, "  \"require_approved\": {},", r.require_approved);
            let _ = writeln!(out, "  \"verified\": {},", r.verified);
            let _ = writeln!(
                out,
                "  \"integrity_status\": \"{}\",",
                r.integrity_status.as_str()
            );
            let _ = writeln!(out, "  \"checked_file_count\": {},", r.checked_files.len());
            let _ = writeln!(
                out,
                "  \"hash_chain_broken_links\": {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  \"hash_chain_seq_gaps\": {},", r.hash_chain_seq_gaps);
            let _ = writeln!(out, "  \"warnings\": {},", json_str_array(&r.warnings));
            let _ = writeln!(out, "  \"errors\": {}", json_str_array(&r.errors));
            out.push('}');
            out
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "  schema_version: {},", r.schema_version);
            let _ = writeln!(out, "  store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "  strict: {},", r.strict);
            let _ = writeln!(out, "  require_approved: {},", r.require_approved);
            let _ = writeln!(out, "  verified: {},", r.verified);
            let _ = writeln!(out, "  integrity_status: {},", r.integrity_status.as_str());
            let _ = writeln!(out, "  checked_file_count: {},", r.checked_files.len());
            let _ = writeln!(
                out,
                "  hash_chain_broken_links: {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  hash_chain_seq_gaps: {},", r.hash_chain_seq_gaps);
            let _ = writeln!(out, "  warnings: {},", ron_str_array(&r.warnings));
            let _ = writeln!(out, "  errors: {},", ron_str_array(&r.errors));
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    r: &I18nFontFallbackDeltaPatchStoreDiffReport,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-font-fallback-delta-patch-store diff");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(
                out,
                "  from: seq={} patch_id={} -> to: seq={} patch_id={}",
                r.from.seq, r.from.patch_id, r.to.seq, r.to.patch_id
            );
            let _ = writeln!(
                out,
                "  changed={} chain_linked_directly={} default_locale_changed={}",
                r.changed, r.chain_linked_directly, r.default_locale_changed
            );
            let _ = writeln!(out, "  diff_blake3_hex: {}", r.diff_blake3_hex);
            for v in &r.violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"schema_version\": {},", r.schema_version);
            let _ = writeln!(
                out,
                "  \"store_dir\": \"{}\",",
                escape_json_str(&r.store_dir)
            );
            let _ = writeln!(out, "  \"from\": {},", summary_json(&r.from));
            let _ = writeln!(out, "  \"to\": {},", summary_json(&r.to));
            let _ = writeln!(out, "  \"changed\": {},", r.changed);
            let _ = writeln!(
                out,
                "  \"chain_linked_directly\": {},",
                r.chain_linked_directly
            );
            let _ = writeln!(
                out,
                "  \"default_locale_changed\": {},",
                r.default_locale_changed
            );
            let _ = writeln!(
                out,
                "  \"default_fallback_font_changed\": {},",
                r.default_fallback_font_changed
            );
            let _ = writeln!(
                out,
                "  \"global_fallbacks_changed\": {},",
                r.global_fallbacks_changed
            );
            let _ = writeln!(
                out,
                "  \"font_delta_keys_added\": {},",
                json_str_array(&r.font_delta_keys_added)
            );
            let _ = writeln!(
                out,
                "  \"font_delta_keys_removed\": {},",
                json_str_array(&r.font_delta_keys_removed)
            );
            let _ = writeln!(
                out,
                "  \"font_delta_keys_changed\": {},",
                json_str_array(&r.font_delta_keys_changed)
            );
            let _ = writeln!(
                out,
                "  \"diff_blake3_hex\": \"{}\",",
                escape_json_str(&r.diff_blake3_hex)
            );
            let _ = writeln!(out, "  \"violations\": {}", json_str_array(&r.violations));
            out.push('}');
            out
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "  schema_version: {},", r.schema_version);
            let _ = writeln!(out, "  store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "  from_seq: {},", r.from.seq);
            let _ = writeln!(out, "  to_seq: {},", r.to.seq);
            let _ = writeln!(out, "  changed: {},", r.changed);
            let _ = writeln!(out, "  chain_linked_directly: {},", r.chain_linked_directly);
            let _ = writeln!(
                out,
                "  default_locale_changed: {},",
                r.default_locale_changed
            );
            let _ = writeln!(
                out,
                "  diff_blake3_hex: \"{}\",",
                escape_ron_str(&r.diff_blake3_hex)
            );
            let _ = writeln!(out, "  violations: {},", ron_str_array(&r.violations));
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    r: &I18nFontFallbackDeltaPatchStoreAuditReport,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-font-fallback-delta-patch-store audit");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  compliant: {}", r.compliant);
            let _ = writeln!(out, "  integrity_status: {}", r.integrity_status.as_str());
            let _ = writeln!(
                out,
                "  records: total={} approved={} unapproved={} rollbacks={}",
                r.record_count, r.approved_count, r.unapproved_count, r.rollback_count
            );
            let _ = writeln!(
                out,
                "  removals: fonts={} chains={} broken_links={} seq_gaps={}",
                r.total_fonts_removed,
                r.total_chains_removed,
                r.hash_chain_broken_links,
                r.hash_chain_seq_gaps
            );
            for v in &r.violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"schema_version\": {},", r.schema_version);
            let _ = writeln!(
                out,
                "  \"store_dir\": \"{}\",",
                escape_json_str(&r.store_dir)
            );
            let _ = writeln!(out, "  \"compliant\": {},", r.compliant);
            let _ = writeln!(
                out,
                "  \"integrity_status\": \"{}\",",
                r.integrity_status.as_str()
            );
            let _ = writeln!(out, "  \"record_count\": {},", r.record_count);
            let _ = writeln!(out, "  \"approved_count\": {},", r.approved_count);
            let _ = writeln!(out, "  \"unapproved_count\": {},", r.unapproved_count);
            let _ = writeln!(out, "  \"rollback_count\": {},", r.rollback_count);
            let _ = writeln!(out, "  \"total_fonts_removed\": {},", r.total_fonts_removed);
            let _ = writeln!(
                out,
                "  \"total_chains_removed\": {},",
                r.total_chains_removed
            );
            let _ = writeln!(
                out,
                "  \"hash_chain_broken_links\": {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  \"hash_chain_seq_gaps\": {},", r.hash_chain_seq_gaps);
            let _ = writeln!(out, "  \"transition_count\": {},", r.transitions.len());
            let _ = writeln!(out, "  \"violations\": {}", json_str_array(&r.violations));
            out.push('}');
            out
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "  schema_version: {},", r.schema_version);
            let _ = writeln!(out, "  store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "  compliant: {},", r.compliant);
            let _ = writeln!(out, "  integrity_status: {},", r.integrity_status.as_str());
            let _ = writeln!(out, "  record_count: {},", r.record_count);
            let _ = writeln!(out, "  approved_count: {},", r.approved_count);
            let _ = writeln!(out, "  unapproved_count: {},", r.unapproved_count);
            let _ = writeln!(out, "  rollback_count: {},", r.rollback_count);
            let _ = writeln!(
                out,
                "  hash_chain_broken_links: {},",
                r.hash_chain_broken_links
            );
            let _ = writeln!(out, "  hash_chain_seq_gaps: {},", r.hash_chain_seq_gaps);
            let _ = writeln!(out, "  violations: {},", ron_str_array(&r.violations));
            out.push(')');
            out
        }
    }
}

fn render_prune_report(
    r: &I18nFontFallbackDeltaPatchStorePruneReport,
    format: I18nFontFallbackDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        I18nFontFallbackDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "i18n-font-fallback-delta-patch-store prune");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  dry_run: {}", r.dry_run);
            let _ = writeln!(
                out,
                "  protected_active_seq: {}",
                r.protected_active_seq
                    .map_or_else(|| String::from("none"), |s| s.to_string())
            );
            let _ = writeln!(
                out,
                "  removed: history={} quarantine={} temp={}",
                r.removed_history_files.len(),
                r.removed_quarantine_files.len(),
                r.removed_temp_files.len()
            );
            let _ = writeln!(
                out,
                "  kept: history={} quarantine={}",
                r.kept_history_count, r.kept_quarantine_count
            );
            out.trim_end().to_owned()
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(out, "  \"schema_version\": {},", r.schema_version);
            let _ = writeln!(
                out,
                "  \"store_dir\": \"{}\",",
                escape_json_str(&r.store_dir)
            );
            let _ = writeln!(out, "  \"dry_run\": {},", r.dry_run);
            let _ = writeln!(out, "  \"max_history\": {},", r.max_history);
            let _ = writeln!(out, "  \"max_quarantine\": {},", r.max_quarantine);
            let _ = writeln!(out, "  \"clean_tmp\": {},", r.clean_tmp);
            let _ = writeln!(
                out,
                "  \"protected_active_seq\": {},",
                opt_json_u64(r.protected_active_seq)
            );
            let _ = writeln!(
                out,
                "  \"removed_history_files\": {},",
                json_str_array(&r.removed_history_files)
            );
            let _ = writeln!(
                out,
                "  \"removed_quarantine_files\": {},",
                json_str_array(&r.removed_quarantine_files)
            );
            let _ = writeln!(
                out,
                "  \"removed_temp_files\": {},",
                json_str_array(&r.removed_temp_files)
            );
            let _ = writeln!(out, "  \"kept_history_count\": {},", r.kept_history_count);
            let _ = writeln!(
                out,
                "  \"kept_quarantine_count\": {}",
                r.kept_quarantine_count
            );
            out.push('}');
            out
        }
        I18nFontFallbackDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(out, "  schema_version: {},", r.schema_version);
            let _ = writeln!(out, "  store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "  dry_run: {},", r.dry_run);
            let _ = writeln!(out, "  max_history: {},", r.max_history);
            let _ = writeln!(out, "  max_quarantine: {},", r.max_quarantine);
            let _ = writeln!(out, "  clean_tmp: {},", r.clean_tmp);
            let _ = writeln!(
                out,
                "  removed_history_files: {},",
                ron_str_array(&r.removed_history_files)
            );
            let _ = writeln!(
                out,
                "  removed_quarantine_files: {},",
                ron_str_array(&r.removed_quarantine_files)
            );
            let _ = writeln!(
                out,
                "  removed_temp_files: {},",
                ron_str_array(&r.removed_temp_files)
            );
            let _ = writeln!(out, "  kept_history_count: {},", r.kept_history_count);
            let _ = writeln!(out, "  kept_quarantine_count: {},", r.kept_quarantine_count);
            out.push(')');
            out
        }
    }
}

fn summary_json(s: &I18nFontFallbackDeltaPatchSummary) -> String {
    format!(
        "{{\"seq\":{},\"patch_id\":\"{}\",\"logical_tick\":{},\"is_rollback\":{},\"rollback_of_seq\":{},\"base_baseline_id\":\"{}\",\"base_baseline_sequence\":{},\"target_baseline_sequence\":{},\"target_default_locale\":\"{}\",\"total_deltas\":{},\"fonts_removed\":{},\"approved\":{},\"approver_id\":{},\"parent_state_chain_blake3_hex\":\"{}\",\"content_blake3_hex\":\"{}\",\"state_chain_blake3_hex\":\"{}\"}}",
        s.seq,
        escape_json_str(&s.patch_id),
        s.logical_tick,
        s.is_rollback,
        opt_json_u64(s.rollback_of_seq),
        escape_json_str(&s.base_baseline_id),
        s.base_baseline_sequence,
        s.target_baseline_sequence,
        escape_json_str(&s.target_default_locale),
        s.total_deltas,
        s.fonts_removed,
        s.approved,
        opt_json_str(s.approver_id.as_deref()),
        escape_json_str(&s.parent_state_chain_blake3_hex),
        escape_json_str(&s.content_blake3_hex),
        escape_json_str(&s.state_chain_blake3_hex),
    )
}

fn opt_summary_json(s: Option<&I18nFontFallbackDeltaPatchSummary>) -> String {
    match s {
        Some(v) => summary_json(v),
        None => String::from("null"),
    }
}

fn opt_json_str(s: Option<&str>) -> String {
    match s {
        Some(v) => format!("\"{}\"", escape_json_str(v)),
        None => String::from("null"),
    }
}

fn opt_json_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => String::from("null"),
    }
}

fn json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", escape_json_str(s)))
        .collect();
    format!("[{}]", inner.join(", "))
}

fn ron_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", escape_ron_str(s)))
        .collect();
    format!("[{}]", inner.join(", "))
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_ron_str(s: &str) -> String {
    escape_json_str(s)
}

// ============================================================================
// 规范 RON 序列化与解析（兼容 Persist 层 serde/ron 格式）
// ============================================================================

/// 将补丁记录序列化为规范 LF RON 字符串。
#[must_use]
pub fn serialize_record_to_canonical_ron(r: &I18nFontFallbackDeltaPatchRecord) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "(");
    let _ = writeln!(out, "    schema_version: {},", r.schema_version);
    let _ = writeln!(out, "    seq: {},", r.seq);
    let _ = writeln!(out, "    patch_id: \"{}\",", escape_ron_str(&r.patch_id));
    let _ = writeln!(out, "    logical_tick: {},", r.logical_tick);
    let _ = writeln!(
        out,
        "    rollback_of_seq: {},",
        ron_opt_u64(r.rollback_of_seq)
    );
    let _ = writeln!(
        out,
        "    rollback_of_patch_id: {},",
        ron_opt_str(r.rollback_of_patch_id.as_deref())
    );
    let _ = writeln!(
        out,
        "    base_baseline_id: \"{}\",",
        escape_ron_str(&r.base_baseline_id)
    );
    let _ = writeln!(
        out,
        "    base_baseline_sequence: {},",
        r.base_baseline_sequence
    );
    let _ = writeln!(
        out,
        "    base_baseline_blake3_hex: \"{}\",",
        escape_ron_str(&r.base_baseline_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_baseline_sequence: {},",
        r.target_baseline_sequence
    );
    let _ = writeln!(
        out,
        "    target_default_locale: \"{}\",",
        escape_ron_str(&r.target_default_locale)
    );
    let _ = writeln!(
        out,
        "    target_default_fallback_font_id: {},",
        ron_opt_str(r.target_default_fallback_font_id.as_deref())
    );
    let _ = writeln!(
        out,
        "    target_global_fallbacks: {},",
        ron_opt_str_list(r.target_global_fallbacks.as_deref())
    );

    let _ = writeln!(out, "    font_deltas: {{");
    for (k, d) in &r.font_deltas {
        let _ = writeln!(out, "        \"{}\": (", escape_ron_str(k));
        let _ = writeln!(
            out,
            "            font_id: \"{}\",",
            escape_ron_str(&d.font_id)
        );
        let _ = writeln!(out, "            op: {},", d.op.as_str());
        let _ = writeln!(
            out,
            "            before: {},",
            ron_opt_font_entry(d.before.as_ref())
        );
        let _ = writeln!(
            out,
            "            after: {},",
            ron_opt_font_entry(d.after.as_ref())
        );
        let _ = writeln!(
            out,
            "            reason: \"{}\",",
            escape_ron_str(&d.reason)
        );
        let _ = writeln!(out, "        ),");
    }
    let _ = writeln!(out, "    }},");

    let _ = writeln!(out, "    locale_chain_deltas: {{");
    for (k, d) in &r.locale_chain_deltas {
        let _ = writeln!(out, "        \"{}\": (", escape_ron_str(k));
        let _ = writeln!(
            out,
            "            locale_tag: \"{}\",",
            escape_ron_str(&d.locale_tag)
        );
        let _ = writeln!(out, "            op: {},", d.op.as_str());
        let _ = writeln!(
            out,
            "            before_chain: {},",
            ron_opt_str_list(d.before_chain.as_deref())
        );
        let _ = writeln!(
            out,
            "            after_chain: {},",
            ron_opt_str_list(d.after_chain.as_deref())
        );
        let _ = writeln!(
            out,
            "            reason: \"{}\",",
            escape_ron_str(&d.reason)
        );
        let _ = writeln!(out, "        ),");
    }
    let _ = writeln!(out, "    }},");

    let _ = writeln!(out, "    script_chain_deltas: {{");
    for (k, d) in &r.script_chain_deltas {
        let _ = writeln!(out, "        {}: (", k.as_str());
        let _ = writeln!(out, "            script: {},", d.script.as_str());
        let _ = writeln!(out, "            op: {},", d.op.as_str());
        let _ = writeln!(
            out,
            "            before_chain: {},",
            ron_opt_str_list(d.before_chain.as_deref())
        );
        let _ = writeln!(
            out,
            "            after_chain: {},",
            ron_opt_str_list(d.after_chain.as_deref())
        );
        let _ = writeln!(
            out,
            "            reason: \"{}\",",
            escape_ron_str(&d.reason)
        );
        let _ = writeln!(out, "        ),");
    }
    let _ = writeln!(out, "    }},");

    let _ = writeln!(out, "    locale_fallback_chain_deltas: {{");
    for (k, d) in &r.locale_fallback_chain_deltas {
        let _ = writeln!(out, "        \"{}\": (", escape_ron_str(k));
        let _ = writeln!(
            out,
            "            locale_tag: \"{}\",",
            escape_ron_str(&d.locale_tag)
        );
        let _ = writeln!(out, "            op: {},", d.op.as_str());
        let _ = writeln!(
            out,
            "            before_locales: {},",
            ron_opt_str_list(d.before_locales.as_deref())
        );
        let _ = writeln!(
            out,
            "            after_locales: {},",
            ron_opt_str_list(d.after_locales.as_deref())
        );
        let _ = writeln!(
            out,
            "            reason: \"{}\",",
            escape_ron_str(&d.reason)
        );
        let _ = writeln!(out, "        ),");
    }
    let _ = writeln!(out, "    }},");

    let _ = writeln!(out, "    stats: (");
    let _ = writeln!(out, "        fonts_added: {},", r.stats.fonts_added);
    let _ = writeln!(out, "        fonts_modified: {},", r.stats.fonts_modified);
    let _ = writeln!(out, "        fonts_removed: {},", r.stats.fonts_removed);
    let _ = writeln!(
        out,
        "        locale_chains_added: {},",
        r.stats.locale_chains_added
    );
    let _ = writeln!(
        out,
        "        locale_chains_modified: {},",
        r.stats.locale_chains_modified
    );
    let _ = writeln!(
        out,
        "        locale_chains_removed: {},",
        r.stats.locale_chains_removed
    );
    let _ = writeln!(
        out,
        "        script_chains_added: {},",
        r.stats.script_chains_added
    );
    let _ = writeln!(
        out,
        "        script_chains_modified: {},",
        r.stats.script_chains_modified
    );
    let _ = writeln!(
        out,
        "        script_chains_removed: {},",
        r.stats.script_chains_removed
    );
    let _ = writeln!(
        out,
        "        locale_fallback_chains_added: {},",
        r.stats.locale_fallback_chains_added
    );
    let _ = writeln!(
        out,
        "        locale_fallback_chains_modified: {},",
        r.stats.locale_fallback_chains_modified
    );
    let _ = writeln!(
        out,
        "        locale_fallback_chains_removed: {},",
        r.stats.locale_fallback_chains_removed
    );
    let _ = writeln!(out, "        total_deltas: {},", r.stats.total_deltas);
    let _ = writeln!(out, "    ),");

    let tags_vec: Vec<String> = r.tags.iter().cloned().collect();
    let _ = writeln!(out, "    tags: {},", ron_str_array(&tags_vec));
    let _ = writeln!(out, "    notes: \"{}\",", escape_ron_str(&r.notes));
    let _ = writeln!(
        out,
        "    parent_state_chain_blake3_hex: \"{}\",",
        escape_ron_str(&r.parent_state_chain_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    content_blake3_hex: \"{}\",",
        escape_ron_str(&r.content_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    state_chain_blake3_hex: \"{}\",",
        escape_ron_str(&r.state_chain_blake3_hex)
    );
    match &r.approval {
        None => {
            let _ = writeln!(out, "    approval: None,");
        }
        Some(a) => {
            let _ = writeln!(out, "    approval: Some((");
            let _ = writeln!(
                out,
                "        approver_id: \"{}\",",
                escape_ron_str(&a.approver_id)
            );
            let _ = writeln!(out, "        approved_tick: {},", a.approved_tick);
            let _ = writeln!(
                out,
                "        patch_id: \"{}\",",
                escape_ron_str(&a.patch_id)
            );
            let _ = writeln!(out, "        seq: {},", a.seq);
            let _ = writeln!(
                out,
                "        parent_state_chain_blake3_hex: \"{}\",",
                escape_ron_str(&a.parent_state_chain_blake3_hex)
            );
            let _ = writeln!(
                out,
                "        content_blake3_hex: \"{}\",",
                escape_ron_str(&a.content_blake3_hex)
            );
            let _ = writeln!(
                out,
                "        state_chain_blake3_hex: \"{}\",",
                escape_ron_str(&a.state_chain_blake3_hex)
            );
            let _ = writeln!(out, "        reason: \"{}\",", escape_ron_str(&a.reason));
            let _ = writeln!(
                out,
                "        approval_blake3_hex: \"{}\",",
                escape_ron_str(&a.approval_blake3_hex)
            );
            let _ = writeln!(out, "    )),");
        }
    }
    out.push_str(")\n");
    out
}

fn ron_opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => format!("Some({n})"),
        None => String::from("None"),
    }
}

fn ron_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("Some(\"{}\")", escape_ron_str(s)),
        None => String::from("None"),
    }
}

fn ron_opt_str_list(v: Option<&[String]>) -> String {
    match v {
        Some(list) => format!("Some({})", ron_str_array(list)),
        None => String::from("None"),
    }
}

fn ron_opt_font_entry(v: Option<&I18nFontFallbackDeltaFontEntry>) -> String {
    let Some(e) = v else {
        return String::from("None");
    };
    let scripts: Vec<&str> = e.scripts.iter().map(|s| s.as_str()).collect();
    let locales: Vec<String> = e.locales.iter().cloned().collect();
    format!(
        "Some((font_id: \"{}\", family_name: \"{}\", asset_virtual_path: \"{}\", role: {}, weight_class: {}, italic: {}, size_adjust_bps: {}, scripts: [{}], locales: {}, min_coverage_bps: {}, font_blake3_hex: \"{}\"))",
        escape_ron_str(&e.font_id),
        escape_ron_str(&e.family_name),
        escape_ron_str(&e.asset_virtual_path),
        e.role.as_str(),
        e.weight_class,
        e.italic,
        e.size_adjust_bps,
        scripts.join(", "),
        ron_str_array(&locales),
        e.min_coverage_bps,
        escape_ron_str(&e.font_blake3_hex),
    )
}

// ============================================================================
// 零依赖 RON 解析器
// ============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    Int(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<RonValue>>),
    List(Vec<RonValue>),
    Map(Vec<(RonValue, RonValue)>),
    Struct(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'/' && self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'/' {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if b == b'/' && self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'*' {
                self.pos += 2;
                while self.pos + 1 < self.src.len()
                    && !(self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/')
                {
                    self.pos += 1;
                }
                if self.pos + 1 < self.src.len() {
                    self.pos += 2;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws_and_comments();
        self.src.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws_and_comments();
        match self.src.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "RON parse error at byte {}: expected '{}', got {:?}",
                self.pos, expected as char, other
            )),
        }
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'(' => self.parse_struct(),
            b'0'..=b'9' => self.parse_u64().map(RonValue::Int),
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    "None" => Ok(RonValue::Option(None)),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(RonValue::Option(Some(Box::new(inner))))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonValue::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte '{}' at pos {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected identifier at pos {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|e| format!("invalid utf8 ident: {e}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let s: String = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| format!("invalid utf8 number: {e}"))?
            .chars()
            .filter(|&c| c != '_')
            .collect();
        s.parse::<u64>()
            .map_err(|e| format!("invalid u64 '{s}': {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.src.len() {
                        return Err(String::from("unterminated escape in RON string"));
                    }
                    let esc = self.src[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| String::from("truncated \\u escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| String::from("invalid \\u escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| String::from("invalid \\u hex"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| String::from("invalid unicode scalar"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(format!("unsupported RON escape '\\{}'", other as char));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.src[start..])
                        .map_err(|e| format!("invalid utf8 in string: {e}"))?;
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("empty utf8 char"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b']')?;
                return Ok(RonValue::List(items));
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'{')?;
        let mut pairs = Vec::new();
        loop {
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(pairs));
            }
            let k = self.parse_value()?;
            self.expect_byte(b':')?;
            let v = self.parse_value()?;
            pairs.push((k, v));
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b'}')?;
                return Ok(RonValue::Map(pairs));
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        loop {
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(map));
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(field, val);
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                self.expect_byte(b')')?;
                return Ok(RonValue::Struct(map));
            }
        }
    }
}

/// 从 RON 文本解析补丁记录。
pub fn parse_record_from_ron(input: &str) -> Result<I18nFontFallbackDeltaPatchRecord, String> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments();
    if parser.pos < parser.src.len() {
        return Err(format!("trailing characters in RON at pos {}", parser.pos));
    }
    ron_to_record(&val)
}

fn ron_struct<'a>(v: &'a RonValue, ctx: &str) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match v {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_field<'a>(m: &'a BTreeMap<String, RonValue>, k: &str) -> Result<&'a RonValue, String> {
    m.get(k)
        .ok_or_else(|| format!("missing required RON field '{k}'"))
}

fn ron_str(v: &RonValue, ctx: &str) -> Result<String, String> {
    match v {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected RON string")),
    }
}

fn ron_u64(v: &RonValue, ctx: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected RON integer")),
    }
}

fn ron_u32(v: &RonValue, ctx: &str) -> Result<u32, String> {
    u32::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: u32 overflow"))
}

fn ron_u16(v: &RonValue, ctx: &str) -> Result<u16, String> {
    u16::try_from(ron_u64(v, ctx)?).map_err(|_| format!("{ctx}: u16 overflow"))
}

fn ron_bool(v: &RonValue, ctx: &str) -> Result<bool, String> {
    match v {
        RonValue::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected RON bool")),
    }
}

fn ron_ident<'a>(v: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match v {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected RON enum variant")),
    }
}

fn ron_opt<'a>(v: &'a RonValue, ctx: &str) -> Result<Option<&'a RonValue>, String> {
    match v {
        RonValue::Option(opt) => Ok(opt.as_deref()),
        _ => Err(format!("{ctx}: expected RON Option")),
    }
}

fn ron_str_vec(v: &RonValue, ctx: &str) -> Result<Vec<String>, String> {
    match v {
        RonValue::List(items) => items.iter().map(|i| ron_str(i, ctx)).collect(),
        _ => Err(format!("{ctx}: expected RON list")),
    }
}

fn ron_to_font_entry(v: &RonValue) -> Result<I18nFontFallbackDeltaFontEntry, String> {
    let m = ron_struct(v, "font_entry")?;
    let role_name = ron_ident(ron_field(m, "role")?, "font_entry.role")?;
    let role = I18nFontFallbackDeltaRole::from_str_name(role_name)
        .ok_or_else(|| format!("unknown font role '{role_name}'"))?;
    let scripts_val = match ron_field(m, "scripts")? {
        RonValue::List(items) => items,
        _ => return Err(String::from("font_entry.scripts: expected list")),
    };
    let mut scripts = BTreeSet::new();
    for item in scripts_val {
        let name = ron_ident(item, "font_entry.scripts[]")?;
        let s = I18nFontFallbackDeltaScript::from_str_name(name)
            .ok_or_else(|| format!("unknown script '{name}'"))?;
        scripts.insert(s);
    }
    let locales_vec = ron_str_vec(ron_field(m, "locales")?, "font_entry.locales")?;
    Ok(I18nFontFallbackDeltaFontEntry {
        font_id: ron_str(ron_field(m, "font_id")?, "font_entry.font_id")?,
        family_name: ron_str(ron_field(m, "family_name")?, "font_entry.family_name")?,
        asset_virtual_path: ron_str(
            ron_field(m, "asset_virtual_path")?,
            "font_entry.asset_virtual_path",
        )?,
        role,
        weight_class: ron_u16(ron_field(m, "weight_class")?, "font_entry.weight_class")?,
        italic: ron_bool(ron_field(m, "italic")?, "font_entry.italic")?,
        size_adjust_bps: ron_u32(
            ron_field(m, "size_adjust_bps")?,
            "font_entry.size_adjust_bps",
        )?,
        scripts,
        locales: locales_vec.into_iter().collect(),
        min_coverage_bps: ron_u32(
            ron_field(m, "min_coverage_bps")?,
            "font_entry.min_coverage_bps",
        )?,
        font_blake3_hex: ron_str(
            ron_field(m, "font_blake3_hex")?,
            "font_entry.font_blake3_hex",
        )?,
    })
}

fn ron_to_record(v: &RonValue) -> Result<I18nFontFallbackDeltaPatchRecord, String> {
    let m = ron_struct(v, "record")?;
    let mut font_deltas = BTreeMap::new();
    if let RonValue::Map(pairs) = ron_field(m, "font_deltas")? {
        for (k, dv) in pairs {
            let key = ron_str(k, "font_deltas.key")?;
            let dm = ron_struct(dv, "font_deltas.val")?;
            let op_name = ron_ident(ron_field(dm, "op")?, "font_deltas.op")?;
            let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
                .ok_or_else(|| format!("unknown op '{op_name}'"))?;
            let before = ron_opt(ron_field(dm, "before")?, "font_deltas.before")?
                .map(ron_to_font_entry)
                .transpose()?;
            let after = ron_opt(ron_field(dm, "after")?, "font_deltas.after")?
                .map(ron_to_font_entry)
                .transpose()?;
            font_deltas.insert(
                key,
                I18nFontEntryDelta {
                    font_id: ron_str(ron_field(dm, "font_id")?, "font_deltas.font_id")?,
                    op,
                    before,
                    after,
                    reason: ron_str(ron_field(dm, "reason")?, "font_deltas.reason")?,
                },
            );
        }
    } else {
        return Err(String::from("font_deltas: expected RON map"));
    }

    let mut locale_chain_deltas = BTreeMap::new();
    if let RonValue::Map(pairs) = ron_field(m, "locale_chain_deltas")? {
        for (k, dv) in pairs {
            let key = ron_str(k, "locale_chain_deltas.key")?;
            let dm = ron_struct(dv, "locale_chain_deltas.val")?;
            let op_name = ron_ident(ron_field(dm, "op")?, "locale_chain_deltas.op")?;
            let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
                .ok_or_else(|| format!("unknown op '{op_name}'"))?;
            locale_chain_deltas.insert(
                key,
                I18nLocaleChainDelta {
                    locale_tag: ron_str(
                        ron_field(dm, "locale_tag")?,
                        "locale_chain_deltas.locale_tag",
                    )?,
                    op,
                    before_chain: ron_opt(
                        ron_field(dm, "before_chain")?,
                        "locale_chain_deltas.before_chain",
                    )?
                    .map(|x| ron_str_vec(x, "before_chain"))
                    .transpose()?,
                    after_chain: ron_opt(
                        ron_field(dm, "after_chain")?,
                        "locale_chain_deltas.after_chain",
                    )?
                    .map(|x| ron_str_vec(x, "after_chain"))
                    .transpose()?,
                    reason: ron_str(ron_field(dm, "reason")?, "locale_chain_deltas.reason")?,
                },
            );
        }
    } else {
        return Err(String::from("locale_chain_deltas: expected RON map"));
    }

    let mut script_chain_deltas = BTreeMap::new();
    if let RonValue::Map(pairs) = ron_field(m, "script_chain_deltas")? {
        for (k, dv) in pairs {
            let key_name = ron_ident(k, "script_chain_deltas.key")?;
            let key = I18nFontFallbackDeltaScript::from_str_name(key_name)
                .ok_or_else(|| format!("unknown script '{key_name}'"))?;
            let dm = ron_struct(dv, "script_chain_deltas.val")?;
            let s_name = ron_ident(ron_field(dm, "script")?, "script_chain_deltas.script")?;
            let script = I18nFontFallbackDeltaScript::from_str_name(s_name)
                .ok_or_else(|| format!("unknown script '{s_name}'"))?;
            let op_name = ron_ident(ron_field(dm, "op")?, "script_chain_deltas.op")?;
            let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
                .ok_or_else(|| format!("unknown op '{op_name}'"))?;
            script_chain_deltas.insert(
                key,
                I18nScriptChainDelta {
                    script,
                    op,
                    before_chain: ron_opt(
                        ron_field(dm, "before_chain")?,
                        "script_chain_deltas.before_chain",
                    )?
                    .map(|x| ron_str_vec(x, "before_chain"))
                    .transpose()?,
                    after_chain: ron_opt(
                        ron_field(dm, "after_chain")?,
                        "script_chain_deltas.after_chain",
                    )?
                    .map(|x| ron_str_vec(x, "after_chain"))
                    .transpose()?,
                    reason: ron_str(ron_field(dm, "reason")?, "script_chain_deltas.reason")?,
                },
            );
        }
    } else {
        return Err(String::from("script_chain_deltas: expected RON map"));
    }

    let mut locale_fallback_chain_deltas = BTreeMap::new();
    if let RonValue::Map(pairs) = ron_field(m, "locale_fallback_chain_deltas")? {
        for (k, dv) in pairs {
            let key = ron_str(k, "locale_fallback_chain_deltas.key")?;
            let dm = ron_struct(dv, "locale_fallback_chain_deltas.val")?;
            let op_name = ron_ident(ron_field(dm, "op")?, "locale_fallback_chain_deltas.op")?;
            let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
                .ok_or_else(|| format!("unknown op '{op_name}'"))?;
            locale_fallback_chain_deltas.insert(
                key,
                I18nLocaleFallbackChainDelta {
                    locale_tag: ron_str(
                        ron_field(dm, "locale_tag")?,
                        "locale_fallback_chain_deltas.locale_tag",
                    )?,
                    op,
                    before_locales: ron_opt(
                        ron_field(dm, "before_locales")?,
                        "locale_fallback_chain_deltas.before_locales",
                    )?
                    .map(|x| ron_str_vec(x, "before_locales"))
                    .transpose()?,
                    after_locales: ron_opt(
                        ron_field(dm, "after_locales")?,
                        "locale_fallback_chain_deltas.after_locales",
                    )?
                    .map(|x| ron_str_vec(x, "after_locales"))
                    .transpose()?,
                    reason: ron_str(
                        ron_field(dm, "reason")?,
                        "locale_fallback_chain_deltas.reason",
                    )?,
                },
            );
        }
    } else {
        return Err(String::from(
            "locale_fallback_chain_deltas: expected RON map",
        ));
    }

    let sm = ron_struct(ron_field(m, "stats")?, "stats")?;
    let stats = I18nFontFallbackDeltaStats {
        fonts_added: ron_u32(ron_field(sm, "fonts_added")?, "stats.fonts_added")?,
        fonts_modified: ron_u32(ron_field(sm, "fonts_modified")?, "stats.fonts_modified")?,
        fonts_removed: ron_u32(ron_field(sm, "fonts_removed")?, "stats.fonts_removed")?,
        locale_chains_added: ron_u32(
            ron_field(sm, "locale_chains_added")?,
            "stats.locale_chains_added",
        )?,
        locale_chains_modified: ron_u32(
            ron_field(sm, "locale_chains_modified")?,
            "stats.locale_chains_modified",
        )?,
        locale_chains_removed: ron_u32(
            ron_field(sm, "locale_chains_removed")?,
            "stats.locale_chains_removed",
        )?,
        script_chains_added: ron_u32(
            ron_field(sm, "script_chains_added")?,
            "stats.script_chains_added",
        )?,
        script_chains_modified: ron_u32(
            ron_field(sm, "script_chains_modified")?,
            "stats.script_chains_modified",
        )?,
        script_chains_removed: ron_u32(
            ron_field(sm, "script_chains_removed")?,
            "stats.script_chains_removed",
        )?,
        locale_fallback_chains_added: ron_u32(
            ron_field(sm, "locale_fallback_chains_added")?,
            "stats.locale_fallback_chains_added",
        )?,
        locale_fallback_chains_modified: ron_u32(
            ron_field(sm, "locale_fallback_chains_modified")?,
            "stats.locale_fallback_chains_modified",
        )?,
        locale_fallback_chains_removed: ron_u32(
            ron_field(sm, "locale_fallback_chains_removed")?,
            "stats.locale_fallback_chains_removed",
        )?,
        total_deltas: ron_u32(ron_field(sm, "total_deltas")?, "stats.total_deltas")?,
    };

    let approval = ron_opt(ron_field(m, "approval")?, "approval")?
        .map(|av| {
            let am = ron_struct(av, "approval")?;
            Ok::<_, String>(I18nFontFallbackApprovalToken {
                approver_id: ron_str(ron_field(am, "approver_id")?, "approval.approver_id")?,
                approved_tick: ron_u64(ron_field(am, "approved_tick")?, "approval.approved_tick")?,
                patch_id: ron_str(ron_field(am, "patch_id")?, "approval.patch_id")?,
                seq: ron_u64(ron_field(am, "seq")?, "approval.seq")?,
                parent_state_chain_blake3_hex: ron_str(
                    ron_field(am, "parent_state_chain_blake3_hex")?,
                    "approval.parent_state_chain_blake3_hex",
                )?,
                content_blake3_hex: ron_str(
                    ron_field(am, "content_blake3_hex")?,
                    "approval.content_blake3_hex",
                )?,
                state_chain_blake3_hex: ron_str(
                    ron_field(am, "state_chain_blake3_hex")?,
                    "approval.state_chain_blake3_hex",
                )?,
                reason: ron_str(ron_field(am, "reason")?, "approval.reason")?,
                approval_blake3_hex: ron_str(
                    ron_field(am, "approval_blake3_hex")?,
                    "approval.approval_blake3_hex",
                )?,
            })
        })
        .transpose()?;

    Ok(I18nFontFallbackDeltaPatchRecord {
        schema_version: ron_u32(ron_field(m, "schema_version")?, "schema_version")?,
        seq: ron_u64(ron_field(m, "seq")?, "seq")?,
        patch_id: ron_str(ron_field(m, "patch_id")?, "patch_id")?,
        logical_tick: ron_u64(ron_field(m, "logical_tick")?, "logical_tick")?,
        rollback_of_seq: ron_opt(ron_field(m, "rollback_of_seq")?, "rollback_of_seq")?
            .map(|x| ron_u64(x, "rollback_of_seq"))
            .transpose()?,
        rollback_of_patch_id: ron_opt(
            ron_field(m, "rollback_of_patch_id")?,
            "rollback_of_patch_id",
        )?
        .map(|x| ron_str(x, "rollback_of_patch_id"))
        .transpose()?,
        base_baseline_id: ron_str(ron_field(m, "base_baseline_id")?, "base_baseline_id")?,
        base_baseline_sequence: ron_u64(
            ron_field(m, "base_baseline_sequence")?,
            "base_baseline_sequence",
        )?,
        base_baseline_blake3_hex: ron_str(
            ron_field(m, "base_baseline_blake3_hex")?,
            "base_baseline_blake3_hex",
        )?,
        target_baseline_sequence: ron_u64(
            ron_field(m, "target_baseline_sequence")?,
            "target_baseline_sequence",
        )?,
        target_default_locale: ron_str(
            ron_field(m, "target_default_locale")?,
            "target_default_locale",
        )?,
        target_default_fallback_font_id: ron_opt(
            ron_field(m, "target_default_fallback_font_id")?,
            "target_default_fallback_font_id",
        )?
        .map(|x| ron_str(x, "target_default_fallback_font_id"))
        .transpose()?,
        target_global_fallbacks: ron_opt(
            ron_field(m, "target_global_fallbacks")?,
            "target_global_fallbacks",
        )?
        .map(|x| ron_str_vec(x, "target_global_fallbacks"))
        .transpose()?,
        font_deltas,
        locale_chain_deltas,
        script_chain_deltas,
        locale_fallback_chain_deltas,
        stats,
        tags: ron_str_vec(ron_field(m, "tags")?, "tags")?
            .into_iter()
            .collect(),
        notes: ron_str(ron_field(m, "notes")?, "notes")?,
        parent_state_chain_blake3_hex: ron_str(
            ron_field(m, "parent_state_chain_blake3_hex")?,
            "parent_state_chain_blake3_hex",
        )?,
        content_blake3_hex: ron_str(ron_field(m, "content_blake3_hex")?, "content_blake3_hex")?,
        state_chain_blake3_hex: ron_str(
            ron_field(m, "state_chain_blake3_hex")?,
            "state_chain_blake3_hex",
        )?,
        approval,
    })
}

// ============================================================================
// JSON 解析器（复用 crate::json::ParsedJson）
// ============================================================================

/// 从 JSON 文本解析补丁记录。
pub fn parse_record_from_json(input: &str) -> Result<I18nFontFallbackDeltaPatchRecord, String> {
    let root = ParsedJson::parse(input)?;
    let obj = root.as_object()?;
    let req = |k: &str| -> Result<&ParsedJson, String> {
        obj.get(k)
            .ok_or_else(|| format!("missing required JSON field '{k}'"))
    };

    let mut font_deltas = BTreeMap::new();
    for (k, dv) in req("font_deltas")?.as_object()? {
        let dm = dv.as_object()?;
        let op_name = j_req(dm, "op")?.as_str()?;
        let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
            .ok_or_else(|| format!("unknown op '{op_name}'"))?;
        font_deltas.insert(
            k.clone(),
            I18nFontEntryDelta {
                font_id: j_req(dm, "font_id")?.as_str()?.to_owned(),
                op,
                before: j_opt(dm, "before").map(json_to_font_entry).transpose()?,
                after: j_opt(dm, "after").map(json_to_font_entry).transpose()?,
                reason: j_req(dm, "reason")?.as_str()?.to_owned(),
            },
        );
    }

    let mut locale_chain_deltas = BTreeMap::new();
    for (k, dv) in req("locale_chain_deltas")?.as_object()? {
        let dm = dv.as_object()?;
        let op_name = j_req(dm, "op")?.as_str()?;
        let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
            .ok_or_else(|| format!("unknown op '{op_name}'"))?;
        locale_chain_deltas.insert(
            k.clone(),
            I18nLocaleChainDelta {
                locale_tag: j_req(dm, "locale_tag")?.as_str()?.to_owned(),
                op,
                before_chain: j_opt(dm, "before_chain").map(json_str_vec).transpose()?,
                after_chain: j_opt(dm, "after_chain").map(json_str_vec).transpose()?,
                reason: j_req(dm, "reason")?.as_str()?.to_owned(),
            },
        );
    }

    let mut script_chain_deltas = BTreeMap::new();
    for (k, dv) in req("script_chain_deltas")?.as_object()? {
        let key = I18nFontFallbackDeltaScript::from_str_name(k)
            .ok_or_else(|| format!("unknown script '{k}'"))?;
        let dm = dv.as_object()?;
        let s_name = j_req(dm, "script")?.as_str()?;
        let script = I18nFontFallbackDeltaScript::from_str_name(s_name)
            .ok_or_else(|| format!("unknown script '{s_name}'"))?;
        let op_name = j_req(dm, "op")?.as_str()?;
        let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
            .ok_or_else(|| format!("unknown op '{op_name}'"))?;
        script_chain_deltas.insert(
            key,
            I18nScriptChainDelta {
                script,
                op,
                before_chain: j_opt(dm, "before_chain").map(json_str_vec).transpose()?,
                after_chain: j_opt(dm, "after_chain").map(json_str_vec).transpose()?,
                reason: j_req(dm, "reason")?.as_str()?.to_owned(),
            },
        );
    }

    let mut locale_fallback_chain_deltas = BTreeMap::new();
    for (k, dv) in req("locale_fallback_chain_deltas")?.as_object()? {
        let dm = dv.as_object()?;
        let op_name = j_req(dm, "op")?.as_str()?;
        let op = I18nFontFallbackDeltaOpKind::from_str_name(op_name)
            .ok_or_else(|| format!("unknown op '{op_name}'"))?;
        locale_fallback_chain_deltas.insert(
            k.clone(),
            I18nLocaleFallbackChainDelta {
                locale_tag: j_req(dm, "locale_tag")?.as_str()?.to_owned(),
                op,
                before_locales: j_opt(dm, "before_locales").map(json_str_vec).transpose()?,
                after_locales: j_opt(dm, "after_locales").map(json_str_vec).transpose()?,
                reason: j_req(dm, "reason")?.as_str()?.to_owned(),
            },
        );
    }

    let sm = req("stats")?.as_object()?;
    let stats = I18nFontFallbackDeltaStats {
        fonts_added: j_u32(sm, "fonts_added")?,
        fonts_modified: j_u32(sm, "fonts_modified")?,
        fonts_removed: j_u32(sm, "fonts_removed")?,
        locale_chains_added: j_u32(sm, "locale_chains_added")?,
        locale_chains_modified: j_u32(sm, "locale_chains_modified")?,
        locale_chains_removed: j_u32(sm, "locale_chains_removed")?,
        script_chains_added: j_u32(sm, "script_chains_added")?,
        script_chains_modified: j_u32(sm, "script_chains_modified")?,
        script_chains_removed: j_u32(sm, "script_chains_removed")?,
        locale_fallback_chains_added: j_u32(sm, "locale_fallback_chains_added")?,
        locale_fallback_chains_modified: j_u32(sm, "locale_fallback_chains_modified")?,
        locale_fallback_chains_removed: j_u32(sm, "locale_fallback_chains_removed")?,
        total_deltas: j_u32(sm, "total_deltas")?,
    };

    let approval = j_opt(obj, "approval")
        .map(|av| {
            let am = av.as_object()?;
            Ok::<_, String>(I18nFontFallbackApprovalToken {
                approver_id: j_req(am, "approver_id")?.as_str()?.to_owned(),
                approved_tick: j_req(am, "approved_tick")?.as_u64()?,
                patch_id: j_req(am, "patch_id")?.as_str()?.to_owned(),
                seq: j_req(am, "seq")?.as_u64()?,
                parent_state_chain_blake3_hex: j_req(am, "parent_state_chain_blake3_hex")?
                    .as_str()?
                    .to_owned(),
                content_blake3_hex: j_req(am, "content_blake3_hex")?.as_str()?.to_owned(),
                state_chain_blake3_hex: j_req(am, "state_chain_blake3_hex")?.as_str()?.to_owned(),
                reason: j_req(am, "reason")?.as_str()?.to_owned(),
                approval_blake3_hex: j_req(am, "approval_blake3_hex")?.as_str()?.to_owned(),
            })
        })
        .transpose()?;

    Ok(I18nFontFallbackDeltaPatchRecord {
        schema_version: j_u32(obj, "schema_version")?,
        seq: req("seq")?.as_u64()?,
        patch_id: req("patch_id")?.as_str()?.to_owned(),
        logical_tick: req("logical_tick")?.as_u64()?,
        rollback_of_seq: j_opt(obj, "rollback_of_seq")
            .map(ParsedJson::as_u64)
            .transpose()?,
        rollback_of_patch_id: j_opt(obj, "rollback_of_patch_id")
            .map(|v| v.as_str().map(str::to_owned))
            .transpose()?,
        base_baseline_id: req("base_baseline_id")?.as_str()?.to_owned(),
        base_baseline_sequence: req("base_baseline_sequence")?.as_u64()?,
        base_baseline_blake3_hex: req("base_baseline_blake3_hex")?.as_str()?.to_owned(),
        target_baseline_sequence: req("target_baseline_sequence")?.as_u64()?,
        target_default_locale: req("target_default_locale")?.as_str()?.to_owned(),
        target_default_fallback_font_id: j_opt(obj, "target_default_fallback_font_id")
            .map(|v| v.as_str().map(str::to_owned))
            .transpose()?,
        target_global_fallbacks: j_opt(obj, "target_global_fallbacks")
            .map(json_str_vec)
            .transpose()?,
        font_deltas,
        locale_chain_deltas,
        script_chain_deltas,
        locale_fallback_chain_deltas,
        stats,
        tags: json_str_vec(req("tags")?)?.into_iter().collect(),
        notes: req("notes")?.as_str()?.to_owned(),
        parent_state_chain_blake3_hex: req("parent_state_chain_blake3_hex")?.as_str()?.to_owned(),
        content_blake3_hex: req("content_blake3_hex")?.as_str()?.to_owned(),
        state_chain_blake3_hex: req("state_chain_blake3_hex")?.as_str()?.to_owned(),
        approval,
    })
}

fn j_req<'a>(m: &'a BTreeMap<String, ParsedJson>, k: &str) -> Result<&'a ParsedJson, String> {
    m.get(k)
        .ok_or_else(|| format!("missing required JSON field '{k}'"))
}

fn j_opt<'a>(m: &'a BTreeMap<String, ParsedJson>, k: &str) -> Option<&'a ParsedJson> {
    match m.get(k) {
        Some(ParsedJson::Null) | None => None,
        Some(v) => Some(v),
    }
}

fn j_u32(m: &BTreeMap<String, ParsedJson>, k: &str) -> Result<u32, String> {
    u32::try_from(j_req(m, k)?.as_u64()?).map_err(|_| format!("JSON field '{k}' u32 overflow"))
}

fn json_str_vec(v: &ParsedJson) -> Result<Vec<String>, String> {
    v.as_array()?
        .iter()
        .map(|i| i.as_str().map(str::to_owned))
        .collect()
}

fn json_to_font_entry(v: &ParsedJson) -> Result<I18nFontFallbackDeltaFontEntry, String> {
    let m = v.as_object()?;
    let role_name = j_req(m, "role")?.as_str()?;
    let role = I18nFontFallbackDeltaRole::from_str_name(role_name)
        .ok_or_else(|| format!("unknown role '{role_name}'"))?;
    let mut scripts = BTreeSet::new();
    for item in j_req(m, "scripts")?.as_array()? {
        let name = item.as_str()?;
        let s = I18nFontFallbackDeltaScript::from_str_name(name)
            .ok_or_else(|| format!("unknown script '{name}'"))?;
        scripts.insert(s);
    }
    Ok(I18nFontFallbackDeltaFontEntry {
        font_id: j_req(m, "font_id")?.as_str()?.to_owned(),
        family_name: j_req(m, "family_name")?.as_str()?.to_owned(),
        asset_virtual_path: j_req(m, "asset_virtual_path")?.as_str()?.to_owned(),
        role,
        weight_class: u16::try_from(j_req(m, "weight_class")?.as_u64()?)
            .map_err(|_| String::from("weight_class u16 overflow"))?,
        italic: j_req(m, "italic")?.as_bool()?,
        size_adjust_bps: j_u32(m, "size_adjust_bps")?,
        scripts,
        locales: json_str_vec(j_req(m, "locales")?)?.into_iter().collect(),
        min_coverage_bps: j_u32(m, "min_coverage_bps")?,
        font_blake3_hex: j_req(m, "font_blake3_hex")?.as_str()?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_font(id: &str, cov_bps: u32) -> I18nFontFallbackDeltaFontEntry {
        let mut scripts = BTreeSet::new();
        scripts.insert(I18nFontFallbackDeltaScript::HanSimplified);
        scripts.insert(I18nFontFallbackDeltaScript::Latin);
        let mut locales = BTreeSet::new();
        locales.insert(String::from("zh-CN"));
        I18nFontFallbackDeltaFontEntry {
            font_id: id.to_owned(),
            family_name: String::from("Noto Sans SC"),
            asset_virtual_path: format!("fonts/{id}.otf"),
            role: I18nFontFallbackDeltaRole::ScriptFallback,
            weight_class: 400,
            italic: false,
            size_adjust_bps: 10_000,
            scripts,
            locales,
            min_coverage_bps: cov_bps,
            font_blake3_hex: hex64('a'),
        }
    }

    fn build_sample_record(seq: u64, parent_hex: &str) -> I18nFontFallbackDeltaPatchRecord {
        let mut font_deltas = BTreeMap::new();
        font_deltas.insert(
            String::from("noto-sans-sc"),
            I18nFontEntryDelta {
                font_id: String::from("noto-sans-sc"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before: None,
                after: Some(sample_font("noto-sans-sc", 9_600)),
                reason: String::from("add simplified chinese fallback"),
            },
        );
        let mut locale_chain_deltas = BTreeMap::new();
        locale_chain_deltas.insert(
            String::from("zh-CN"),
            I18nLocaleChainDelta {
                locale_tag: String::from("zh-CN"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec![String::from("noto-sans-sc")]),
                reason: String::from("bind zh-CN chain"),
            },
        );
        I18nFontFallbackDeltaPatchRecord::build(I18nFontFallbackDeltaPatchBuildParams {
            seq,
            patch_id: format!("patch-{seq:02}"),
            logical_tick: seq * 100,
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            base_baseline_id: String::from("baseline-i18n-v1"),
            base_baseline_sequence: seq - 1,
            base_baseline_blake3_hex: hex64('1'),
            target_baseline_sequence: seq,
            target_default_locale: String::from("en-US"),
            target_default_fallback_font_id: Some(String::from("noto-sans-sc")),
            target_global_fallbacks: Some(vec![String::from("noto-sans-sc")]),
            font_deltas,
            locale_chain_deltas,
            script_chain_deltas: BTreeMap::new(),
            locale_fallback_chain_deltas: BTreeMap::new(),
            tags: [String::from("cjk-pack")].into_iter().collect(),
            notes: String::from("unit test patch"),
            parent_state_chain_blake3_hex: parent_hex.to_owned(),
        })
        .expect("build sample record")
        .with_approval("release-bot", seq * 100 + 5, "approved in unit test")
        .expect("approve sample record")
    }

    #[test]
    fn ron_roundtrip_and_double_digest_verification_succeed() {
        let rec = build_sample_record(1, I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX);
        let ron = serialize_record_to_canonical_ron(&rec);
        let parsed = parse_record_from_ron(&ron).expect("parse canonical ron");
        assert_eq!(parsed, rec);
        parsed.verify_record(true).expect("verify approved record");
    }

    #[test]
    fn rejects_removed_font_still_referenced_in_chain() {
        let mut font_deltas = BTreeMap::new();
        font_deltas.insert(
            String::from("old-font"),
            I18nFontEntryDelta {
                font_id: String::from("old-font"),
                op: I18nFontFallbackDeltaOpKind::Remove,
                before: Some(sample_font("old-font", 9_000)),
                after: None,
                reason: String::from("retire old font"),
            },
        );
        let mut locale_chain_deltas = BTreeMap::new();
        locale_chain_deltas.insert(
            String::from("zh-CN"),
            I18nLocaleChainDelta {
                locale_tag: String::from("zh-CN"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec![String::from("old-font")]),
                reason: String::from("broken reference"),
            },
        );
        let err = I18nFontFallbackDeltaPatchRecord::build(I18nFontFallbackDeltaPatchBuildParams {
            seq: 1,
            patch_id: String::from("conflict-patch"),
            logical_tick: 10,
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            base_baseline_id: String::from("baseline-i18n-v1"),
            base_baseline_sequence: 0,
            base_baseline_blake3_hex: hex64('1'),
            target_baseline_sequence: 1,
            target_default_locale: String::from("en-US"),
            target_default_fallback_font_id: None,
            target_global_fallbacks: None,
            font_deltas,
            locale_chain_deltas,
            script_chain_deltas: BTreeMap::new(),
            locale_fallback_chain_deltas: BTreeMap::new(),
            tags: BTreeSet::new(),
            notes: String::new(),
            parent_state_chain_blake3_hex: I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX
                .to_owned(),
        })
        .expect_err("must reject removed font referenced by chain");
        assert!(err.contains("conflict"));
    }

    #[test]
    fn rejects_circular_locale_fallback_chain() {
        let mut lfb = BTreeMap::new();
        lfb.insert(
            String::from("zh-HK"),
            I18nLocaleFallbackChainDelta {
                locale_tag: String::from("zh-HK"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_locales: None,
                after_locales: Some(vec![String::from("zh-TW")]),
                reason: String::from("hk -> tw"),
            },
        );
        lfb.insert(
            String::from("zh-TW"),
            I18nLocaleFallbackChainDelta {
                locale_tag: String::from("zh-TW"),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_locales: None,
                after_locales: Some(vec![String::from("zh-HK")]),
                reason: String::from("tw -> hk"),
            },
        );
        let err = I18nFontFallbackDeltaPatchRecord::build(I18nFontFallbackDeltaPatchBuildParams {
            seq: 1,
            patch_id: String::from("cycle-patch"),
            logical_tick: 10,
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            base_baseline_id: String::from("baseline-i18n-v1"),
            base_baseline_sequence: 0,
            base_baseline_blake3_hex: hex64('1'),
            target_baseline_sequence: 1,
            target_default_locale: String::from("en-US"),
            target_default_fallback_font_id: None,
            target_global_fallbacks: None,
            font_deltas: BTreeMap::new(),
            locale_chain_deltas: BTreeMap::new(),
            script_chain_deltas: BTreeMap::new(),
            locale_fallback_chain_deltas: lfb,
            tags: BTreeSet::new(),
            notes: String::new(),
            parent_state_chain_blake3_hex: I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX
                .to_owned(),
        })
        .expect_err("must reject circular locale fallback chain");
        assert!(err.contains("circular"));
    }

    #[test]
    fn detects_tampered_approval_token() {
        let mut rec = build_sample_record(1, I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX);
        if let Some(tok) = &mut rec.approval {
            tok.reason = String::from("tampered reason");
        }
        let err = rec
            .verify_record(true)
            .expect_err("must reject tampered approval");
        assert!(err.contains("approval_blake3_hex mismatch"));
    }
}
